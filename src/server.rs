use std::fs;
use std::future::ready;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{ChannelId, MethodKind, MethodSet};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};

use crate::config::{Config, Device};
use crate::wol::send_magic_packet;

const HELP: &str = "usage:\n  list\n  wake <device>\n  status <device>\n";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    List,
    Wake(String),
    Status(String),
}

impl Command {
    fn parse(input: &str) -> Option<Self> {
        let mut args = input.split_whitespace();
        match (args.next(), args.next(), args.next()) {
            (Some("list"), None, None) => Some(Self::List),
            (Some("wake"), Some(device), None) => Some(Self::Wake(device.to_owned())),
            (Some("status"), Some(device), None) => Some(Self::Status(device.to_owned())),
            _ => None,
        }
    }
}

struct WakeGate {
    config: Arc<Config>,
}

struct Connection {
    config: Arc<Config>,
    key: Option<String>,
}

impl server::Server for WakeGate {
    type Handler = Connection;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Connection {
        Connection {
            config: Arc::clone(&self.config),
            key: None,
        }
    }

    fn handle_session_error(&mut self, error: <Connection as server::Handler>::Error) {
        tracing::warn!(%error, "session error");
    }
}

impl server::Handler for Connection {
    type Error = russh::Error;

    fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> impl Future<Output = Result<Auth, Self::Error>> + Send {
        let fingerprint = key.public_key.fingerprint(HashAlg::Sha256);
        let matched = self
            .config
            .keys
            .iter()
            .find(|(_, allowed)| allowed.key.key_data() == key.public_key.key_data());
        let auth = if let Some((name, _)) = matched {
            self.key = Some(name.clone());
            tracing::info!(%user, key = %name, "auth succeeded");
            Auth::Accept
        } else {
            tracing::warn!(%user, %fingerprint, "auth failed");
            Auth::reject()
        };
        ready(Ok(auth))
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(session.channel_failure(channel))
    }

    fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(
            session
                .channel_success(channel)
                .and_then(|()| finish(channel, HELP, 1, session)),
        )
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data);
        session.channel_success(channel)?;
        let (output, status) = self.execute(&command).await;
        tracing::info!(
            key = self.key.as_deref().unwrap_or("-"),
            %command,
            status,
            output = output.trim_end(),
            "command"
        );
        finish(channel, &output, status, session)
    }

    fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(session.channel_failure(channel))
    }

    fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(session.channel_failure(channel))
    }

    fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(session.channel_failure(channel))
    }

    fn agent_request(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        ready(Ok(false))
    }
}

impl Connection {
    async fn execute(&self, input: &str) -> (String, u32) {
        let Some(key) = self.key.as_deref() else {
            return (HELP.to_owned(), 1);
        };
        let Some(command) = Command::parse(input) else {
            return (HELP.to_owned(), 1);
        };
        match command {
            Command::List => {
                let mut output = String::new();
                if let Some(allowed) = self.config.keys.get(key) {
                    for device in &allowed.devices {
                        output.push_str(device);
                        output.push('\n');
                    }
                }
                (output, 0)
            }
            Command::Wake(name) => {
                let Some(device) = self.device(key, &name) else {
                    return (unknown_device(&name), 1);
                };
                match send_magic_packet(device.mac, self.config.broadcast).await {
                    Ok(()) => (format!("sent magic packet to {name}\n"), 0),
                    Err(error) => {
                        tracing::error!(%error, device = %name, "wake failed");
                        (format!("failed to send magic packet to {name}\n"), 1)
                    }
                }
            }
            Command::Status(name) => {
                let Some(device) = self.device(key, &name) else {
                    return (unknown_device(&name), 1);
                };
                let target = SocketAddr::new(device.ip, 22);
                let up = matches!(
                    tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(target)).await,
                    Ok(Ok(_))
                );
                let state = if up { "up" } else { "down" };
                (format!("{name} is {state}\n"), 0)
            }
        }
    }

    fn device(&self, key: &str, name: &str) -> Option<&Device> {
        let allowed = self.config.keys.get(key)?;
        if !allowed.devices.contains(name) {
            return None;
        }
        self.config.devices.get(name)
    }
}

fn unknown_device(name: &str) -> String {
    format!("unknown device: {name}\n")
}

fn finish(
    channel: ChannelId,
    output: &str,
    status: u32,
    session: &mut Session,
) -> Result<(), russh::Error> {
    if !output.is_empty() {
        session.data(channel, output.to_owned())?;
    }
    session.exit_status_request(channel, status)?;
    session.eof(channel)?;
    session.close(channel)?;
    Ok(())
}

fn load_host_key(path: &Path) -> anyhow::Result<PrivateKey> {
    match fs::read_to_string(path) {
        Ok(contents) => PrivateKey::from_openssh(&contents)
            .with_context(|| format!("failed to parse host key {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                .context("failed to generate host key")?;
            let encoded = key
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .context("failed to encode host key")?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("failed to create host key {}", path.display()))?;
            file.write_all(encoded.as_bytes())
                .with_context(|| format!("failed to write host key {}", path.display()))?;
            tracing::info!(path = %path.display(), "generated host key");
            Ok(key)
        }
        Err(error) => {
            Err(error).with_context(|| format!("failed to read host key {}", path.display()))
        }
    }
}

pub async fn serve(config: Config, listener: TcpListener) -> anyhow::Result<()> {
    let host_key = load_host_key(&config.host_key)?;
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::PublicKey);
    let ssh_config = Arc::new(server::Config {
        keys: vec![host_key],
        methods,
        ..Default::default()
    });
    let mut wakegate = WakeGate {
        config: Arc::new(config),
    };
    let mut running = wakegate.run_on_socket(ssh_config, &listener);
    tokio::select! {
        result = &mut running => {
            result.context("ssh server failed")?;
        }
        () = shutdown_signal() => {
            tracing::info!("shutting down");
            running.handle().shutdown("shutdown".to_owned());
            running.await.context("ssh server failed")?;
        }
    }
    Ok(())
}

pub async fn run(config: Config) -> anyhow::Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("failed to bind {}", config.listen))?;
    tracing::info!(listen = %config.listen, "listening");
    serve(config, listener).await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to listen for ctrl-c");
            std::future::pending::<()>().await;
        }
    };
    let terminate = async {
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands() {
        assert_eq!(Command::parse("list"), Some(Command::List));
        assert_eq!(
            Command::parse("  wake\tjulian-pc "),
            Some(Command::Wake("julian-pc".to_owned()))
        );
        assert_eq!(
            Command::parse("status julian-pc"),
            Some(Command::Status("julian-pc".to_owned()))
        );
        for invalid in ["", "list x", "wake", "wake a b", "status", "help", "LIST"] {
            assert_eq!(Command::parse(invalid), None, "{invalid}");
        }
    }
}
