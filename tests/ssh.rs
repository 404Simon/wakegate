#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, client};
use tempfile::TempDir;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use wakegate::config::Config;
use wakegate::server::serve;
use wakegate::wol::{Mac, magic_packet};

struct TestServer {
    addr: SocketAddr,
    host_key: std::path::PathBuf,
    _dir: TempDir,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        std::future::ready(Ok(true))
    }
}

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

async fn start_server(broadcast: SocketAddr) -> (TestServer, PrivateKey) {
    let dir = tempfile::tempdir().unwrap();
    let host_key = dir.path().join("host_key");
    let client_key = new_key();
    let public_key = client_key.public_key().to_openssh().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let contents = format!(
        r#"
listen = "{addr}"
host_key = "{host_key}"
broadcast = "{broadcast}"

[devices.julian-pc]
mac = "f0:2f:74:30:18:6d"
ip = "192.0.2.1"

[devices.denied-pc]
mac = "00:11:22:33:44:55"
ip = "192.0.2.2"

[keys.julian]
key = "{public_key}"
devices = ["julian-pc"]
"#,
        host_key = host_key.display(),
    );
    let config_path = dir.path().join("wakegate.toml");
    fs::write(&config_path, contents).unwrap();
    let config = Config::load(&config_path).unwrap();
    let task = tokio::spawn(async move {
        serve(config, listener).await.unwrap();
    });
    (
        TestServer {
            addr,
            host_key,
            _dir: dir,
            task,
        },
        client_key,
    )
}

async fn connect(addr: SocketAddr, key: Arc<PrivateKey>) -> client::Handle<Client> {
    let config = Arc::new(client::Config::default());
    let mut session = client::connect(config, addr, Client).await.unwrap();
    let result = session
        .authenticate_publickey("julian", PrivateKeyWithHashAlg::new(key, None))
        .await
        .unwrap();
    assert!(result.success());
    session
}

async fn exec(session: &mut client::Handle<Client>, command: &str) -> (String, Option<u32>) {
    let channel = session.channel_open_session().await.unwrap();
    channel.exec(true, command).await.unwrap();
    collect(channel).await
}

async fn collect(mut channel: russh::Channel<client::Msg>) -> (String, Option<u32>) {
    let mut output = Vec::new();
    let mut status = None;
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => output.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            _ => {}
        }
    }
    (String::from_utf8(output).unwrap(), status)
}

#[tokio::test]
async fn list_returns_allowed_devices_and_creates_host_key() {
    let broadcast = "127.0.0.1:9".parse().unwrap();
    let (server, key) = start_server(broadcast).await;
    let mut session = connect(server.addr, Arc::new(key)).await;
    let (output, status) = exec(&mut session, "list").await;
    assert_eq!(output, "julian-pc\n");
    assert_eq!(status, Some(0));
    let mode = fs::metadata(&server.host_key).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test]
async fn wake_sends_magic_packet() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let broadcast = udp.local_addr().unwrap();
    let (server, key) = start_server(broadcast).await;
    let mut session = connect(server.addr, Arc::new(key)).await;
    let (output, status) = exec(&mut session, "wake julian-pc").await;
    assert_eq!(output, "sent magic packet to julian-pc\n");
    assert_eq!(status, Some(0));
    let mut packet = [0u8; 102];
    let (length, _) = timeout(Duration::from_secs(2), udp.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(length, 102);
    let mac: Mac = "f0:2f:74:30:18:6d".parse().unwrap();
    assert_eq!(packet, magic_packet(mac));
}

#[tokio::test]
async fn wake_rejects_unknown_and_denied_devices() {
    let broadcast = "127.0.0.1:9".parse().unwrap();
    let (server, key) = start_server(broadcast).await;
    let mut session = connect(server.addr, Arc::new(key)).await;
    for name in ["other", "denied-pc"] {
        let (output, status) = exec(&mut session, &format!("wake {name}")).await;
        assert_eq!(output, format!("unknown device: {name}\n"));
        assert_eq!(status, Some(1));
    }
}

#[tokio::test]
async fn shell_prints_help_and_exits_with_one() {
    let broadcast = "127.0.0.1:9".parse().unwrap();
    let (server, key) = start_server(broadcast).await;
    let session = connect(server.addr, Arc::new(key)).await;
    let channel = session.channel_open_session().await.unwrap();
    channel.request_shell(true).await.unwrap();
    let (output, status) = collect(channel).await;
    assert!(output.contains("wake <device>"));
    assert_eq!(status, Some(1));
}

#[tokio::test]
async fn rejects_unconfigured_client_key() {
    let broadcast = "127.0.0.1:9".parse().unwrap();
    let (server, _key) = start_server(broadcast).await;
    let intruder = Arc::new(new_key());
    let config = Arc::new(client::Config::default());
    let mut session = client::connect(config, server.addr, Client).await.unwrap();
    let result = session
        .authenticate_publickey("julian", PrivateKeyWithHashAlg::new(intruder, None))
        .await
        .unwrap();
    assert!(!result.success());
}
