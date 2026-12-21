use std::io::IsTerminal;

use tracing_subscriber::EnvFilter;

use wakegate::config::Config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_ansi(std::io::stdout().is_terminal())
        .init();
    let config = Config::load_from_env()?;
    wakegate::server::run(config).await
}
