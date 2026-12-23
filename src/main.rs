use anyhow::{anyhow, Result};
use singbox_native::engine::{check, Engine};

fn load(path: &str) -> Result<serde_json::Value> {
    let text = std::fs::read_to_string(path)?;
    // strip // comments minimally (sing-box allows comments)
    Ok(serde_json::from_str(&text)?)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("run");
    if cmd == "generate" {
        return singbox_native::generate::run(&args[2..]);
    }
    let mut config = "config.json".to_string();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                config = args.get(i + 1).cloned().ok_or_else(|| anyhow!("-c needs path"))?;
                i += 2;
            }
            "-D" | "--directory" => {
                let d = args.get(i + 1).cloned().ok_or_else(|| anyhow!("-D needs dir"))?;
                std::env::set_current_dir(d)?;
                i += 2;
            }
            other => return Err(anyhow!("unknown argument: {other}")),
        }
    }
    match cmd {
        "version" | "--version" | "-v" => {
            println!("sing-box native {} (pure Rust, no Concord)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "check" => {
            let cfg = load(&config)?;
            for line in check(&cfg)? {
                println!("{line}");
            }
            println!("configuration OK");
            Ok(())
        }
        "run" => {
            let cfg = load(&config)?;
            Engine::new(&cfg)?.run().await
        }
        other => Err(anyhow!("unknown command: {other} (run|check|version|generate)")),
    }
}
