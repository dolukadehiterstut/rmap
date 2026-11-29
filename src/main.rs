use clap::Parser;
use rmap::cli::Args;

#[tokio::main]
async fn main() {
    let args = Args::parse();

    if let Err(e) = rmap::run(args).await {
        eprintln!("{e}");
        std::process::exit(e.exit_code());
    }
}
