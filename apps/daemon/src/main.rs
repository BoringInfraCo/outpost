//! Outpost background daemon entry point.
//!
//! Runs as the current user, owns the single SQLite writer, and serves
//! protocol v1 over a private Unix domain socket. No privileged helper.

use outpost_daemon::run;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let socket_path = outpost_ipc::socket_path();

    if let Err(err) = run(&socket_path).await {
        eprintln!("outpost-daemon: {err}");
        std::process::exit(1);
    }
}
