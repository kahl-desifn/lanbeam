//! Command-line entry point for lanbeam.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use lanbeam::receiver::Receiver;
use lanbeam::sender::{send, Peer};

#[derive(Parser)]
#[command(
    name = "lanbeam",
    version,
    about = "Encrypted peer-to-peer file transfer on a local network"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Wait for one transfer and write the files to a directory
    Receive(ReceiveArgs),
    /// Send files to a waiting receiver
    Send(SendArgs),
}

#[derive(clap::Args)]
struct ReceiveArgs {
    /// Directory to write received files into
    #[arg(short, long, default_value = ".")]
    out: PathBuf,
    /// Address to listen on
    #[arg(long, default_value = "0.0.0.0:0")]
    listen: String,
}

#[derive(clap::Args)]
struct SendArgs {
    /// Files to send
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Receiver address, host:port
    #[arg(long)]
    to: String,
    /// Fingerprint printed by the receiver; the transfer is refused when it does not match
    #[arg(long)]
    fingerprint: Option<String>,
}

fn main() -> ExitCode {
    // rustls needs a crypto provider before any TLS type is constructed; ring is
    // used because it builds without cmake or a C toolchain.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("lanbeam: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Receive(args) => {
            let receiver = Receiver::bind(&args.listen).context("binding the receiver")?;
            println!("address: {}", receiver.local_address()?);
            println!("fingerprint: {}", receiver.fingerprint());
            println!("waiting for one transfer...");
            let received = receiver.accept_one(&args.out).context("receiving")?;
            println!(
                "received {} files ({} bytes) from {}",
                received.files.len(),
                received.bytes,
                received.peer
            );
            for file in &received.files {
                println!("  {}", file.display());
            }
            Ok(())
        }
        Command::Send(args) => {
            let peer = Peer {
                address: args.to,
                expected_fingerprint: args.fingerprint,
            };
            let sent = send(&args.files, &peer).context("sending")?;
            println!(
                "sent {} files ({} bytes) to a peer with fingerprint {}",
                sent.files, sent.bytes, sent.fingerprint
            );
            Ok(())
        }
    }
}
