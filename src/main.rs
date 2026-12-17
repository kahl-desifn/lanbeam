//! Command-line entry point for lanbeam.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use lanbeam::discovery;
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
    /// List receivers advertising themselves on the local network
    Discover(DiscoverArgs),
}

#[derive(clap::Args)]
struct DiscoverArgs {
    /// How long to listen, in seconds
    #[arg(long, default_value_t = 3)]
    timeout: u64,
}

#[derive(clap::Args)]
struct ReceiveArgs {
    /// Directory to write received files into
    #[arg(short, long, default_value = ".")]
    out: PathBuf,
    /// Address to listen on
    #[arg(long, default_value = "0.0.0.0:0")]
    listen: String,
    /// Name to advertise over mDNS so senders can find this receiver
    #[arg(long)]
    advertise: Option<String>,
}

#[derive(clap::Args)]
struct SendArgs {
    /// Files to send
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Receiver address, host:port
    #[arg(long)]
    to: Option<String>,
    /// Receiver name to find over mDNS instead of --to
    #[arg(long)]
    name: Option<String>,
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
            let fingerprint = receiver.fingerprint();
            println!("address: {}", receiver.local_address()?);
            println!("fingerprint: {fingerprint}");
            let _advertisement = match &args.advertise {
                Some(name) => {
                    let port = receiver
                        .local_address()?
                        .rsplit(':')
                        .next()
                        .and_then(|port| port.parse::<u16>().ok())
                        .unwrap_or(0);
                    let advertisement = discovery::Advertisement::publish(name, port, &fingerprint)
                        .context("advertising over mDNS")?;
                    println!("advertised as {name}");
                    Some(advertisement)
                }
                None => None,
            };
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
            let address = match (&args.to, &args.name) {
                (Some(address), _) => address.clone(),
                (None, Some(name)) => {
                    let found = discovery::resolve(name, std::time::Duration::from_secs(5))
                        .context("searching the local network")?
                        .with_context(|| format!("no receiver named {name} answered"))?;
                    println!("found {} at {}", found.name, found.address);
                    found.address
                }
                (None, None) => anyhow::bail!("give either --to <host:port> or --name <name>"),
            };
            let peer = Peer {
                address,
                expected_fingerprint: args.fingerprint,
            };
            let sent = send(&args.files, &peer).context("sending")?;
            println!(
                "sent {} files ({} bytes) to a peer with fingerprint {}",
                sent.files, sent.bytes, sent.fingerprint
            );
            Ok(())
        }
        Command::Discover(args) => {
            let found = discovery::browse(std::time::Duration::from_secs(args.timeout))
                .context("browsing the local network")?;
            if found.is_empty() {
                println!("no receivers found in {}s", args.timeout);
            }
            for receiver in found {
                println!(
                    "{}\t{}\t{}",
                    receiver.name, receiver.address, receiver.fingerprint
                );
            }
            Ok(())
        }
    }
}
