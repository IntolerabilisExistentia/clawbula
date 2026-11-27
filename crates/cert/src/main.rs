//! CLI for creating, signing, inspecting, and verifying clawbula certificates
//! and generating network pre-shared keys.

mod commands;
mod duration;
mod encrypted_key;
mod files;
mod passphrase;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use crate::duration::Duration;

#[derive(Parser)]
#[command(
    name = "clawbula-cert",
    version,
    about = "Create, sign, inspect and verify clawbula certificates"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a self-signed certificate authority (Ed25519).
    Ca(CaArgs),
    /// Generate an X25519 host keypair, to be signed later with
    /// `sign --in-pub`.
    Keygen(KeygenArgs),
    /// Sign a host certificate with a CA.
    Sign(SignArgs),
    /// Print all certificates in a PEM file.
    Print(PrintArgs),
    /// Verify certificates against a CA bundle. Exits with 1 if any fails.
    Verify(VerifyArgs),
    /// Generate a random pre-shared key for the `[psk]` config section.
    Psk(PskArgs),
}

#[derive(Args)]
struct CaArgs {
    /// Name of the certificate authority.
    #[arg(long)]
    name: String,
    /// Validity, e.g. 1y, 30d, 720h, 1h30m.
    #[arg(long, default_value = "1y")]
    duration: Duration,
    /// Networks that signed certificates' vpn networks must lie in.
    /// Required: they are the overlay range, which is never part of an
    /// unsafe route or unsafe network.
    #[arg(long, value_delimiter = ',', value_name = "CIDR,...", required = true)]
    networks: Vec<String>,
    /// Networks that signed certificates' unsafe networks must lie in.
    /// Default: none allowed. 0.0.0.0/0,::/0 allows any, including exit
    /// nodes.
    #[arg(long, value_delimiter = ',', value_name = "CIDR,...")]
    unsafe_networks: Vec<String>,
    /// The only groups signed certificates may use. Default: no limit.
    #[arg(long, value_delimiter = ',', value_name = "GROUP,...")]
    groups: Vec<String>,
    /// The certificate.
    #[arg(long, default_value = "ca.crt")]
    out_crt: PathBuf,
    /// The private key, written with mode 0600.
    #[arg(long, default_value = "ca.key")]
    out_key: PathBuf,
    /// Encrypt the private key under a passphrase, asked on the terminal
    /// twice.
    #[arg(long)]
    encrypt: bool,
    /// Take the passphrase from the first line of this file instead of
    /// the terminal.
    #[arg(long, value_name = "PATH", requires = "encrypt")]
    passphrase_file: Option<PathBuf>,
    /// A fresh network pre-shared key for `[psk] key_files`, written with
    /// mode 0600. An existing file is kept, even with --force, so a new CA
    /// does not change the network key. Default: net.psk next to --out-crt.
    #[arg(long, value_name = "PATH", conflicts_with = "no_psk")]
    out_psk: Option<PathBuf>,
    /// Do not write a pre-shared key.
    #[arg(long)]
    no_psk: bool,
    /// Overwrite existing output files (except the pre-shared key).
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct KeygenArgs {
    /// Private key, written with mode 0600.
    #[arg(long)]
    out_key: PathBuf,
    /// Public key, to pass to `sign --in-pub`.
    #[arg(long)]
    out_pub: PathBuf,
    /// Overwrite existing output files.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct SignArgs {
    /// The signing CA's certificate.
    #[arg(long, default_value = "ca.crt")]
    ca_crt: PathBuf,
    /// The signing CA's private key, `-` for stdin. An encrypted one asks
    /// for its passphrase on the terminal.
    #[arg(long, default_value = "ca.key")]
    ca_key: PathBuf,
    /// Take the CA key's passphrase from the first line of this file
    /// instead of the terminal.
    #[arg(long, value_name = "PATH")]
    passphrase_file: Option<PathBuf>,
    /// Name of the certificate, usually the hostname.
    #[arg(long)]
    name: String,
    /// Vpn addresses with their network, e.g. 10.1.0.5/16,fd00::5/64.
    #[arg(long, value_delimiter = ',', value_name = "CIDR,...", required = true)]
    networks: Vec<String>,
    /// Networks (CIDR) this host may route for.
    #[arg(long, value_delimiter = ',', value_name = "CIDR,...")]
    unsafe_networks: Vec<String>,
    /// Groups, for firewall rules.
    #[arg(long, value_delimiter = ',', value_name = "GROUP,...")]
    groups: Vec<String>,
    /// Validity. Default: until one second before the CA expires.
    #[arg(long)]
    duration: Option<Duration>,
    /// Sign this public key (from `keygen`) instead of generating a
    /// keypair.
    #[arg(long, conflicts_with = "out_key")]
    in_pub: Option<PathBuf>,
    /// The certificate. Default: <name>.crt.
    #[arg(long)]
    out_crt: Option<PathBuf>,
    /// Generated private key, written with mode 0600. Default: <name>.key.
    #[arg(long)]
    out_key: Option<PathBuf>,
    /// Overwrite existing output files.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct PrintArgs {
    /// PEM file with one or more certificates, `-` for stdin.
    file: PathBuf,
    /// Print a JSON array instead of text.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerifyArgs {
    /// PEM bundle of trusted CA certificates.
    #[arg(long)]
    ca: PathBuf,
    /// PEM file with the certificate(s) to verify, `-` for stdin.
    #[arg(long)]
    crt: PathBuf,
}

#[derive(Args)]
struct PskArgs {
    /// Write the key to this file (mode 0600) instead of printing it.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Overwrite an existing output file.
    #[arg(long, requires = "out")]
    force: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Ca(a) => commands::ca(a).map(|()| ExitCode::SUCCESS),
        Command::Keygen(a) => commands::keygen(a).map(|()| ExitCode::SUCCESS),
        Command::Sign(a) => commands::sign(a).map(|()| ExitCode::SUCCESS),
        Command::Print(a) => commands::print(a).map(|()| ExitCode::SUCCESS),
        Command::Verify(a) => commands::verify(a),
        Command::Psk(a) => commands::psk(a).map(|()| ExitCode::SUCCESS),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
