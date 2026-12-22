use clap::Parser;
use skvm_unpacker::inspect_skvm;

#[derive(Debug, Parser)]
#[command(
    name = "skvm-unpacker",
    version,
    about = "Inspect SkVM-protected ELF files, extract bytecode tables, and decrypt byte streams"
)]
struct Cli {
    /// Path to the protected ELF file.
    file: String,
    /// Optional directory for extracted `.skvmp*` sections and raw/decrypted bytecode.
    #[arg(long)]
    extract_dir: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let report =
        inspect_skvm(&cli.file, cli.extract_dir.as_deref()).map_err(std::io::Error::other)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
