use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Prepare a crate to be loadable as a Zeek plugin.
    Dist {
        /// Name of the crate to package.
        plugin: Option<String>,

        /// Output directory (defaults to `<target-dir>/zeek`).
        #[arg(long)]
        output: Option<PathBuf>,

        /// Build in debug mode.
        #[arg(long)]
        debug: bool,
    },
    /// Print the dist output directory.
    DistDir,
}

fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Command::Dist {
            plugin,
            output,
            debug,
        } => {
            let default = zeek_xtask::dist_dir()?;
            zeek_xtask::dist(
                plugin.as_deref(),
                output.as_deref().unwrap_or(&default),
                debug,
            )
        }
        Command::DistDir => {
            let dir = zeek_xtask::dist_dir()?;
            println!("{}", dir.display());
            Ok(())
        }
    }
}
