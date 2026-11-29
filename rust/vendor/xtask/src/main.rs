use std::{
    collections::BTreeSet,
    env,
    fs::{self, read_to_string},
    io::Write,
    os,
    path::PathBuf,
};

use anyhow::{Result, anyhow};
use cargo_metadata::{MetadataCommand, camino::Utf8PathBuf};
use cargo_toml::Manifest;
use clap::{Parser, Subcommand};
use serde::Deserialize;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show the location of a plugin previously packaged with 'dist'.
    DistDir,
    /// Prepare a crate to be loadabed as a Zeek plugin.
    Dist {
        /// Name of the crate to package.
        plugin: String,
    },
}

fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Command::DistDir => dist_dir(),
        Command::Dist { plugin } => dist(&plugin),
    }
}

fn dist_dir() -> Result<()> {
    let dist = scratch::path("dist");
    let dist = dist
        .to_str()
        .ok_or(anyhow!("path '{}' is not valid UTF-8", dist.display()))?;
    println!("{dist}");

    Ok(())
}

fn dist(package: &str) -> Result<()> {
    // Build the package.
    std::process::Command::new("cargo")
        .args(["build", "--package", package])
        .status()?;

    let out_dir: PathBuf = env!("OUT_DIR").into();

    let dist = scratch::path("dist");

    // Write the marker file.
    let marker = dist.join("__zeek_plugin__");
    let _ = fs::remove_file(&marker);
    fs::write(&marker, format!("{package}\n"))?;

    // Put a link to the library in the expected spot with expected name.
    let lib_dir = dist.join("lib");
    let _ = fs::remove_dir_all(&lib_dir);
    fs::create_dir(&lib_dir)?;
    let mut dir = out_dir;
    while !dir.ends_with("build") {
        dir.pop();
    }
    dir.pop();
    let name = package.replace('-', "_");
    let dylib = if cfg!(target_os = "macos") {
        format!("lib{name}.dylib")
    } else {
        format!("lib{name}.so")
    };
    let dylib = dir.join(dylib);
    let os = env::var("CARGO_CFG_TARGET_OS")?;
    let os = match os.as_str() {
        "macos" => "darwin",
        "linux" => "linux",
        _ => {
            panic!("unsupported target OS '{os}'");
        }
    };
    let arch = env::var("CARGO_CFG_TARGET_ARCH")?;
    let arch = match arch.as_str() {
        "aarch64" => {
            if os == "darwin" {
                "arm64"
            } else {
                arch.as_str()
            }
        }
        "x86_64" => arch.as_str(),
        _ => {
            panic!("unsupported target architecture '{arch}'");
        }
    };
    let new_name = lib_dir.join(format!("lib{name}.{os}-{arch}.so"));

    os::unix::fs::symlink(dylib, &new_name)?;

    // If needed, generate a `__load__.zeek` from `scripts` entry under
    // `[package.metadata.zeek_plugin]` in `Cargo.toml`.
    if let Some((manifest_path, zeek_plugin)) = metadata(package)
        && let Some(scripts) = zeek_plugin.scripts
    {
        let bif_dir = lib_dir.join("bif");
        fs::create_dir(&bif_dir)?;

        let mut load = fs::File::create_new(bif_dir.join("__load__.zeek"))?;

        for f in scripts {
            let path = manifest_path.join(f);
            let contents = read_to_string(path)?;
            load.write_all(contents.as_bytes())?;
        }
    }

    Ok(())
}

#[derive(Debug, Deserialize)]
struct Metadata {
    zeek_plugin: Option<ZeekPlugin>,
}

#[derive(Debug, Deserialize)]
struct ZeekPlugin {
    scripts: Option<BTreeSet<String>>,
}

fn metadata(package: &str) -> Option<(Utf8PathBuf, ZeekPlugin)> {
    let metadata = MetadataCommand::new().no_deps().exec().ok()?;
    let package = metadata
        .workspace_packages()
        .into_iter()
        .find(|p| p.name == package)
        .ok_or_else(|| anyhow!("unknown package"))
        .ok()?;

    let manifest = Manifest::<Metadata>::from_path_with_metadata(&package.manifest_path).ok()?;

    Some((
        package.manifest_path.parent()?.to_path_buf(),
        manifest.package?.metadata?.zeek_plugin?,
    ))
}
