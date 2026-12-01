//! The repository checks, one file per subject.

use std::path::{Path, PathBuf};

mod openwrt_config;
mod packaging;
mod settle_rules;

/// The repository's top directory, two levels above this crate's own
/// (`crates/repo-checks`). It must hold the workspace manifest, so a wrong
/// root fails here, by name, instead of leaving every check reading nothing.
fn repo_root() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let manifest = root.join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest)
        .unwrap_or_else(|e| panic!("{}: {e}", manifest.display()));
    assert!(
        text.lines().any(|l| l.trim_end() == "[workspace]"),
        "{} is not the workspace manifest, so {} is not the repository root",
        manifest.display(),
        root.display()
    );
    root
}
