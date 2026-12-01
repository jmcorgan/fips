use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    // Git commit hash (short)
    let git_hash = git(&["rev-parse", "--short=10", "HEAD"]).unwrap_or_default();
    println!("cargo:rustc-env=FIPS_GIT_HASH={git_hash}");

    // Dirty working tree
    let dirty = git(&["status", "--porcelain"])
        .map(|out| !out.is_empty())
        .unwrap_or(false);
    if dirty {
        println!("cargo:rustc-env=FIPS_GIT_DIRTY=-dirty");
    } else {
        println!("cargo:rustc-env=FIPS_GIT_DIRTY=");
    }

    // Build target triple
    if let Ok(target) = std::env::var("TARGET") {
        println!("cargo:rustc-env=FIPS_TARGET={target}");
    }

    // Rebuild when commits change
    watch_head();

    // Support reproducible builds (Debian packaging)
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");

    // bluer/BlueZ is glibc-linux only: musl cross-compiles (OpenWrt) can't
    // satisfy libdbus-sys's pkg-config cross-compile requirement, and musl
    // router targets don't run BlueZ by default anyway.
    println!("cargo:rustc-check-cfg=cfg(bluer_available)");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let bluer_available = target_os == "linux" && target_env != "musl";
    if bluer_available {
        println!("cargo:rustc-cfg=bluer_available");
    }

    // Whether the BLE transport is compiled at all.
    //
    // This is the set of platforms that have a concrete `BleIo` backend, not
    // the set that could plausibly have one. A platform listed here with no
    // backend behind it does not get "BLE, degraded" — it gets an in-memory
    // transport that starts, reports itself up and never peers, with no error
    // anywhere. Add a platform here only in the same change that adds its
    // backend; `transport::ble` carries a compile-time tripwire that refuses
    // a build where the two disagree.
    println!("cargo:rustc-check-cfg=cfg(ble_available)");
    if bluer_available || target_os == "android" || target_os == "macos" {
        println!("cargo:rustc-cfg=ble_available");
    }

    // A lib test of the node (`node::tests::settle::explore`) checks its map
    // of pinned defects against the repository's inventory of ignored tests,
    // which the published crate does not carry. It compiles only under
    // `fips_repo_inventory`, set by `repo_inventory`.
    println!("cargo:rustc-check-cfg=cfg(fips_repo_inventory)");
    repo_inventory();

    // CoreBluetooth is privacy-gated (TCC). A process that touches it without
    // an `NSBluetoothAlwaysUsageDescription` in its Info.plist is killed on
    // the spot, and a bare executable has no bundle to carry one — so embed
    // the plist in the binary's `__TEXT,__info_plist` section, where the OS
    // looks for an unbundled tool's.
    if target_os == "macos" {
        let plist =
            std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("Info.plist");
        println!("cargo:rerun-if-changed={}", plist.display());
        println!(
            "cargo:rustc-link-arg-bin=fips=-Wl,-sectcreate,__TEXT,__info_plist,{}",
            plist.display()
        );
    }
}

/// Set `fips_repo_inventory` when this package is the repository's
/// `crates/fips` and the repository's inventory of ignored tests,
/// `testing/ignored-tests.txt` in the workspace two levels up, is present.
///
/// In the repository a missing inventory fails the build, so the test that
/// reads it is never dropped without a word. The repository is recognised by
/// the workspace manifest two levels up whose `crates/fips` is this
/// directory: a published crate has no such workspace, and one unpacked
/// beside another project's manifest (in a `vendor/` directory, say) is not
/// that project's `crates/fips`. There the `cfg` stays unset and the test is
/// absent.
fn repo_inventory() {
    let Some(manifest) = std::env::var_os("CARGO_MANIFEST_DIR") else {
        return;
    };
    let dir = Path::new(&manifest);
    let Some(root) = dir.parent().and_then(Path::parent) else {
        return;
    };
    let is_member = match (
        std::fs::canonicalize(root.join("crates/fips")),
        std::fs::canonicalize(dir),
    ) {
        (Ok(member), Ok(dir)) => member == dir,
        _ => false,
    };
    if !root.join("Cargo.toml").is_file() || !is_member {
        return;
    }
    let inventory = root.join("testing/ignored-tests.txt");
    // Watched while missing too: cargo counts a missing path as changed, so
    // the script reruns, and fails again, until the inventory is back.
    rerun_if_changed(&inventory);
    if !inventory.is_file() {
        panic!(
            "{} is missing: this is the repository's crates/fips (the workspace \
             manifest is at {}), and a lib test of the node reads that inventory. \
             Restore it rather than building without the test.",
            inventory.display(),
            root.join("Cargo.toml").display()
        );
    }
    println!("cargo:rustc-cfg=fips_repo_inventory");
}

/// Run git in the package directory and return its trimmed output, or `None`
/// when git is absent or fails.
fn git(args: &[&str]) -> Option<String> {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Resolve a path inside the git directory, as `git rev-parse --git-path`
/// maps it: per-worktree files such as `HEAD` to the worktree's own git
/// directory, shared ones such as refs to the common directory.
fn git_path(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(git(&["rev-parse", "--git-path", name])?);
    let root = std::env::var_os("CARGO_MANIFEST_DIR")?;
    Some(Path::new(&root).join(path))
}

/// Ask cargo to rerun this script when `path` changes.
fn rerun_if_changed(path: &Path) {
    println!("cargo:rerun-if-changed={}", path.display());
}

/// Emit rerun triggers that fire when the tree moves to another commit.
///
/// The paths come from git, because `.git` is a directory in a normal
/// checkout but a file in a worktree. Only paths that exist are emitted:
/// cargo counts a missing one as changed, which would rerun the script, and
/// recompile this crate, on every build. When git cannot name them, the
/// checkout's own git metadata is watched instead (`watch_dotgit`).
fn watch_head() {
    // A detached HEAD holds the commit itself, so this file alone covers it.
    let Some(head) = git_path("HEAD").filter(|p| p.is_file()) else {
        watch_dotgit();
        return;
    };
    rerun_if_changed(&head);

    let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) else {
        return;
    };
    let Some(loose) = git_path(&branch) else {
        return;
    };
    if loose.is_file() {
        // A commit rewrites the loose ref.
        rerun_if_changed(&loose);
        return;
    }
    // The branch is packed. The next commit on it writes a loose ref, which
    // changes the nearest directory that exists on the way to it.
    if let Some(refs) = git_path("refs") {
        let dir = loose
            .ancestors()
            .skip(1)
            .take_while(|p| p.starts_with(&refs))
            .find(|p| p.is_dir());
        if let Some(dir) = dir {
            rerun_if_changed(dir);
        }
    }
    for name in ["packed-refs", "reftable"] {
        if let Some(path) = git_path(name).filter(|p| p.exists()) {
            rerun_if_changed(&path);
        }
    }
}

/// Watch the checkout's git metadata when git cannot say where HEAD is:
/// git is absent, refuses the repository (over dubious ownership, say), or
/// predates `--git-path`. The revision is then empty, and without a watch it
/// would stay empty in this target directory until build.rs changed,
/// however many commits followed, because nothing would rerun the script.
///
/// In a normal checkout `.git` is the git directory, and cargo watches a
/// directory by its newest file, so a commit, checkout or index write reruns
/// the script. In a worktree `.git` is a file whose `gitdir:` line names the
/// worktree's own git directory, which holds its HEAD, index and reflog, so
/// that directory is watched, when it is visible. A container that mounts a
/// worktree without its git directory sees neither, and nothing is watched:
/// git there cannot read a revision either. With no `.git` at all (a source
/// tarball or a published crate) there is no commit to track.
///
/// The package sits below the checkout's top (in `crates/`), so `.git` is
/// looked for in the package directory and each directory above it, and the
/// nearest one is the checkout's.
fn watch_dotgit() {
    let Some(manifest) = std::env::var_os("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Some(root) = Path::new(&manifest)
        .ancestors()
        .find(|dir| dir.join(".git").exists())
    else {
        return;
    };
    let dotgit = root.join(".git");
    if dotgit.is_dir() {
        rerun_if_changed(&dotgit);
        return;
    }
    let Ok(text) = std::fs::read_to_string(&dotgit) else {
        return;
    };
    let Some(gitdir) = text
        .lines()
        .find_map(|line| line.strip_prefix("gitdir:"))
        .map(|dir| root.join(dir.trim()))
    else {
        return;
    };
    if gitdir.is_dir() {
        rerun_if_changed(&gitdir);
    }
}
