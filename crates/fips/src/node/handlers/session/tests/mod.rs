//! The target this directory's lines are logged under.

use crate::node::Node;
use crate::node::tests::survivors::{label, sources};
use crate::{Config, Identity};
use std::path::Path;

/// The files below the directory's root module log under its name and not
/// under their own.
#[tokio::test]
async fn a_line_logged_in_a_file_of_the_directory_names_the_directorys_module() {
    let mut node = Node::new(Config::new()).expect("a node");
    let [one, two] = [0; 2].map(|_| Identity::generate());
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    // `open.rs`: no route, so the attempt beside the peer's setups fails.
    node.initiate_behind_candidates(*one.node_addr(), one.pubkey_full())
        .await;
    // `mod.rs`: a payload shorter than its prefix.
    node.handle_session_payload(one.node_addr(), two.node_addr(), &[0], 1280, false)
        .await;
    drop(guard);
    for line in [
        "Session holds only the peer's setups, initiating our own beside them",
        "Session payload too short for FSP prefix",
    ] {
        assert_eq!(
            logs.targets(line),
            ["fips::node::handlers::session"],
            "defect: the module {line:?} is logged under"
        );
    }
}

/// The uses of `tracing` in the code of `source`, by line.
fn uses(source: &str) -> Vec<usize> {
    fips_core::proto::rekey::code_idents(source)
        .into_iter()
        .filter(|(_, word)| word == "tracing")
        .map(|(line, _)| line)
        .collect()
}

/// Only the root module names `tracing`, in the macros that set the target. A
/// file that imported a macro of its own would log under its own module.
#[test]
fn no_file_of_the_directory_but_its_root_names_tracing_and_the_scan_finds_a_planted_import() {
    assert_eq!(
        uses("// tracing\nuse tracing::debug;\nfn f() { tracing::warn!(\"x\") }\n"),
        [2, 3],
        "the scan finds an import and a path, and not a comment"
    );
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/node/handlers/session");
    let mut files = Vec::new();
    sources(&dir, &mut files);
    let mut named = Vec::new();
    for path in &files {
        let source = std::fs::read_to_string(path).expect("the source file reads");
        if !uses(&source).is_empty() {
            named.push(label(&dir, path));
        }
    }
    assert!(files.len() > 1, "the scan reads the directory");
    assert_eq!(named, ["mod.rs"], "defect: the files that name tracing");
}
