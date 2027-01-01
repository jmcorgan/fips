//! Tests for `../names.rs`: which name wins, and what each change leaves.

use super::*;
use crate::Identity;
use crate::testutil::make_node_addr;
use std::time::{Duration, SystemTime};

/// A host map holding `name` for `id`.
fn one_entry(name: &str, id: &Identity) -> HostMap {
    let mut map = HostMap::new();
    map.insert(name, &id.npub()).unwrap();
    map
}

/// Names over `base` and a hosts file that does not exist.
fn names(base: HostMap) -> Names {
    Names::new(base, PathBuf::from("/nonexistent/hosts"))
}

#[test]
fn a_hostname_wins_over_the_display_name_which_alias_still_gives() {
    let id = Identity::generate();
    let addr = *id.node_addr();
    let mut names = names(one_entry("host", &id));
    assert_eq!(names.alias(&addr), None, "defect: a display name not given");

    names.set_alias(addr, "given".to_string());
    assert_eq!(
        names.known(&addr).as_deref(),
        Some("host"),
        "defect: the hostname is not the name shown"
    );
    assert_eq!(
        names.alias(&addr).map(String::as_str),
        Some("given"),
        "defect: the host map answers for the display name"
    );

    names.forget(&addr);
    assert_eq!(names.alias(&addr), None, "defect: the name was kept");
    assert_eq!(
        names.known(&addr).as_deref(),
        Some("host"),
        "defect: forgetting the display name took the hostname"
    );
}

#[test]
fn a_node_with_no_hostname_is_known_by_its_display_name_until_it_is_forgotten() {
    let addr = make_node_addr(1);
    let mut names = names(HostMap::new());
    assert_eq!(names.known(&addr), None);

    names.set_alias(addr, "first".to_string());
    names.set_alias(addr, "second".to_string());
    assert_eq!(names.known(&addr).as_deref(), Some("second"));
    assert_eq!(names.known(&make_node_addr(2)), None, "defect: a stranger");

    names.forget(&addr);
    assert_eq!(names.known(&addr), None);
}

#[test]
fn a_fill_gives_a_name_only_where_there_is_none() {
    let addr = make_node_addr(1);
    let mut names = names(HostMap::new());
    names.fill_alias(addr, || "filled".to_string());
    names.fill_alias(addr, || panic!("defect: a name was made and not used"));
    assert_eq!(names.alias(&addr).map(String::as_str), Some("filled"));
    assert_eq!(names.aliases().len(), 1);
}

#[tokio::test]
async fn a_rebase_and_a_reload_change_the_host_map_and_leave_the_display_names() {
    let [before, after, listed] = std::array::from_fn(|_| Identity::generate());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hosts");
    let mut names = Names::new(one_entry("before", &before), path.clone());
    for id in [&before, &after, &listed] {
        names.set_alias(*id.node_addr(), "given".to_string());
    }
    assert!(
        !names.reload().await,
        "precondition: there is no hosts file"
    );

    names.rebase(one_entry("after", &after));
    assert_eq!(names.npub("before"), None, "defect: the old base stayed");
    assert_eq!(names.npub("after"), Some(after.npub()));

    std::fs::write(&path, format!("listed {}\n", listed.npub())).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(60))
        .unwrap();
    assert!(names.reload().await, "defect: a new hosts file is not read");
    assert!(!names.reload().await, "defect: an unchanged file is read");
    assert_eq!(names.npub("after"), Some(after.npub()), "the base stays");

    let shown = |id: &Identity| names.known(id.node_addr());
    assert_eq!(shown(&before).as_deref(), Some("given"));
    assert_eq!(shown(&after).as_deref(), Some("after"));
    assert_eq!(shown(&listed).as_deref(), Some("listed"));
    assert_eq!(names.aliases().len(), 3, "defect: a display name was lost");
}
