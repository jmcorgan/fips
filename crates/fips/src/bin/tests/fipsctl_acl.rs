//! `fipsctl acl`: the unbar subcommand parses with its peer and asks the
//! daemon's `unbar` command for that peer's npub, and `show` asks for
//! `show_acl`, through the request builder `main` uses.

use super::*;

#[test]
fn test_cli_parses_acl_unbar() {
    let npub = Identity::generate().npub();
    let cli = Cli::try_parse_from(["fipsctl", "acl", "unbar", &npub]).unwrap();
    let Commands::Acl {
        what: AclCommands::Unbar { peer },
    } = &cli.command
    else {
        panic!(
            "acl unbar parses as the unbar subcommand: {:?}",
            cli.command
        );
    };
    assert_eq!(peer, &npub);
    assert_eq!(
        AclCommands::Unbar { peer: npub.clone() }.command_name(),
        "unbar"
    );
}

#[test]
fn acl_unbar_asks_the_daemon_to_unbar_the_peers_npub() {
    let npub = Identity::generate().npub();
    let req = acl_request(&AclCommands::Unbar { peer: npub.clone() });
    let v: serde_json::Value = serde_json::from_str(req.trim()).unwrap();
    assert_eq!(v["command"], "unbar");
    assert_eq!(v["params"]["npub"], npub.as_str());
}

#[test]
fn acl_show_asks_the_daemon_for_show_acl_with_no_params() {
    let req = acl_request(&AclCommands::Show);
    let v: serde_json::Value = serde_json::from_str(req.trim()).unwrap();
    assert_eq!(v["command"], "show_acl");
    assert!(v.get("params").is_none());
}
