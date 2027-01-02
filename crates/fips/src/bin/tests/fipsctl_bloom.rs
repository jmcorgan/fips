//! What `fipsctl bloom find` asks the daemon: the addresses given as arguments
//! and the ones read from a file, and what it refuses before asking. Opens no
//! socket, so it runs on every platform.

use super::*;
use serde_json::{Value, json};

/// Two node addresses, and the npub of a node with its address.
const A: &str = "00112233445566778899aabbccddeeff";
const B: &str = "ffeeddccbbaa99887766554433221100";

fn npub() -> (String, String) {
    let identity = Identity::generate();
    (identity.npub(), identity.node_addr().to_string())
}

/// What `fipsctl bloom <args>` asks, or its error.
fn request_for(args: &[&str]) -> Result<Value, String> {
    let cli =
        Cli::try_parse_from(["fipsctl", "bloom"].iter().chain(args)).map_err(|e| e.to_string())?;
    let Commands::Bloom { what } = &cli.command else {
        panic!("fipsctl bloom {args:?} is not a bloom command");
    };
    let line = bloom_request(what)?;
    assert!(line.ends_with('\n'), "a request is one line");
    Ok(serde_json::from_str(line.trim_end()).expect("the request is JSON"))
}

/// The addresses read from `input` after `args`.
fn read(args: &[&str], input: &str) -> Result<Vec<String>, String> {
    let args: Vec<String> = args.iter().map(ToString::to_string).collect();
    find_addrs(&args, "list", input.as_bytes())
}

#[test]
fn npubs_and_node_addresses_given_as_arguments_are_asked_for_in_their_order() {
    let (npub, addr) = npub();
    assert_eq!(
        request_for(&["find", A, &npub, B]),
        Ok(json!({ "command": "bloom_find", "params": { "addresses": [A, addr, B] } }))
    );
}

#[test]
fn a_file_is_read_one_address_a_line_after_the_arguments() {
    let (npub, addr) = npub();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nodes");
    std::fs::write(&path, format!("{npub}\n{B}\n")).unwrap();
    let path = path.to_str().unwrap();
    for args in [["find", A, "--file", path], ["find", "-f", path, A]] {
        let request = request_for(&args).unwrap();
        assert_eq!(request["params"]["addresses"], json!([A, addr, B]));
    }
    let request = request_for(&["find", "-f", path]).unwrap();
    assert_eq!(request["params"]["addresses"], json!([addr, B]));
}

#[test]
fn a_dash_names_standard_input_and_not_a_file() {
    let what = |file: &str| match Cli::try_parse_from(["fipsctl", "bloom", "find", "-f", file])
        .unwrap()
        .command
    {
        Commands::Bloom {
            what: BloomCommands::Find { file, .. },
        } => file,
        other => panic!("{other:?}"),
    };
    assert_eq!(what("-"), Some(PathBuf::from("-")));
    // The test runner's own standard input is not to be read here, so this runs
    // the test binary again with one of its own.
    if std::env::var_os(CHILD).is_some() {
        let request = request_for(&["find", "-f", "-"]).unwrap();
        assert_eq!(request["params"]["addresses"], json!([A, B]));
        return;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["bloom_tests::a_dash_names_standard_input_and_not_a_file"])
        .env(CHILD, "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{A}\n{B}\n").as_bytes()).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("1 passed"), "the child ran the test: {text}");
}

/// Set in the environment of the test binary when it is run for its standard
/// input.
const CHILD: &str = "FIPSCTL_BLOOM_TEST_CHILD";

#[test]
fn empty_lines_comments_and_spaces_around_an_address_are_skipped() {
    let input = format!("# nodes\n\n  {A}\t\r\n   # more\n{B}");
    assert_eq!(read(&[], &input), Ok(vec![A.to_string(), B.to_string()]));
}

#[test]
fn a_line_that_is_no_address_is_refused_by_its_number_and_an_argument_by_its_text() {
    let why = "neither an npub nor a node address of 32 hex digits";
    assert_eq!(
        read(&[], &format!("# nodes\n{A}\nnobody\n{B}\n")),
        Err(format!("list, line 3: \"nobody\": {why}"))
    );
    assert_eq!(read(&[A, "nobody"], B), Err(format!("\"nobody\": {why}")));
}

#[test]
fn no_address_at_all_is_refused() {
    let e = request_for(&["find"]).unwrap_err();
    assert!(e.contains("required arguments were not provided"), "{e}");
    assert_eq!(read(&[], "# none\n"), Err("no address in list".to_string()));
}

#[test]
fn a_file_that_cannot_be_read_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent");
    let path = path.to_str().unwrap();
    let e = request_for(&["find", "-f", path]).unwrap_err();
    assert!(e.starts_with(&format!("cannot read {path}: ")), "{e}");
    let e = find_addrs(&[], "list", &b"\xff\xfe\n"[..]).unwrap_err();
    assert!(e.starts_with("cannot read list: "), "{e}");
}

#[test]
fn arguments_and_file_together_are_4096_addresses_at_most() {
    let lines = |n: usize| format!("{B}\n").repeat(n);
    assert_eq!(read(&[A], &lines(4095)).map(|a| a.len()), Ok(4096));
    assert_eq!(
        read(&[A], &lines(4096)),
        Err("list, line 4096: more than 4096 addresses, the most one request takes".to_string())
    );
}
