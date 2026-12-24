//! Output whose reader has gone.

use super::{print_response, write_out};
use std::process::{Command, Stdio};

#[test]
fn output_to_a_pipe_whose_reader_has_gone_is_dropped_without_an_error() {
    let (reader, mut writer) = std::io::pipe().expect("make a pipe");
    drop(reader);
    for _ in 0..2 {
        let wrote = write_out(&mut writer, format_args!("version 1\n"));
        assert!(wrote.is_ok(), "{wrote:?}");
    }
}

#[test]
fn an_output_error_other_than_a_gone_reader_is_reported() {
    let mut full: &mut [u8] = &mut [0; 4];
    assert!(write_out(&mut full, format_args!("version 1\n")).is_err());
}

#[test]
fn output_reaches_a_reader_unchanged() {
    let mut out = Vec::new();
    write_out(&mut out, format_args!("{}\n", "version 1")).unwrap();
    assert_eq!(out, b"version 1\n");
}

/// Set in the copy of the test binary that prints the error.
const CHILD: &str = "FIPSCTL_PIPE_CHILD";

#[test]
fn an_error_whose_reader_has_gone_leaves_the_exit_status_the_command_earned() {
    if std::env::var_os(CHILD).is_some() {
        print_response(&serde_json::json!({"status": "error", "message": "refused"}));
        unreachable!("an error reply ends the program");
    }
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    drop(reader);
    let name =
        "pipe_tests::an_error_whose_reader_has_gone_leaves_the_exit_status_the_command_earned";
    let status = Command::new(std::env::current_exe().expect("the test binary's path"))
        .args([name, "--exact", "--nocapture"])
        .env(CHILD, "1")
        .stdout(Stdio::null())
        .stderr(writer)
        .status()
        .expect("run the test binary");
    assert_eq!(status.code(), Some(1), "101 is a panic");
}
