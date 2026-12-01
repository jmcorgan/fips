//! The command lines this client writes, read back by the daemon's own
//! line reader and [`parse`](crate::native::protocol::parse): each is the
//! strict shape the daemon accepts, and parses as the command it was built
//! for.

use super::*;
use crate::control::protocol::Request;
use crate::native::protocol::{Command, Connect, Listen, parse};

/// Read one of this client's lines as the daemon does.
fn daemon_reads(line: &[u8]) -> Command {
    let line = line.strip_suffix(b"\n").expect("a line ends in a newline");
    let request: Request = serde_json::from_slice(line).expect("the daemon reads the line");
    parse(&request).expect("the daemon parses the command")
}

#[test]
fn the_connect_and_listen_lines_this_client_writes_parse_as_the_commands_they_were_built_for() {
    let key = pton("npub1sjlh2c3x9w7kjsqg2ay080n2lff2uvt325vpan33ke34rn8l5jcqawh57m").unwrap();
    assert_eq!(
        daemon_reads(&connect(&key, 4242, 5000)),
        Command::Connect(Connect {
            peer: ntop(&key),
            remote: 4242,
            local: Some(5000),
        })
    );
    assert_eq!(
        daemon_reads(&connect(&key, 4242, 0)),
        Command::Connect(Connect {
            peer: ntop(&key),
            remote: 4242,
            local: None,
        })
    );
    assert_eq!(
        daemon_reads(&listen(5000)),
        Command::Listen(Listen { local: Some(5000) })
    );
    assert_eq!(
        daemon_reads(&listen(0)),
        Command::Listen(Listen { local: None })
    );
}
