//! An `AF_PACKET` open that fails closes the socket it had made.

use super::*;

#[test]
fn invalid_interface_does_not_leak_socket() {
    const CHILD: &str = "FIPS_TEST_PACKET_SOCKET_CHILD";
    if std::env::var_os(CHILD).is_none() {
        if PacketSocket::open("lo", 0x88b5).is_err() {
            // Unprivileged: every open fails at socket() before the paths
            // under test. Loud on a runner that claims privilege, so this
            // cannot go quiet.
            assert!(
                std::env::var_os("FIPS_TEST_PRIVILEGED").is_none(),
                "this runner declares FIPS_TEST_PRIVILEGED but cannot open a \
                 raw socket on lo: the descriptor leak check went unexercised"
            );
            return;
        }
        // Count descriptors in a separate process so concurrently running
        // tests cannot affect the result.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "transport::ethernet::backend::af_packet::tests::invalid_interface_does_not_leak_socket",
                "--include-ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        // libtest exits 0 when the filter selects nothing, so require
        // that the child actually ran this test.
        assert!(
            stdout.contains("1 passed"),
            "child did not run the test:\n{stdout}\n{stderr}"
        );
        return;
    }

    let open_fds = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let before = open_fds();
    for interface in ["fips-missing-interface", "invalid\0interface"] {
        for _ in 0..8 {
            let result = PacketSocket::open(interface, 0x88b5);
            let expected = match &result {
                Err(TransportError::InterfaceUnavailable { .. }) => true,
                Err(TransportError::StartFailed(message)) => {
                    message.starts_with("invalid interface name:")
                }
                _ => false,
            };
            assert!(
                expected,
                "unexpected result for {interface:?}: {:?}",
                result.as_ref().map(|_| "PacketSocket")
            );
        }
    }
    assert_eq!(open_fds(), before, "failed setup leaked a socket");
}
