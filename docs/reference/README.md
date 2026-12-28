# Reference

Information-oriented technical descriptions for lookup on demand.
Reference content describes *what is*: wire formats, configuration
keys, command-line flags, control-socket commands, default values,
file paths, exit codes. It is consulted, not read end-to-end.

Reference is austere by design: minimal narrative, no opinions, no
guidance on when to use a feature. The "why" lives in design/; the
"how do I accomplish X" lives in how-to/.

## Available Reference

| Document | Scope |
| -------- | ----- |
| [wire-formats.md](wire-formats.md) | All FMP and FSP message byte layouts, encapsulation walkthrough |
| [configuration.md](configuration.md) | Full YAML configuration reference for the daemon and gateway |
| [dns.md](dns.md) | `.fips` DNS: name and npub forms, response codes, dropped datagrams, TTLs, and which queries each bind address answers, for the daemon and the gateway |
| [security.md](security.md) | nftables baseline and drop-ins, cryptographic primitives, key material in memory, rekey defaults, replay window, peer ACL, filesystem permissions, local control clients, native datagram API exposure, threat-resistance matrix, default network exposures by transport |
| [nostr-events.md](nostr-events.md) | Kind 37195 advert, Kind 21059 traversal signaling, Kind 10050 inbox relays |
| [transports.md](transports.md) | Per-transport statistics counter inventory |
| [metrics.md](metrics.md) | `fipsctl stats metrics` counter families: every counter, whether it is read live or as of the last tick, and what a sustained rate means |
| [control-socket.md](control-socket.md) | Line-delimited JSON control protocol for the daemon and gateway, and the IPv6 adapter's status socket |
| [native-api.md](native-api.md) | Native datagram API: the Rust surface, addressing and ports, errno table, ceilings, line protocol, command reference |
| [cli-fips.md](cli-fips.md) | `fips` daemon CLI: options, exit codes, environment, files |
| [cli-fipsctl.md](cli-fipsctl.md) | `fipsctl` control-client: subcommands, options, exit codes, environment, files |
| [cli-fipstop.md](cli-fipstop.md) | `fipstop` live-status TUI: options, tabs, keybindings, exit codes, environment, files |
| [cli-fips-gateway.md](cli-fips-gateway.md) | `fips-gateway` service CLI: options, configuration, exit codes, environment, files, control socket |
| [packages.md](packages.md) | Package formats: how each one upgrades, the artifacts each ships, install, upgrade and removal, installed paths, services, version strings, what a removal keeps, restart backoff, `fips-dns`, dependencies and log rotation |

## Figures

[diagrams/](diagrams/) holds the SVG byte-layout figures for the FMP and
FSP messages that [wire-formats.md](wire-formats.md) embeds. Its README
lists each figure. The `fipsctl probe` figure in
[cli-fipsctl.md](cli-fipsctl.md) lives in `../design/diagrams/`.
