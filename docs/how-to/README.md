# How-To Guides

Task-oriented, step-by-step recipes for operators with a specific
goal in mind. Each guide assumes the reader already knows what FIPS
is and wants to get a particular thing done — enable a feature,
deploy a component, troubleshoot a class of problem.

How-to guides do not teach concepts (that is the role of design/)
and do not enumerate options (that is the role of reference/). They
take the reader along the shortest correct path from "I want to do
X" to "X is done".

## Available Guides

| Guide | Goal |
| ----- | ---- |
| [enable-mesh-firewall.md](enable-mesh-firewall.md) | Activate the default-deny nftables baseline on `fips0`, and merge a new baseline after an upgrade |
| [enable-nostr-discovery.md](enable-nostr-discovery.md) | Turn on Nostr-mediated discovery (3 capabilities — resolve, advertise, open — across 5 scenarios), and find peers on the local network by mDNS |
| [deploy-tor-onion.md](deploy-tor-onion.md) | Run a Tor onion service for inbound FIPS connections |
| [tune-udp-buffers.md](tune-udp-buffers.md) | Set host sysctls so FIPS UDP sockets don't get clamped, and diagnose frames dropped at an Ethernet transport's socket |
| [tune-file-descriptors.md](tune-file-descriptors.md) | Raise `RLIMIT_NOFILE` so a busy node doesn't exhaust file descriptors (`EMFILE`) as peer count grows |
| [run-as-unprivileged-user.md](run-as-unprivileged-user.md) | Run the daemon under a dedicated unprivileged service account (drops the default-root posture) |
| [deploy-gateway.md](deploy-gateway.md) | Manually deploy `fips-gateway` on a non-OpenWrt Linux host (LAN-to-mesh outbound + mesh-to-LAN inbound port-forwards). For the OpenWrt path, see the gateway tutorial. |
| [troubleshoot-gateway.md](troubleshoot-gateway.md) | Diagnostic recipes for the gateway, organised by half (outbound, inbound, common) |
| [persistent-identity.md](persistent-identity.md) | Provision a stable Nostr keypair so the node keeps the same npub across restarts |
| [host-aliases.md](host-aliases.md) | Use shortnames (`test-us01.fips`, `my-laptop.fips`) instead of full npubs by editing `/etc/fips/hosts` or setting peer aliases |
| [set-up-bluetooth-peer.md](set-up-bluetooth-peer.md) | Configure a Bluetooth Low Energy peer link |
| [set-up-80211s-mesh-backhaul.md](set-up-80211s-mesh-backhaul.md) | Link OpenWrt FIPS routers over an open 802.11s radio backhaul (FIPS provides encryption, authentication, and routing) |
| [set-up-open-access-ssid.md](set-up-open-access-ssid.md) | Broadcast the open `!FIPS` access SSID so phones and laptops roam onto the mesh (one ESS: save once, roam every FIPS router) |
| [bind-transports-to-interfaces.md](bind-transports-to-interfaces.md) | Bind UDP and Ethernet transports to named interfaces |
| [configure-multipath.md](configure-multipath.md) | Give a node a second path to a peer, rank its transports with `role`, keep a peering to one kind of network (`mix_kinds`, `kind`), pin a link, add a path with `fipsctl connect`, turn multipath off, and see what a v0.5.x peer sees |
| [diagnose-reachability.md](diagnose-reachability.md) | Find out whether one node can reach another, by what route, and why not: `fipsctl probe`, peers versus sessions, rerolled identities, relay ACLs and `.fips` name resolution |
| [diagnose-path-switching.md](diagnose-path-switching.md) | Find out which path carries a link and why: `fipsctl path show`, the `Path switched` and `Path state changed` lines, a candidate that never becomes a path, a pin not in force, a lagging `transport_addr`, the "peer kept" warning, and a link that stays on Wi-Fi under load |
| [diagnose-nostr-traversal.md](diagnose-nostr-traversal.md) | Find the step at which a Nostr NAT traversal to a `udp:nat` peer failed: the offer, the answer, the relays or the hole punch |
| [read-handshake-and-rekey-logs.md](read-handshake-and-rekey-logs.md) | Read the debug lines of a link's handshake and rekeys, and match the logs of the two nodes |
| [diagnose-mtu-issues.md](diagnose-mtu-issues.md) | Triage MTU-shaped failures: a narrow network under a link, paths under 1280 bytes, peers with different MTUs, refused announcements, and the imposters (bufferbloat, transport saturation) |
| [troubleshoot-tun.md](troubleshoot-tun.md) | Find out why the TUN did not come up (`tun_state: failed`), or why packets do not get through one that did: routes, a refused source address, `Host not reading` |
| [monitor-a-node-with-metrics.md](monitor-a-node-with-metrics.md) | Poll a node's health and counters with `fipsctl`, turn them into rates, and choose what to alert on |
| [manage-daemon-logs.md](manage-daemon-logs.md) | Find the daemon's log, limit the space it takes, let the daemon keep and roll its own file, and choose what is logged |
| [use-the-native-datagram-api.md](use-the-native-datagram-api.md) | Enable the experimental native datagram API and write a program that sends and receives datagrams by pubkey and port (no IPv6 emulation, no TUN). Read the `fips` group warning first |
| [write-a-native-api-client.md](write-a-native-api-client.md) | Speak the native datagram API's line protocol directly from C, Python or Go, where there is no client library |
| [serve-many-peers-on-one-thread.md](serve-many-peers-on-one-thread.md) | Handle every native API flow from one `poll` loop instead of a thread per peer |
| [migrate-an-embedder-to-v0.6.md](migrate-an-embedder-to-v0.6.md) | Move code that uses the `fips` library crate to v0.6.0: the core types' new import paths, then each other change that can stop it building or change what it does, and what to do |
| [migrate-an-embedder-to-v0.7.md](migrate-an-embedder-to-v0.7.md) | Move code that uses the `fips` library crate from v0.6 to v0.7.0: each change that can stop it building or change what it does, and what to do |
| [push-network-changes-from-an-embedder.md](push-network-changes-from-an-embedder.md) | Have an Android or iOS app that embeds the `fips` library tell its node when the phone's network moves |
| [build-fips-core-for-bare-metal.md](build-fips-core-for-bare-metal.md) | Add the `fips-core` crate to microcontroller firmware and run a link handshake as a check |
| [upgrade-a-node-to-v0.6.md](upgrade-a-node-to-v0.6.md) | Move a node that runs the `fips` daemon from v0.5.x to v0.6.0: the settings it now refuses or runs differently, changed peering behaviour, renamed log targets and socket fields, the mesh firewall merge, and the OpenWrt steps |
| [run-on-fedora-or-rhel.md](run-on-fedora-or-rhel.md) | Install the `fips-mesh` RPM, open the transport ports in firewalld, let the mesh firewall police `fips0`, and get `.fips` names resolving on RHEL 9 |
| [run-on-windows.md](run-on-windows.md) | Install the Windows service with Wintun, configure and check it, reach a node without system `.fips` resolution, and move files out of `\etc\fips` |
| [put-a-pfsense-firewall-on-the-mesh.md](put-a-pfsense-firewall-on-the-mesh.md) | Choose and install the pfSense package, wire `.fips` into the DNS Resolver, check that traffic passes, and allow inbound connections |
| [verify-downloads.md](verify-downloads.md) | Check a release download against its OpenPGP signature and checksums, and the source tarball against its tag |
