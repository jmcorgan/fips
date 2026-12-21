# NixOS Packaging

NixOS module and flake outputs for FIPS.

## Quick Start (flake consumers)

Add fips as a flake input and enable the service:

```nix
# flake.nix
{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    fips = {
      url = "github:jmcorgan/fips";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, fips, ... }@inputs: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      specialArgs = { inherit inputs; };
      modules = [
        ./configuration.nix
        fips.nixosModules.default     # ← import the module
        {
          services.fips.enable = true; # ← enable the daemon
        }
      ];
    };
  };
}
```

Apply with:

```sh
sudo nixos-rebuild switch --flake .#myhost
```

The module defaults its package to the flake's own build — no overlay
is needed. Apply `overlays.default` only if you want `pkgs.fips`
available elsewhere in your package set.

## Options

| Option | Type | Default | Description |
|---|---|---|---|
| `services.fips.enable` | bool | `false` | Enable the FIPS mesh network daemon |
| `services.fips.package` | package | flake's own build | The fips package (set automatically by `nixosModules.default`) |
| `services.fips.settings` | attrset or `null` | `null` | Declarative YAML configuration rendered to `/etc/fips/fips.yaml` via `environment.etc` (merged over active defaults; mutually exclusive with `configFile`) |
| `services.fips.configFile` | path or `null` | shipped default (when `settings` is `null`) | Default `fips.yaml` used to seed `/etc/fips/fips.yaml` on first run (seed-once mode) |
| `services.fips.persistentIdentity` | bool | `false` | Enable `node.identity.persistent: true` (in `settings` when declarative, or in the first-run seed) |
| `services.fips.identityKeyFile` | str or `null` | `null` | Absolute runtime path to a private key (bare nsec); provisions `/etc/fips/fips.key` every start |
| `services.fips.openFirewall` | bool | `true` | Open UDP 2121 + TCP 8443 |
| `services.fips.firewall.enable` | bool | `false` | Load the `fips0` mesh-interface nftables baseline (`fips-firewall.service`) |
| `services.fips.firewall.extraRules` | lines | `""` | nftables rule lines included in the baseline's inbound chain |
| `services.fips.firewall.extraForwardRules` | lines | `""` | nftables rule lines included in the baseline's forward chain (gateway port forwards) |
| `services.fips.dns.enable` | bool | `true` | Route `.fips` queries to the fips DNS responder via a systemd-resolved drop-in |
| `services.fips.gateway.enable` | bool | `false` | Enable the outbound LAN gateway (`fips-gateway.service`) |

## What it does

- Puts the `fips`, `fipsctl`, `fipstop`, and `fips-gateway` binaries on `PATH`
- Creates a `fips` group for control-socket access (add your user for
  non-sudo `fipsctl`/`fipstop`); it does not grant edit rights on
  `/etc/fips`
- Renders `/etc/fips/fips.yaml` declaratively when `services.fips.settings`
  is set, or seeds `/etc/fips/fips.yaml` on first run only when it is `null`
  (and seeds `/etc/fips/hosts` on first run) — never touching
  `/etc/fips/fips.key` unless `services.fips.identityKeyFile` is set
- Runs `fips` as a systemd service (`fips.service`) as `root:fips`
  (root is required for TUN interfaces and raw sockets)
- Routes `.fips` DNS queries to the fips responder on `[::1]:5354` via a
  systemd-resolved drop-in (enabled by default; disable with
  `services.fips.dns.enable = false`)
- Optionally loads the `fips0` mesh-interface nftables baseline
  (`services.fips.firewall.enable`, off by default)
- Optionally runs the outbound LAN gateway (`fips-gateway.service`)
- Opens firewall ports for UDP (2121) and TCP (8443) transports

## Design choices and gotchas

These are deliberate, but they will surprise an unprepared operator.
Read before relying on the module in production.

### 1. Identity is ephemeral by default

The shipped `fips.yaml` leaves `node.identity.persistent` commented
out, so **every service restart generates a new identity** — a new npub
and a new mesh IPv6. Peers will treat the node as brand new each time,
and any ACL or allowlist keyed to the old npub stops matching. On
NixOS this bites more often than you might expect: a flake update
changes the package, the unit restarts, and the identity churns — and
`Restart=on-failure` crash loops churn identities exactly when you
least want it.

Three persistent-identity workflows are supported without fighting the
operator:

1. **Secret-store identity (`identityKeyFile`)**:

   ```nix
   services.fips.identityKeyFile = "/run/secrets/fips/fips.key";
   ```

   The file must hold a bare bech32 nsec with a trailing newline,
   exactly as `fipsctl keygen` writes it. The module provisions
   `/etc/fips/fips.key` (`0600 root:root`) from it on every start
   (rotation propagates) and enables `node.identity.persistent: true`,
   so a rebuild — or a full reinstall from this configuration plus your
   secrets — reproduces the same identity. The path must be an absolute
   runtime secret path (sops-nix, agenix, ...), never a store path: the
   Nix store is world-readable, which is also why FIPS removed inline
   `node.identity.nsec` and this module offers no inline `nsec` option.
   Replacing an existing, different key backs the old one up beside the
   config (`fips.key.replaced-<timestamp>`, `0600 root:root`) and warns
   in the journal.

2. **Imperative / deploy-managed or auto-minted key (`persistentIdentity`)**:

   ```nix
   services.fips.persistentIdentity = true;
   ```

   (Or `services.fips.settings.node.identity.persistent = true;` in
   declarative mode.) Because `identityKeyFile` is left `null`, the
   module **never touches `/etc/fips/fips.key`**: an operator or deploy
   tool can pre-populate `/etc/fips/fips.key` (`0600`) or run
   `sudo fipsctl keygen` without NixOS overwriting it on rebuild, or
   leave it absent so the daemon mints a keypair on first start and
   keeps it across restarts and rebuilds. In seed-once mode,
   `persistentIdentity` only affects the initial seed; an already-seeded
   config is never rewritten.

3. **Manual edit in seed-once mode**: edit `/etc/fips/fips.yaml`
   directly and uncomment `node.identity.persistent: true`.

Recognizing the state you are in:

- The daemon logs `Using ephemeral identity (new keypair each start)`
  at info level on every ephemeral start — check `journalctl -u fips`.
- `fipsctl keygen` generates a keypair in `/etc/fips/` and prints the
  reminder to set `persistent: true`; it is the upstream-blessed way to
  mint an identity out-of-band (either directly on the host or for
  feeding a secrets store).
- A `fips.key` found in ephemeral mode is never destroyed or silently
  bypassed: the daemon refuses to start until you either enable
  `node.identity.persistent: true` or remove the key file. (Releases
  v0.5.2 to v0.5.4 moved the key aside to `fips.key.unused`; earlier
  releases wrote each start's ephemeral key to `fips.key`.)

The default matches the Debian/AUR packaging; the module does not
diverge from the shipped config unless you ask it to.

### 2. State lives in /etc/fips — breaking change from earlier revisions

Earlier revisions of this module kept `fips.yaml` and the identity keys
in `/var/lib/fips/`. Everything now lives in `/etc/fips/`, matching the
daemon's Linux system-config directory and the Debian layout. There is
**no automatic migration**: if `/var/lib/fips/fips.key` exists without
`/etc/fips/fips.key` (in either declarative or seed-once mode), or if
`/var/lib/fips/fips.yaml` exists without `/etc/fips/fips.yaml` in
seed-once mode, `fips.service` refuses to start rather than silently
minting a new config or identity. Before upgrading, copy the state
across:

```sh
sudo systemctl stop fips
sudo install -m 0600 -o root -g root /var/lib/fips/fips.yaml /etc/fips/fips.yaml
[ -e /var/lib/fips/fips.key ] &&
  sudo install -m 0600 -o root -g root /var/lib/fips/fips.key /etc/fips/fips.key
[ -e /var/lib/fips/fips.pub ] &&
  sudo install -m 0644 -o root -g root /var/lib/fips/fips.pub /etc/fips/fips.pub
sudo systemctl start fips
```

If the node runs the gateway (`services.fips.gateway.enable`), also run
`sudo systemctl start fips-gateway`: stopping `fips`, or a refused start
of it, leaves the gateway stopped, and starting `fips` does not start it
again.

(`fips.pub` is there for any node that has started; `fips.key` is
there if the node ran with `persistent: true`, or ran ephemeral on a
release before v0.5.2.) `install`
sets the owner and mode as it copies: earlier revisions seeded
`fips.yaml` as `0664 root:fips`, and a copy that keeps the old mode
would leave the config writable by the `fips` group. `fips.service`
also tightens a `/etc/fips/fips.yaml` it finds as `root:fips 664`, and a
`root:fips` `fips.key` with any group or other permission, to
`0600 root:root` at start, and logs each change. Remove the leftover
`/var/lib/fips` once the node is healthy.

### 3. systemd-resolved is presupposed, not forced

`services.fips.dns.enable = true` (the default) installs an additive
systemd-resolved drop-in (`/etc/systemd/dns-delegate.d/fips.dns-delegate`
on systemd ≥ 258, falling back to `/etc/systemd/resolved.conf.d/fips.conf`
on older releases) and adds a `restartTriggers` entry to
`systemd-resolved.service` — but it does **not** enable
systemd-resolved, so an operator's own resolver choice is left
undisturbed. Consequences:

- When `services.resolved.enable = true`, `nixos-rebuild switch`
  restarts `systemd-resolved` automatically whenever the drop-in is
  added, changed, or removed.
- On a host not running systemd-resolved, evaluation emits a warning.
  Enable `services.resolved.enable = true`, or configure your own
  resolver (e.g. dnsmasq `server=/fips/::1#5354`) and set
  `services.fips.dns.enable = false`.

### 4. The mesh firewall is default-deny — and separate from the NixOS firewall

`services.fips.firewall.enable = true` loads the shipped `fips.nft`
baseline as `fips-firewall.service`. It polices **only** the `fips0`
mesh interface and denies all inbound except established replies,
ICMPv6 echo-requests, and the rules from
`services.fips.firewall.extraRules`. Enabling it without extra rules
cuts off inbound SSH and every other listener over the mesh. Gateway
port forwards are filtered in the baseline's `forward` chain via
`services.fips.firewall.extraForwardRules`.

`extraRules` accepts also do not bypass NixOS's own firewall
(`networking.firewall`, enabled by default) — a packet must pass both.
Either open the port in both places, or make the baseline the sole
mesh policy:

```nix
networking.firewall.trustedInterfaces = [ "fips0" ];
services.fips.firewall = {
  enable = true;
  extraRules = ''
    tcp dport 22 accept
  '';
};
```

Package upgrades and rule edits reload the table gaplessly on
`nixos-rebuild switch` (or manually with `systemctl reload fips-firewall`).
When `networking.nftables.enable = true`, `fips-firewall.service` is
ordered after and reloads with `nftables.service` so a host ruleset
flush does not drop `table inet fips`.

### 5. Two config modes: declarative (`settings`) or seed-once (`configFile`)

- **Declarative mode (`services.fips.settings != null`)**:
  `/etc/fips/fips.yaml` is rendered from `services.fips.settings` via
  `environment.etc` (merged on top of the active defaults from
  `packaging/common/fips.yaml`), and `fips`/`fips-gateway` restart
  automatically whenever it changes. Because `fips` derives `fips.key`
  from the parent directory of `--config` without canonicalizing the
  symlink, `/etc/fips/fips.key` still lives in the writable `/etc/fips/`
  directory alongside the symlinked config — so imperative key
  deployment (`fipsctl keygen`, SCP/Ansible, or daemon-minted keys)
  works cleanly with declarative config. Note that in this mode
  `/etc/fips/fips.yaml` is a Nix store symlink (world-readable to local
  users, unlike the `0600` seeded file); private keys cannot appear in
  `fips.yaml`, but peer addresses and other config settings are visible
  to local accounts.
- **Seed-once mode (`services.fips.settings == null`, default)**:
  `services.fips.configFile` only matters on the first start: it seeds
  `/etc/fips/fips.yaml` and is never consulted again. Rebuilds do not
  touch the file; changes happen by editing `/etc/fips/fips.yaml` and
  restarting the service.

`services.fips.settings` and `services.fips.configFile` are mutually
exclusive.

### 6. The `fips` group is for the control socket, not file edits

Group membership lets a user run `fipsctl`/`fipstop` without sudo (the
daemon's control socket is group-reachable in `/run/fips/`). It does
**not** allow reading or editing anything under `/etc/fips` — files are
root-owned (`fips.yaml` is `0600 root:root`) and editing requires sudo,
matching the Debian/AUR/tarball posture. The config drives a root daemon
(TUN devices, raw sockets, and — with the gateway — nftables), so write
access to it is admin-equivalent and is not handed out with the group.

## Config file layout

| Path | Purpose | Owner:mode | Source |
|---|---|---|---|
| `/etc/fips/fips.yaml` | Main config | store symlink (`settings`) or `root:root` 0600 (seed-once) | `services.fips.settings`, or `services.fips.configFile` (first run only) |
| `/etc/fips/fips.key` | Node identity (private) | `root:root` 0600 (`root:fips` 0600 when fips generates it) | `services.fips.identityKeyFile`, imperative deploy (`fipsctl keygen`), or generated by fips with `persistent: true` |
| `/etc/fips/fips.pub` | Node identity (public) | `root:fips` 0644 when fips creates it | written by fips on every start |
| `/etc/fips/hosts` | Static hostname → npub map | `root:root` 0644 | shipped `hosts` (first run only) |
| `/etc/fips/peers.allow` | Peer allowlist (ACL) | operator-chosen | operator-created |
| `/etc/fips/peers.deny` | Peer denylist (ACL) | operator-chosen | operator-created |
| `/etc/fips/fips.d/extra.nft` | nftables inbound drop-in rules | store symlink | `services.fips.firewall.extraRules` |
| `/etc/fips/fips.d/forward/extra.nft` | nftables forward drop-in rules | store symlink | `services.fips.firewall.extraForwardRules` |
| `/etc/fips/fips.d/*.nft` | additional operator drop-ins | operator-chosen | operator-created |

Everything lives under `/etc/fips/` because that is the daemon's
system config directory on Linux: identity key paths are derived from
the config file's parent directory, and the hosts/ACL paths are
hardcoded (`DEFAULT_HOSTS_PATH`, `DEFAULT_PEERS_ALLOW_PATH`,
`DEFAULT_PEERS_DENY_PATH`). All files are root-owned; the operator
edits them as root.

The `fips.nft` baseline itself is **not** copied to `/etc/fips/` —
unlike the Debian layout — but loaded from the package
(`$out/share/fips/fips.nft`), so package upgrades bring security fixes
to the baseline. Only the drop-in rules are operator-owned.

### Why keep `/etc/fips` writable?

Even in declarative mode (`services.fips.settings`), `/etc/fips/` stays
a real root-owned writable directory rather than a read-only tree, so
`fips.key`, `fips.pub`, `hosts`, `peers.allow`, `peers.deny`, and extra
`fips.d/*.nft` drop-ins can be managed imperatively at runtime without
rebuilding or placing secrets in the Nix store. In seed-once mode,
`preStart` only writes `fips.yaml` and `hosts` when nothing exists at
the path (never following an existing symlink).

### Why `--config /etc/fips/fips.yaml`?

fips has a config search path (`./fips.yaml`, `~/.fips.yaml`,
`~/.config/fips/fips.yaml`, `/etc/fips/fips.yaml`). Passing `--config`
explicitly bypasses that search path entirely, so fips loads **only**
the operator-managed file — a config in the working directory or a
user's home can never shadow it.

## Usage after install

```sh
sudo journalctl -u fips -f     # follow logs
fipsctl show status            # check status (needs fips group membership)
fipstop                        # live monitoring
```

To use `fipsctl`/`fipstop` without sudo, add your user to the `fips` group:

```nix
users.users.myuser.extraGroups = [ "fips" ];
```

Log out and back in for the group change to take effect.

### Editing config at runtime

```sh
sudo nano /etc/fips/fips.yaml    # edit main config
sudo nano /etc/fips/hosts         # add static hostname mappings
sudo nano /etc/fips/peers.allow  # add peers to the allowlist
sudo systemctl restart fips       # apply changes
```

Files are root-owned (`fips.yaml` is `0600 root:root`, `hosts` is
`0644 root:root`); editing requires sudo. The `fips` group grants
control-socket access only, not config read or edits.

## Files

```
packaging/nixos/
├── default.nix   # NixOS module (services.fips.*)
├── test.nix      # NixOS VM integration test (checks.<system>.nixos-module)
└── README.md     # this file
```

The flake also exposes:

- `overlays.default` — adds `pkgs.fips` (optional convenience; the
  module does not need it)
- `nixosModules.default` — the NixOS module, with its package default
  wired to the flake's own build
- `checks.<system>.nixos-module` (Linux only) — runs the NixOS VM test
  (`nix build .#checks.x86_64-linux.nixos-module` or `nix flake check`)
