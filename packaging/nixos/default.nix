# NixOS module for the FIPS mesh network daemon.
#
# Exposed as nixosModules.default in flake.nix.
# Consumers enable it with:
#
#   { inputs, ... }: {
#     imports = [ inputs.fips.nixosModules.default ];
#     services.fips.enable = true;
#   }
#
# The package is provided via the flake's overlay (overlays.default), so it
# lands in pkgs.fips without the consumer needing to know the input name.
#
# --- Hybrid config pattern ---
#
# fips.yaml and identity keys live in /etc/fips/ (writable, survives
# reboots and rebuilds), matching the Debian/AUR packaging layout. The
# shipped default is seeded there on first run only; operator edits are
# never clobbered. The daemon derives key paths (fips.key/fips.pub) from
# the config file's parent directory, so keys land alongside the config.
#
# The hosts file and ACL files (peers.allow, peers.deny) also live at
# /etc/fips/ because fips hardcodes those paths on Linux
# (DEFAULT_HOSTS_PATH, DEFAULT_PEERS_ALLOW_PATH, DEFAULT_PEERS_DENY_PATH).
# They are seeded as real writable files (not Nix store symlinks) so the
# operator can edit them directly.
#
# fips is launched with --config /etc/fips/fips.yaml, which bypasses
# the config search path entirely — fips will never accidentally load
# a stale or alternate config.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.fips;
  useDnsDelegate = lib.versionAtLeast config.systemd.package.version "258";
  dnsDropInText =
    if useDnsDelegate then
      ''
        # Managed by services.fips.dns.enable — do not edit.
        [Delegate]
        DNS=[::1]:5354
        Domains=fips
      ''
    else
      ''
        # Managed by services.fips.dns.enable — do not edit.
        [Resolve]
        DNS=[::1]:5354
        Domains=~fips
      '';
in
{
  options.services.fips = {
    enable = lib.mkEnableOption "FIPS mesh network daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.fips;
      defaultText = lib.literalExpression "pkgs.fips";
      description = ''
        The fips package to use. Defaults to the one provided by the
        fips flake overlay (overlays.default).
      '';
    };

    configFile = lib.mkOption {
      type = lib.types.path;
      default = "${cfg.package}/share/fips/fips.yaml";
      defaultText = lib.literalExpression "''${cfg.package}/share/fips/fips.yaml";
      description = ''
        Default fips.yaml used to seed the writable config at
        /etc/fips/fips.yaml on first run. The operator can then edit
        /etc/fips/fips.yaml directly; this file is never overwritten
        after the initial seed.
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Open firewall ports for fips transports
        (UDP 2121, TCP 8443).
      '';
    };

    dns = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Route .fips queries to the fips DNS responder on [::1]:5354
          via a systemd-resolved drop-in (/etc/systemd/dns-delegate.d/fips.dns-delegate
          on systemd >= 258, falling back to /etc/systemd/resolved.conf.d/fips.conf
          on older releases). Presupposes the host is running
          systemd-resolved; the module does not force it on so an
          operator's own resolver choice (dnsmasq, NetworkManager) is
          left undisturbed. Without this, .fips hostnames don't resolve
          on the host.
        '';
      };
    };

    gateway = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Enable the outbound LAN gateway. Lets non-fips hosts on the
          LAN reach mesh destinations via DNS-allocated virtual IPs
          and kernel NAT. Requires the fips daemon running with DNS.
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable {
    # 'fips' group so non-root users can reach the control socket for
    # fipsctl/fipstop without sudo. Editing /etc/fips files requires root,
    # matching the Debian/AUR posture.
    users.groups.fips = { };

    # .fips resolution presupposes systemd-resolved; surface a missing
    # resolver at eval time.
    warnings = lib.optionals (cfg.dns.enable && !config.services.resolved.enable) [
      "services.fips.dns.enable is true but services.resolved.enable is false — .fips names will not resolve. Enable services.resolved.enable = true, or forward the .fips zone to [::1]:5354 in your own resolver and set services.fips.dns.enable = false."
    ];
    # Root-owned writable directories for hosts file, ACL files, and
    # nftables drop-ins. fips hardcodes /etc/fips/hosts,
    # /etc/fips/peers.allow, /etc/fips/peers.deny on Linux, so these MUST
    # live here. Created as real directories (not environment.etc
    # symlinks) so the operator can edit files in place as root.
    systemd.tmpfiles.rules = [
      "d /etc/fips 0755 root root -"
      "d /etc/fips/fips.d 0755 root root -"
      "d /etc/fips/fips.d/forward 0755 root root -"
    ];

    systemd.services.fips = {
      description = "FIPS Mesh Network Daemon";
      wantedBy = [ "multi-user.target" ];
      after = [
        "network-online.target"
        "systemd-tmpfiles-setup.service"
      ];
      wants = [ "network-online.target" ];

      # Seed config and hosts on first run only. Existing files are never
      # overwritten, so operator edits survive service restarts and system
      # rebuilds.
      preStart = ''
        # Earlier revisions of this module made /etc/fips and
        # /etc/fips/fips.d 0775 root:fips, and tmpfiles `d` does not
        # tighten an existing directory. Reclaim root:root and strip
        # group/other write only when that legacy layout is present so
        # later operator customizations are left alone.
        for dir in /etc/fips /etc/fips/fips.d /etc/fips/fips.d/forward; do
          if [ -d "$dir" ]; then
            meta=$(stat -c '%U:%G %a' "$dir")
            if [ "$meta" = "root:fips 775" ]; then
              chmod go-w "$dir"
              chown root:root "$dir"
              echo "services.fips: tightened legacy $dir ($meta -> root:root 755)" >&2
            fi
          fi
        done

        # Earlier revisions kept fips.yaml and identity keys in
        # /var/lib/fips/. Fail loudly rather than silently minting a
        # fresh config or identity when legacy state is still there.
        if [ -e /var/lib/fips/fips.key ] && [ ! -e /etc/fips/fips.key ] && [ ! -L /etc/fips/fips.key ]; then
          echo "services.fips: found a legacy identity at /var/lib/fips/fips.key but none at /etc/fips/fips.key; move it before starting" >&2
          exit 1
        fi
        if [ ! -e /etc/fips/fips.yaml ] && [ ! -L /etc/fips/fips.yaml ] && [ -e /var/lib/fips/fips.yaml ]; then
          echo "services.fips: found legacy state at /var/lib/fips/fips.yaml but no /etc/fips/fips.yaml." >&2
          echo "Move /var/lib/fips/{fips.yaml,fips.key,fips.pub} into /etc/fips/ before starting fips." >&2
          exit 1
        fi

        # seed DIR NAME SRC MODE: copy SRC to DIR/NAME as root:root MODE,
        # only if nothing at all is at DIR/NAME. Never writes through an
        # existing file or symlink (including a dangling symlink).
        seed() {
          dir=$1 name=$2 src=$3 mode=$4
          if [ ! -e "$dir/$name" ] && [ ! -L "$dir/$name" ]; then
            install -m "$mode" -o root -g root "$src" "$dir/$name"
          fi
        }

        # Seed writable config from the shipped default (only if absent).
        # fips derives key paths (fips.key/fips.pub) from the config file's
        # parent directory, so keys also land in /etc/fips/.
        # 0600 root:root matches the Debian/AUR/tarball packaging posture.
        seed /etc/fips fips.yaml "${cfg.configFile}" 0600

        # Seed hosts file (fips hardcodes /etc/fips/hosts on Linux).
        # 0644 root:root — world-readable so fipsctl can load it without
        # privileges; it holds only hostname → npub mappings.
        seed /etc/fips hosts "${cfg.package}/share/fips/hosts" 0644
      '';

      serviceConfig = {
        Type = "simple";
        # Run as root:fips so the daemon has root for TUN/raw sockets while
        # group members can reach the control socket.
        Group = "fips";
        # --config bypasses the search path: fips loads ONLY this file,
        # never a stale or alternate config.
        ExecStart = "${cfg.package}/bin/fips --config /etc/fips/fips.yaml";
        Restart = "on-failure";
        RestartSec = 5;
        # Back off between automatic restarts: 5s, 7s, 10s, 15s, 21s, then
        # 30s. Cleared by a stop then start, a restart while running, or
        # reset-failed; not by a run that succeeds, nor by a restart while
        # waiting to restart.
        RestartSteps = 5;
        RestartMaxDelaySec = 30;

        # Control socket directory (/run/fips/) — group-traversable so
        # 'fips' group members can reach the socket (write permission is
        # on the socket file itself). Matches upstream fips.service.
        RuntimeDirectory = "fips";
        RuntimeDirectoryMode = "0750";

        # Log directory (/var/log/fips/) for the built-in profiler.
        LogsDirectory = "fips";

        # Security hardening (daemon runs as root for TUN and raw sockets).
        # Mirrors packaging/systemd/fips.service.
        ProtectHome = "yes";
        PrivateTmp = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = false;
      };
    };

    # Declarative systemd-resolved drop-in for the .fips zone. Mirrors the
    # upstream fips-dns-setup script: uses systemd's dns-delegate drop-in
    # on systemd >= 258 (scoping [::1]:5354 strictly to the .fips domain
    # without touching global DNS=) and falls back to a resolved.conf.d
    # drop-in on older releases. Purely additive — never forces
    # systemd-resolved on or clobbers the operator's resolved config.
    environment.etc."systemd/dns-delegate.d/fips.dns-delegate" =
      lib.mkIf (cfg.dns.enable && useDnsDelegate)
        {
          text = dnsDropInText;
        };

    environment.etc."systemd/resolved.conf.d/fips.conf" = lib.mkIf (cfg.dns.enable && !useDnsDelegate) {
      text = dnsDropInText;
    };

    # Restart systemd-resolved automatically on switch whenever the .fips
    # drop-in is added, updated, or removed — without a separate fips-dns
    # oneshot unit and without bouncing resolved on every fips restart.
    systemd.services.systemd-resolved.restartTriggers = lib.mkIf config.services.resolved.enable [
      (if cfg.dns.enable then dnsDropInText else "fips-dns-disabled")
    ];

    systemd.services.fips-gateway = lib.mkIf cfg.gateway.enable {
      description = "FIPS Outbound LAN Gateway";
      wantedBy = [ "multi-user.target" ];
      after = [ "fips.service" ];
      requires = [ "fips.service" ];

      serviceConfig = {
        Type = "simple";
        ExecStart = "${cfg.package}/bin/fips-gateway --config /etc/fips/fips.yaml";
        Restart = "on-failure";
        RestartSec = 5;
        # Back off between automatic restarts: 5s, 7s, 10s, 15s, 21s, then
        # 30s. Cleared by a stop then start, a restart while running, or
        # reset-failed; not by a run that succeeds, nor by a restart while
        # waiting to restart.
        RestartSteps = 5;
        RestartMaxDelaySec = 30;
        TimeoutStopSec = 15;
        ProtectHome = "yes";
        PrivateTmp = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = false;
      };
    };

    networking.firewall = lib.mkIf cfg.openFirewall {
      allowedTCPPorts = [ 8443 ];
      allowedUDPPorts = [ 2121 ];
    };
  };
}
