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
# The flake's nixosModules.default sets services.fips.package to its own
# build automatically (no overlay needed). Importing this file directly
# requires either overlays.default or an explicit services.fips.package.
#
# --- Config patterns (declarative or seed-once) ---
#
# All state lives under /etc/fips/, matching the Debian/AUR layout and the
# daemon's hardcoded Linux paths (DEFAULT_HOSTS_PATH,
# DEFAULT_PEERS_ALLOW_PATH, DEFAULT_PEERS_DENY_PATH, and fipsctl's default
# key directory). The daemon derives key paths (fips.key/fips.pub) from
# the config file's parent directory without canonicalizing --config, so
# keys land in /etc/fips/ whether /etc/fips/fips.yaml is a real file or a
# Nix store symlink.
#
# - Declarative mode (services.fips.settings != null): /etc/fips/fips.yaml
#   is rendered from services.fips.settings via environment.etc and
#   changes restart fips/fips-gateway automatically.
# - Seed-once / imperative mode (services.fips.settings == null, default):
#   /etc/fips/fips.yaml is seeded from services.fips.configFile on first
#   run only; operator edits survive restarts and rebuilds.
#
# --- Identity ---
#
# The shipped config generates a fresh ephemeral keypair on every start
# (upstream default), which on NixOS churns the node's npub and mesh
# IPv6 on every rebuild or crash-loop restart. Three patterns are
# supported without fighting the operator:
#
# - Imperative key: set services.fips.persistentIdentity = true (or
#   node.identity.persistent = true in settings) and leave
#   identityKeyFile = null. The module never touches /etc/fips/fips.key,
#   so an operator or deploy tool can drop fips.key (or run fipsctl
#   keygen), or let the daemon mint one on first start.
# - Secret-store key: set services.fips.identityKeyFile to a runtime
#   secret path (sops-nix, agenix, ...). The module provisions
#   /etc/fips/fips.key on every start (so rotation propagates) and
#   implies persistence.
# - Ephemeral (default): neither set; a fresh identity each start.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.fips;
  yamlFormat = pkgs.formats.yaml { };
  declarativeConfig = cfg.settings != null;
  wantPersistent = cfg.persistentIdentity || cfg.identityKeyFile != null;

  # Defaults mirroring the active settings in packaging/common/fips.yaml,
  # merged under user-supplied services.fips.settings so a minimal settings
  # attrset (e.g. `{ peers = [ ... ]; }`) still produces a complete config.
  defaultSettings = {
    node = {
      identity = { };
      rendezvous = { };
    };
    tun = {
      enabled = true;
      name = "fips0";
      mtu = 1280;
    };
    dns = {
      enabled = true;
      port = 5354;
    };
    transports = {
      udp = {
        bind_addr = "0.0.0.0:2121";
      };
      tcp = {
        bind_addr = "0.0.0.0:8443";
      };
    };
    peers = [ ];
  };

  effectiveSettings = lib.recursiveUpdate (lib.recursiveUpdate defaultSettings cfg.settings) (
    lib.optionalAttrs wantPersistent {
      node.identity.persistent = true;
    }
  );

  renderedConfigFile = yamlFormat.generate "fips.yaml" effectiveSettings;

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
      default =
        pkgs.fips or (throw ''
          services.fips.package: pkgs.fips does not exist. Import this
          module via the flake's nixosModules.default (which provides the
          package), or apply the fips overlay (overlays.default), or set
          services.fips.package explicitly.
        '');
      defaultText = lib.literalExpression "pkgs.fips";
      description = ''
        The fips package to use. The flake's nixosModules.default sets
        this to its own build automatically; when importing the raw
        module, apply the fips flake overlay (overlays.default) or set
        this option explicitly.
      '';
    };

    settings = lib.mkOption {
      type = lib.types.nullOr yamlFormat.type;
      default = null;
      description = ''
        Declarative FIPS configuration rendered to /etc/fips/fips.yaml
        via environment.etc. Merged on top of the active defaults from
        packaging/common/fips.yaml (tun, dns, udp/tcp transports, peers)
        so only overrides need to be specified; changes restart fips and
        fips-gateway automatically on rebuild.

        When null (the default), /etc/fips/fips.yaml is seeded once from
        services.fips.configFile and left operator-managed.

        /etc/fips remains a writable directory in both modes so
        /etc/fips/fips.key, hosts, and ACL files can still be managed
        imperatively (e.g. via fipsctl keygen or a deploy step) unless
        services.fips.identityKeyFile is set.

        Do not set node.identity.nsec here: upstream removed inline keys
        from fips.yaml (use services.fips.identityKeyFile or place
        /etc/fips/fips.key directly).
      '';
      example = lib.literalExpression ''
        {
          node.identity.persistent = true;
          peers = [
            {
              npub = "npub1...";
              alias = "peer1";
              addresses = [
                {
                  transport = "udp";
                  addr = "peer1.example.com:2121";
                }
              ];
              connect_policy = "auto_connect";
            }
          ];
        }
      '';
    };

    configFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      defaultText = lib.literalExpression "''${cfg.package}/share/fips/fips.yaml (when settings is null)";
      description = ''
        Default fips.yaml used to seed the writable config at
        /etc/fips/fips.yaml on first run (used only when
        services.fips.settings is null; defaults to the package's
        shipped fips.yaml). The operator can then edit
        /etc/fips/fips.yaml directly; this file is never overwritten
        after the initial seed. Mutually exclusive with
        services.fips.settings.
      '';
    };

    persistentIdentity = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Enable node.identity.persistent: true so the node keeps one
        keypair in /etc/fips/fips.key across restarts and rebuilds.

        In declarative mode (services.fips.settings != null), this sets
        node.identity.persistent = true in the rendered config. In
        seed-once mode (services.fips.settings == null), it enables
        persistent: true in the freshly seeded /etc/fips/fips.yaml on
        first run without rewriting an already-seeded config.

        When services.fips.identityKeyFile is null, the module never
        touches /etc/fips/fips.key, so an operator or deploy tool can
        pre-populate /etc/fips/fips.key (or run fipsctl keygen) or let
        the daemon mint one on first start. Ignored when identityKeyFile
        is set, which implies persistence.
      '';
    };

    identityKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Absolute runtime path (sops-nix, agenix, ...) to a file holding
        the node's private key: a bare bech32 nsec with a trailing
        newline, exactly as fipsctl keygen writes it. When set, the
        module provisions /etc/fips/fips.key (mode 0600, root:root) from
        this file on every start (so secret rotation propagates) and
        enables node.identity.persistent: true, making the node identity
        declarative: a rebuild — or a full reinstall from this
        configuration and the secret — reproduces the same identity.
        The file must exist when the service starts; a missing file
        fails the start loudly (Restart=on-failure retries until the
        secret is mounted). Replacing an existing, different
        /etc/fips/fips.key backs the old key up beside it (0600
        root:root) and warns in the journal. A string, not a path: an
        unquoted path literal would be copied into the world-readable
        store, which is also why this module does not offer an inline
        nsec option.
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

    firewall = {
      enable = lib.mkEnableOption "the fips0 mesh-interface nftables baseline" // {
        description = ''
          Install and load the shipped fips.nft baseline
          (packaging/common/fips.nft) as a fips-firewall.service oneshot.
          The baseline polices only the fips0 mesh interface, leaving
          Docker, Tor, and the host firewall untouched; inbound on the
          mesh interface is denied except for established replies,
          ICMPv6 echo-request, and the operator drop-ins from
          services.fips.firewall.extraRules. Outbound is unrestricted.
          Note that accepts in extraRules do not bypass the NixOS host
          firewall (networking.firewall, enabled by default) — a packet
          must pass both. Open the port in both places, or set
          networking.firewall.trustedInterfaces = [ "fips0" ] and let
          this baseline be the sole policy for the mesh interface.
        '';
      };

      extraRules = lib.mkOption {
        type = lib.types.lines;
        default = "";
        description = ''
          nftables rule lines written to /etc/fips/fips.d/extra.nft and
          included inline into the baseline inbound chain — e.g.
          `tcp dport 22 accept` to permit SSH over the mesh. Applied
          gaplessly on rebuild via reloadTriggers, or manually with
          `systemctl reload fips-firewall`.
        '';
        example = ''
          tcp dport 22 accept
          tcp dport 80 accept
        '';
      };

      extraForwardRules = lib.mkOption {
        type = lib.types.lines;
        default = "";
        description = ''
          nftables rule lines written to /etc/fips/fips.d/forward/extra.nft
          and included inline into the baseline forward chain to restrict
          fips-gateway port forwards arriving from the mesh. Rules see
          the packet after DNAT, matching the forward's target address
          and port. Applied gaplessly on rebuild via reloadTriggers.
        '';
        example = ''
          ip6 daddr fd12:3456::10 tcp dport 80 ip6 saddr { fd97:... } accept
          ip6 daddr fd12:3456::10 tcp dport 80 counter drop
        '';
      };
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
    assertions = [
      {
        assertion = !(declarativeConfig && cfg.configFile != null);
        message = "services.fips: services.fips.settings and services.fips.configFile are mutually exclusive.";
      }
      {
        assertion = !(declarativeConfig && (cfg.settings.node.identity.nsec or null) != null);
        message = "services.fips.settings: node.identity.nsec was removed from FIPS (and would place a private key in the world-readable Nix store). Use services.fips.identityKeyFile or manage /etc/fips/fips.key directly.";
      }
      {
        assertion =
          !(declarativeConfig && wantPersistent && (cfg.settings.node.identity.persistent or null) == false);
        message = "services.fips: services.fips.settings.node.identity.persistent = false conflicts with persistentIdentity/identityKeyFile.";
      }
      {
        assertion = cfg.identityKeyFile == null || lib.hasPrefix "/" cfg.identityKeyFile;
        message = "services.fips.identityKeyFile must be an absolute runtime path (e.g. /run/secrets/fips/fips.key).";
      }
    ];

    # 'fips' group so non-root users can reach the control socket for
    # fipsctl/fipstop without sudo. Editing /etc/fips files requires root,
    # matching the Debian/AUR posture.
    users.groups.fips = { };

    # Put fipsctl/fipstop/fips-gateway on PATH so the operator can reach
    # them without referencing the store path.
    environment.systemPackages = [ cfg.package ];

    # .fips resolution presupposes systemd-resolved; surface a missing
    # resolver at eval time.
    # identityKeyFile must not point into the store: store paths are
    # world-readable, the opposite of a secret.
    warnings =
      lib.optionals (cfg.dns.enable && !config.services.resolved.enable) [
        "services.fips.dns.enable is true but services.resolved.enable is false — .fips names will not resolve. Enable services.resolved.enable = true, or forward the .fips zone to [::1]:5354 in your own resolver and set services.fips.dns.enable = false."
      ]
      ++ lib.optionals (cfg.identityKeyFile != null && lib.hasPrefix "/nix/store/" cfg.identityKeyFile) [
        "services.fips.identityKeyFile points into the Nix store, which is world-readable; use a runtime secrets path (e.g. /run/secrets/...) instead."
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

    # Declarative config mode: render /etc/fips/fips.yaml from
    # services.fips.settings. Because fips does not canonicalize --config,
    # key_file_path still resolves to /etc/fips/fips.key in the writable
    # /etc/fips directory.
    environment.etc."fips/fips.yaml" = lib.mkIf declarativeConfig {
      source = renderedConfigFile;
    };

    systemd.services.fips = {
      description = "FIPS Mesh Network Daemon";
      wantedBy = [ "multi-user.target" ];
      after = [
        "network-online.target"
        "systemd-tmpfiles-setup.service"
      ];
      wants = [ "network-online.target" ];
      restartTriggers = lib.optional declarativeConfig renderedConfigFile;

      # Seed hosts (and config when not using services.fips.settings) on
      # first run only. Existing files are never overwritten, so operator
      # edits survive service restarts and system rebuilds. The
      # provisioned identity key (identityKeyFile) is the one exception:
      # when set, it is re-provisioned every start, with the old key kept
      # aside when it changes; when unset, /etc/fips/fips.key is left
      # untouched for imperative or daemon-managed keys.
      preStart =
        let
          seedConfigFile =
            if cfg.configFile != null then cfg.configFile else "${cfg.package}/share/fips/fips.yaml";
          keySrc = lib.optionalString (cfg.identityKeyFile != null) (lib.escapeShellArg cfg.identityKeyFile);
        in
        ''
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

          # Earlier revisions seeded fips.yaml as 0664 root:fips, and a
          # migration with `cp -a` keeps that, leaving the config writable
          # by the control-socket group while the root daemon reads it.
          # Tighten only that exact legacy state, and only on a regular
          # file: in declarative mode fips.yaml is a store symlink.
          if [ -f /etc/fips/fips.yaml ] && [ ! -L /etc/fips/fips.yaml ]; then
            meta=$(stat -c '%U:%G %a' /etc/fips/fips.yaml)
            if [ "$meta" = "root:fips 664" ]; then
              chown root:root /etc/fips/fips.yaml
              chmod 0600 /etc/fips/fips.yaml
              echo "services.fips: tightened legacy /etc/fips/fips.yaml ($meta -> root:root 600)" >&2
            fi
          fi

          # The daemon writes fips.key 0600, with group fips because it runs
          # with Group=fips, so root:fips 600 is its own state and is left
          # alone. A root:fips key with any group or other permission bit
          # was copied in loosely; tighten it the same way.
          if [ -f /etc/fips/fips.key ] && [ ! -L /etc/fips/fips.key ]; then
            meta=$(stat -c '%U:%G %a' /etc/fips/fips.key)
            if [ "''${meta% *}" = "root:fips" ] && [ $(( 0''${meta#* } & 077 )) -ne 0 ]; then
              chown root:root /etc/fips/fips.key
              chmod 0600 /etc/fips/fips.key
              echo "services.fips: tightened legacy /etc/fips/fips.key ($meta -> root:root 600)" >&2
            fi
          fi

          # Earlier revisions kept fips.yaml and identity keys in
          # /var/lib/fips/. Check for a stranded legacy key in BOTH
          # declarative and seed-once modes so switching to `settings`
          # with persistentIdentity during an upgrade cannot silently
          # mint a fresh identity while leaving the old key behind.
          if [ -e /var/lib/fips/fips.key ] && [ ! -e /etc/fips/fips.key ] && [ ! -L /etc/fips/fips.key ]; then
            echo "services.fips: found a legacy identity at /var/lib/fips/fips.key but none at /etc/fips/fips.key; move it before starting" >&2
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

          ${lib.optionalString (!declarativeConfig) ''
            # Earlier revisions kept fips.yaml and identity keys in
            # /var/lib/fips/. Fail loudly rather than silently re-seeding a
            # fresh config and identity when legacy state is still there.
            if [ ! -e /etc/fips/fips.yaml ] && [ ! -L /etc/fips/fips.yaml ] && [ -e /var/lib/fips/fips.yaml ]; then
              echo "services.fips: found legacy state at /var/lib/fips/fips.yaml but no /etc/fips/fips.yaml." >&2
              echo "Move /var/lib/fips/{fips.yaml,fips.key,fips.pub} into /etc/fips/ before starting fips." >&2
              exit 1
            fi

            # Seed writable config from the shipped default (only if absent).
            # fips derives key paths (fips.key/fips.pub) from the config file's
            # parent directory, so keys also land in /etc/fips/.
            # 0600 root:root matches the Debian/AUR/tarball packaging posture.
            if [ ! -e /etc/fips/fips.yaml ] && [ ! -L /etc/fips/fips.yaml ]; then
              seed /etc/fips fips.yaml ${lib.escapeShellArg (toString seedConfigFile)} 0600
              ${lib.optionalString wantPersistent ''
                # Ensure node.identity.persistent: true is enabled in the
                # freshly seeded config. Supports both the shipped template
                # (`# persistent: true`) and a custom configFile that already
                # sets `persistent: true` (at any indentation). Fails loudly if
                # neither matches instead of silently running ephemeral.
                if ! grep -Eq '^[[:space:]]*persistent:[[:space:]]*true([[:space:]]*#.*)?$' /etc/fips/fips.yaml; then
                  sed -i -E 's/^([[:space:]]*)#[[:space:]]*persistent:[[:space:]]*true([[:space:]]*#.*)?$/\1persistent: true/' /etc/fips/fips.yaml
                fi
                grep -Eq '^[[:space:]]*persistent:[[:space:]]*true([[:space:]]*#.*)?$' /etc/fips/fips.yaml || {
                  rm -f /etc/fips/fips.yaml
                  echo "persistentIdentity/identityKeyFile: could not enable node.identity.persistent in the seeded config" >&2
                  exit 1
                }
              ''}
            fi
          ''}

          # Seed hosts file (fips hardcodes /etc/fips/hosts on Linux).
          # 0644 root:root — world-readable so fipsctl can load it without
          # privileges; it holds only hostname → npub mappings.
          seed /etc/fips hosts ${lib.escapeShellArg "${cfg.package}/share/fips/hosts"} 0644

          ${lib.optionalString (cfg.identityKeyFile != null) ''
            # Declarative identity: provision the key from the operator's
            # secret store on every start, so rotation propagates. A missing
            # source fails the start; Restart=on-failure retries until the
            # secret is mounted.
            key_src=${keySrc}
            if [ ! -f "$key_src" ]; then
              echo "services.fips.identityKeyFile: '$key_src' does not exist (secrets not mounted?)" >&2
              exit 1
            fi

            ${lib.optionalString (!declarativeConfig) ''
              # Check the config BEFORE mutating /etc/fips/fips.key: the
              # daemon refuses an ephemeral start when fips.key exists, so an
              # old seed lacking persistent: true would fail to start. Catch
              # it here with an actionable message before touching fips.key.
              grep -Eq '^[[:space:]]*persistent:[[:space:]]*true([[:space:]]*#.*)?$' /etc/fips/fips.yaml || {
                echo "services.fips.identityKeyFile: /etc/fips/fips.yaml lacks node.identity.persistent: true (required so the daemon uses the provisioned key); edit the config and restart" >&2
                exit 1
              }
            ''}

            if [ -L /etc/fips/fips.key ]; then
              echo "services.fips.identityKeyFile: refusing to overwrite symlink at /etc/fips/fips.key" >&2
              exit 1
            fi
            if [ -f /etc/fips/fips.key ] && ! ${pkgs.diffutils}/bin/cmp -s "$key_src" /etc/fips/fips.key; then
              # Never destroy identity material silently: keep the replaced
              # key beside the config with strict permissions (the daemon
              # looks up fips.key by exact name and ignores extra files) and
              # say so loudly.
              backup="/etc/fips/fips.key.replaced-$(date +%s%N)"
              install -m 0600 -o root -g root /etc/fips/fips.key "$backup"
              echo "WARNING: services.fips.identityKeyFile replaces the existing /etc/fips/fips.key; the old key was backed up to $backup and this node's identity is changing." >&2
            fi
            install -m 0600 -o root -g root "$key_src" /etc/fips/fips.key
          ''}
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
      restartTriggers = lib.optional declarativeConfig renderedConfigFile;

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

    # Operator nftables drop-ins for the mesh-interface baseline. The
    # /etc/fips/fips.d/ and /etc/fips/fips.d/forward/ directories are
    # created by the tmpfiles rules above; fips.nft includes
    # /etc/fips/fips.d/*.nft in its inbound chain and
    # /etc/fips/fips.d/forward/*.nft in its forward chain.
    environment.etc."fips/fips.d/extra.nft" =
      lib.mkIf (cfg.firewall.enable && cfg.firewall.extraRules != "")
        {
          text = cfg.firewall.extraRules;
        };

    environment.etc."fips/fips.d/forward/extra.nft" =
      lib.mkIf (cfg.firewall.enable && cfg.firewall.extraForwardRules != "")
        {
          text = cfg.firewall.extraForwardRules;
        };

    systemd.services.fips-firewall = lib.mkIf cfg.firewall.enable {
      description = "FIPS mesh-interface nftables baseline";
      documentation = [ "file://${cfg.package}/share/fips/fips.nft" ];
      before = [ "fips.service" ];
      # Run after nftables.service when NixOS's nftables unit is enabled
      # (its default flushRuleset = true runs `flush ruleset` on start/reload,
      # which would otherwise wipe `table inet fips` silently).
      after = [
        "systemd-tmpfiles-setup.service"
      ]
      ++ lib.optional config.networking.nftables.enable "nftables.service";
      wantedBy = [
        "multi-user.target"
      ]
      ++ lib.optional config.networking.nftables.enable "nftables.service";
      partOf = lib.optional config.networking.nftables.enable "nftables.service";
      unitConfig = lib.mkIf config.networking.nftables.enable {
        ReloadPropagatedFrom = "nftables.service";
      };
      # Package upgrades and extraRules/extraForwardRules edits reload in
      # place via ExecReload instead of running ExecStop (which deletes the
      # table and would leave a gap). With reloadIfChanged = true, NixOS
      # turns restartTriggers into reloads (setting reloadTriggers alongside
      # reloadIfChanged emits an evaluation warning).
      reloadIfChanged = true;
      restartTriggers = [
        cfg.firewall.extraRules
        cfg.firewall.extraForwardRules
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${pkgs.nftables}/bin/nft -f ${cfg.package}/share/fips/fips.nft";
        # Reapplies the ruleset in place: fips.nft adds then flushes the
        # table, so one nft run replaces it in a single transaction, with
        # no moment without it. A restart, by contrast, runs ExecStop
        # (delete table) before ExecStart, leaving a gap.
        ExecReload = "${pkgs.nftables}/bin/nft -f ${cfg.package}/share/fips/fips.nft";
        ExecStop = "-${pkgs.nftables}/bin/nft delete table inet fips";
        StandardOutput = "journal";
        StandardError = "journal";
      };
    };

    networking.firewall = lib.mkIf cfg.openFirewall {
      allowedTCPPorts = [ 8443 ];
      allowedUDPPorts = [ 2121 ];
    };
  };
}
