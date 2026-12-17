# NixOS VM integration test for the FIPS NixOS module.
#
# Exposed as checks.<system>.nixos-module (Linux only) in flake.nix and
# executed by `nix flake check` or `nix build .#checks.<system>.nixos-module`.
#
# Exercises two VMs:
#   - `seed`: default seed-once mode, CLI on PATH, fips group socket access,
#     systemd-resolved dns-delegate forwarding for .fips, conditional legacy
#     /etc/fips directory and fips.yaml permission tightening, and the
#     /var/lib/fips/fips.key guard.
#   - `declarative`: services.fips.settings mode, identityKeyFile provisioning
#     and rotation with backup, fips-firewall inbound + forward rules, gapless
#     `systemctl reload fips-firewall`, and survival across `nftables.service`
#     reloads.
{
  pkgs,
  fipsModule,
  fipsPackage,
}:
pkgs.testers.runNixOSTest {
  name = "fips-nixos-module";

  nodes = {
    seed =
      { pkgs, ... }:
      {
        imports = [ fipsModule ];

        services.resolved.enable = true;

        users.users.alice = {
          isNormalUser = true;
          extraGroups = [ "fips" ];
        };

        services.fips = {
          enable = true;
        };
      };

    declarative =
      { pkgs, ... }:
      {
        imports = [ fipsModule ];

        services.resolved.enable = true;
        networking.nftables.enable = true;

        # Pre-populate a runtime secret before fips.service starts, standing
        # in for sops-nix / agenix.
        systemd.services.seed-test-secret = {
          description = "Generate initial test nsec secret for fips";
          wantedBy = [ "multi-user.target" ];
          before = [ "fips.service" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = ''
            mkdir -p /run/test-secrets
            chmod 0700 /run/test-secrets
            if [ ! -f /run/test-secrets/fips.key ]; then
              ${fipsPackage}/bin/fipsctl keygen --dir /run/test-secrets
            fi
          '';
        };

        services.fips = {
          enable = true;
          identityKeyFile = "/run/test-secrets/fips.key";
          settings = {
            peers = [ ];
          };
          firewall = {
            enable = true;
            extraRules = ''
              tcp dport 22 accept
            '';
            extraForwardRules = ''
              ip6 daddr fd12:3456::10 tcp dport 80 counter drop
            '';
          };
        };
      };
  };

  testScript = ''
    import json

    start_all()

    # ── 1. Seed-once node ─────────────────────────────────────────────────
    seed.wait_for_unit("fips.service")
    seed.wait_for_unit("systemd-resolved.service")

    # Wait until fips0 and the control socket are ready.
    seed.wait_until_succeeds("ip link show fips0")
    seed.wait_until_succeeds("fipsctl show status")

    # Seeded file ownership and modes match the Debian/AUR/tarball posture.
    assert seed.succeed("stat -c '%U:%G %a' /etc/fips").strip() == "root:root 755"
    assert seed.succeed("stat -c '%U:%G %a' /etc/fips/fips.yaml").strip() == "root:root 600"
    assert seed.succeed("stat -c '%U:%G %a' /etc/fips/hosts").strip() == "root:root 644"

    # CLI is on PATH and a `fips` group member can query the daemon without sudo,
    # while not being able to read /etc/fips/fips.yaml.
    alice_status = json.loads(seed.succeed("su - alice -c 'fipsctl show status'"))
    assert alice_status["npub"].startswith("npub1"), f"unexpected status: {alice_status}"
    seed.fail("su - alice -c 'cat /etc/fips/fips.yaml'")

    # systemd >= 258 uses dns-delegate.d and resolves .fips names via [::1]:5354.
    seed.succeed("test -e /etc/systemd/dns-delegate.d/fips.dns-delegate")
    seed.fail("test -e /etc/systemd/resolved.conf.d/fips.conf")
    resolved = seed.succeed("resolvectl query test-us01.fips")
    assert "fd" in resolved, f"expected fd00::/8 address for test-us01.fips, got: {resolved}"

    # Conditional legacy directory tightening: old `root:fips 775` is tightened
    # and logged; a deliberate operator mode (`0750`) is preserved.
    seed.succeed("chown root:fips /etc/fips && chmod 0775 /etc/fips")
    seed.succeed("systemctl restart fips.service")
    seed.wait_until_succeeds("fipsctl show status")
    assert seed.succeed("stat -c '%U:%G %a' /etc/fips").strip() == "root:root 755"
    seed.succeed("journalctl -u fips.service | grep -q 'tightened legacy /etc/fips'")

    seed.succeed("chmod 0750 /etc/fips")
    seed.succeed("systemctl restart fips.service")
    seed.wait_until_succeeds("fipsctl show status")
    assert seed.succeed("stat -c '%U:%G %a' /etc/fips").strip() == "root:root 750"
    seed.succeed("chmod 0755 /etc/fips")

    # Legacy config tightening: a fips.yaml left `0664 root:fips` by an earlier
    # seed (and kept by a `cp -a` migration) is tightened and logged.
    seed.succeed("systemctl stop fips.service")
    seed.succeed("chown root:fips /etc/fips/fips.yaml && chmod 0664 /etc/fips/fips.yaml")
    seed.succeed("systemctl start fips.service")
    seed.wait_until_succeeds("fipsctl show status")
    assert seed.succeed("stat -c '%U:%G %a' /etc/fips/fips.yaml").strip() == "root:root 600"
    seed.succeed("journalctl -u fips.service | grep -qF 'tightened legacy /etc/fips/fips.yaml (root:fips 664 -> root:root 600)'")

    # Legacy /var/lib/fips/fips.key guard refuses to start when no /etc/fips/fips.key exists.
    seed.succeed("systemctl stop fips.service")
    seed.succeed("mkdir -p /var/lib/fips && fipsctl keygen --dir /var/lib/fips")
    seed.fail("systemctl start fips.service")
    seed.succeed("journalctl -u fips.service | grep -q 'found a legacy identity at /var/lib/fips/fips.key'")
    seed.succeed("rm -rf /var/lib/fips")
    seed.succeed("systemctl reset-failed fips.service && systemctl start fips.service")

    # ── 2. Declarative settings + identityKeyFile + firewall node ─────────
    declarative.wait_for_unit("seed-test-secret.service")
    declarative.wait_for_unit("fips-firewall.service")
    declarative.wait_for_unit("fips.service")
    declarative.wait_until_succeeds("fipsctl show status")

    # /etc/fips/fips.yaml is a Nix store symlink; /etc/fips/fips.key is a real
    # 0600 root:root file provisioned from identityKeyFile.
    declarative.succeed("test -L /etc/fips/fips.yaml")
    declarative.succeed("test -f /etc/fips/fips.key && ! test -L /etc/fips/fips.key")
    assert declarative.succeed("stat -c '%U:%G %a' /etc/fips/fips.key").strip() == "root:root 600"

    npub1 = declarative.succeed("cat /run/test-secrets/fips.pub").strip()
    status1 = json.loads(declarative.succeed("fipsctl show status"))
    assert status1["npub"] == npub1, f"expected {npub1}, got {status1['npub']}"

    # Key rotation: replace the runtime secret, restart fips, verify new npub
    # and 0600 root:root backup of the replaced key.
    old_key = declarative.succeed("cat /run/test-secrets/fips.key").strip()
    declarative.succeed("fipsctl keygen --force --dir /run/test-secrets")
    npub2 = declarative.succeed("cat /run/test-secrets/fips.pub").strip()
    assert npub2 != npub1

    declarative.succeed("systemctl restart fips.service")
    declarative.wait_until_succeeds("fipsctl show status")
    status2 = json.loads(declarative.succeed("fipsctl show status"))
    assert status2["npub"] == npub2, f"expected rotated {npub2}, got {status2['npub']}"

    backups = declarative.succeed("ls /etc/fips/fips.key.replaced-*").strip().splitlines()
    assert len(backups) == 1, f"expected 1 key backup, got {backups}"
    assert declarative.succeed(f"stat -c '%U:%G %a' {backups[0]}").strip() == "root:root 600"
    assert declarative.succeed(f"cat {backups[0]}").strip() == old_key

    # Legacy key guard also triggers in declarative mode when /etc/fips/fips.key is absent.
    declarative.succeed("systemctl stop fips.service")
    declarative.succeed("mv /etc/fips/fips.key /etc/fips/fips.key.saved")
    declarative.succeed("mkdir -p /var/lib/fips && cp /etc/fips/fips.key.saved /var/lib/fips/fips.key")
    declarative.fail("systemctl start fips.service")
    declarative.succeed("journalctl -u fips.service | grep -q 'found a legacy identity at /var/lib/fips/fips.key'")
    declarative.succeed("rm -rf /var/lib/fips && mv /etc/fips/fips.key.saved /etc/fips/fips.key")
    declarative.succeed("systemctl reset-failed fips.service && systemctl start fips.service")
    declarative.wait_until_succeeds("fipsctl show status")

    # Mesh nftables baseline: inbound + forward rules loaded, survives gapless
    # fips-firewall reload and nftables.service reload (which flushes ruleset).
    def check_nft():
      ruleset = declarative.succeed("nft list table inet fips")
      assert "tcp dport 22 accept" in ruleset, f"missing inbound extraRule:\n{ruleset}"
      assert "fd12:3456::10" in ruleset, f"missing forward extraForwardRule:\n{ruleset}"

    check_nft()
    declarative.succeed("systemctl reload fips-firewall.service")
    check_nft()
    declarative.succeed("systemctl reload nftables.service")
    declarative.wait_until_succeeds("nft list table inet fips")
    check_nft()
  '';
}
