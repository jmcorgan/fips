# crates/repo-checks/src/tests

The repository checks, one file per subject, declared from `mod.rs` and
compiled for this crate's unit tests only. Test names are
`tests::<file>::<test>`.

- `mod.rs`: declares the files and holds `repo_root()`, the repository's top
  directory, two levels above the crate. It fails by name when the
  directory holds no workspace manifest, so a check cannot quietly read
  nothing.
- `packaging.rs`: the shipped packaging files agree with each other and with
  the code that consumes them: the `.deb` and AUR packages declare the
  `nftables` the firewall unit runs; the FreeBSD log rotation signals the
  daemon's supervisor; the `.deb` removal and the tarball uninstall undo
  everything `fips-dns-setup` does; the Windows installer's ordering, ACLs,
  refusals, `icacls` calls and handling of a running service; the upgrade
  commands the Windows checks type are the documented ones; the shipped
  configurations name only cargo features fips-mesh defines, and the OpenWrt
  one offers no BLE block; the DNS setup script's hint names no package
  manager; the OpenWrt services respawn without limit and the systemd units
  back off between restarts; and the packaged `fips.nft` scopes its forward
  chain and includes its drop-ins first. Files are read at run time, so a missing one is a named
  failure. The `.deb` metadata and the features are read from
  `crates/fips/Cargo.toml`.
- `openwrt_config.rs`: the configuration the OpenWrt package ships parses
  as fips-mesh's `Config`, through the library's public API, and keeps its
  absence policy: the interfaces the setup helpers create are optional, the
  wired ports are not.
- `settle_rules.rs`: the XX flow's incidental rules
  (`crates/fips-core/src/proto/fmp/flow/rules.txt`, rule IDs `XX-NN`), the
  tests that record them (`current.txt` beside it), and the doc line each
  such test carries, held together over both crates' tests: every listed
  test exists and names in its doc line exactly the rules it is listed
  under, every rule marked tested lists a test and none marked untested
  does, and every test whose doc line names an XX rule is listed. The
  settlement core's own lists (`crates/fips-core/src/proto/settle/`, rule
  IDs `S-NN`) mark master's node tests and are not checked on next. Each
  check finds a planted line; the planted test with no doc line is this
  check's own.

## Rules for this level

- A check here reads files outside the crate whose behaviour it guards; a
  check that reads only one crate's own files belongs in that crate.
- Resolve every repository path through `repo_root()`, not from
  `CARGO_MANIFEST_DIR` directly.
- Keep this list in step with the directory.
