# packaging/windows

The Windows `.zip` package. `build-zip.ps1` (`make zip`, and
`.github/workflows/package-windows.yml` with `-NoBuild`) writes
`deploy/fips-<version>-windows-x86_64.zip`, a flat archive of `fips.exe`,
`fipsctl.exe` and `fipstop.exe`, `fips.yaml` and `hosts` from
`../common/`, the two service scripts below, and a `README.txt` that
`build-zip.ps1` generates. The package workflow fails if any of those
eight files is missing from the archive. `fips-gateway` is not in the
zip, and neither is `wintun.dll`: the operator downloads it and puts it
beside `fips.exe`.

## Files

- `build-zip.ps1`: builds (unless `-NoBuild`) and stages the zip. The
  text of the shipped `README.txt`, the user's install, upgrade and
  configuration notes, is a here-string in this script; edit it there.
- `install-service.ps1`: run elevated from the unpacked zip, to install or to
  upgrade. Before its first change it stops a running service, waits up to 30 s
  for its process and ends it if it is still there; it starts the service again
  at the end, and also when a refusal or an error stops the installer in
  between. A stopped service stays stopped. It then creates
  `C:\ProgramData\fips` with an ACL limited to SYSTEM and Administrators, or
  restricts an existing one, before writing anything into it, and refuses a
  link, a directory owned by another account, or a link or folder inside it; the
  only recovery it offers for a refused directory is deleting it. It refuses a
  `peers.allow`, `peers.deny` or `fips.key` left under `\etc\fips` by earlier
  releases when there is none in `C:\ProgramData\fips`, since the service does
  not read them there, creates empty `peers.allow` and `peers.deny`, copies the
  binaries (and `wintun.dll` if present) to `C:\Program Files\fips`, copies
  `fips.yaml` and `hosts` only if absent, sets the machine-wide `FIPS_CONFIG`,
  adds the install directory to `PATH`, and registers the service with
  `fips.exe --install-service`.
- `uninstall-service.ps1`: run elevated. Stops the service, unregisters it
  with `fips.exe --uninstall-service`, removes `C:\Program Files\fips`,
  its `PATH` entry and `FIPS_CONFIG`. `-RemoveAll` also removes
  `C:\ProgramData\fips`, the configuration and identity key included.
- `PSScriptAnalyzerSettings.psd1`: the settings for the PowerShell lint
  job in `.github/workflows/ci.yml`, which runs PSScriptAnalyzer over
  `packaging/windows/*.ps1`, failing on warnings and errors. Each excluded
  rule carries its reason.

## Rules for changing these files

- `crates/repo-checks/src/tests/packaging.rs` reads `install-service.ps1` as text and checks
  the order of its steps (the directory is restricted before any path
  inside it is used, and the refusals come before `--install-service`),
  the ACL's two well-known SIDs and owner, the `icacls` calls, the peer
  ACL files and the legacy-file refusals, that no refusal offers
  `takeown` as the recovery, and that a running service is stopped before
  the first change and started again on success and on failure. Read those
  tests before restructuring the script.
- No CI job runs the installer over a running service. After changing
  `install-service.ps1`, run the checks in `testing/windows/` on GitHub's
  Windows runners by hand (`.github/workflows/windows-installer-checks.yml`).
- The upgrade command is written in `docs/reference/packages.md` and in the
  zip's `README.txt`; `testing/windows/upgrade-steps.txt` holds the first,
  and a test in `packaging.rs` compares the two.
- Use well-known SIDs, not account names, which are translated on
  non-English Windows.
- A new file in the zip needs a line in `build-zip.ps1` and in the
  expected-file list in `.github/workflows/package-windows.yml`.
