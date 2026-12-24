# Windows installer checks

Host checks for the Windows service installer
(`packaging/windows/install-service.ps1`), the upgrade from an earlier
release, and the documented install, upgrade and remove commands. They run
on disposable GitHub-hosted `windows-latest` runners, from
`.github/workflows/windows-installer-checks.yml`. They change the machine:
they install the service, add a local account, and write under `C:\etc\fips`,
`C:\ProgramData\fips` and `C:\Program Files\fips`. Run them only on a host
you can throw away.

## Running them

The workflow is started by hand and by nothing else, so it gates no push and
no tag. Run it at every release candidate, and after a change to
`packaging/windows/` or to the daemon's Windows service code. It takes the
new version in one of three forms:

```sh
# A published release or release candidate.
gh workflow run windows-installer-checks.yml --ref <branch or tag> \
  -f new_source=release -f new=v0.6.1-rc1 -f old_tag=v0.6.0

# The zip a Windows Package run built from a branch, within 30 days.
gh workflow run windows-installer-checks.yml --ref <branch> \
  -f new_source=run -f new=<run ID> -f old_tag=v0.5.4

# A zip built from the ref the workflow is run on.
gh workflow run windows-installer-checks.yml --ref <branch> \
  -f new_source=build -f old_tag=v0.5.4
```

`--ref` chooses the copy of the checks that runs, and for `build` also what
is tested. Check an upgrade from v0.5.4 as well as one from the last release:
a v0.5.x service with a TUN never exits when it is stopped, and only a
v0.5.x release has files in `\etc\fips` to carry over.

The run is green when every job is. Each job's log ends with one line per
check and `RESULT: GREEN` or `RESULT: RED`, and its artifact holds the
installer's output, the service log and `results.json`. To see that the
checks can fail, add `-f expect_version='0.0.0 (rev 0)'`: every case that
reads the new version's string then fails, which is all of them but `legacy`,
`keyrefusal`, `keymove inplace` and `docs`.

## Files

- `resolve.sh`: the workflow's first job. It fetches the zips, checks each
  published one against its release's `checksums-windows.txt`, and that file's
  signature from v0.6.0 on, derives the version string each `fips.exe` must
  print from the version and commit of its tag, run or checkout, and chooses
  the cases. It holds every version boundary: whether the new installer stops
  a running service (from v0.6.1), and whether the old release reads
  `\etc\fips` and hangs when stopped (before v0.6.0). It leaves out the cases
  the pair cannot run and says so in the run's summary. It refuses a new
  version before v0.6.0, whose behaviour in `\etc\fips` these checks do not
  describe.
- `installer-checks.ps1`: the checks. One mode, and for some modes one
  variant, per fresh host:
  - `fresh`: install on a clean host and rerun; the config directory's ACL;
    the empty peer ACL files; peer lists planted in `\etc\fips` by a standard
    user and not applied, with a current file present and with it removed;
    reruns over existing files and over a running service; which config the
    service loads; the warnings that name each file in `\etc\fips`; the
    version string.
  - `legacy`: the refusal when `\etc\fips` holds a peer list and
    `C:\ProgramData\fips` does not.
  - `keyrefusal`: a console run that uses none of the files in `\etc\fips`,
    with the same config named by `-c` as the control, and the installer's
    refusal when `\etc\fips\fips.key` exists and `C:\ProgramData\fips\fips.key`
    does not.
  - `upgrade`: the old release installed with its own installer and a
    persistent key, then the new installer.
    - `none`: over a stopped service, which must stay stopped; the node's
      address is kept.
    - `steps`: the documented upgrade commands over a node with a TUN and a
      connected peer, then again over the new version.
    - `running`: the installer alone, in the job's own PowerShell, over the
      same node; a refusal, after which the service must be running again; and
      a rerun over the new version. Only for an installer that stops the
      service.
    - `literal`: `sc.exe stop`, the installer and `sc.exe start` back to back,
      as the zip's `README.txt` said up to v0.6.0. With an installer that does
      not stop the service, the check requires the failure that release has.
    - `etcpeers`: from an old release enforcing a peer list in `\etc\fips`.
  - `keymove`: an old release registered by hand with
    `fips.exe --install-service`, running from `\etc\fips` with a persistent
    key. `notes` moves the files first. `repoint` runs the installer first and
    follows its message. `keyonly` moves the key without its settings: the
    service refuses to start and keeps the key. `inplace` copies the new
    binaries over the old ones with no installer.
  - `repoint`: an old release registered by hand from another folder with a
    manual start type, which the installer must repoint and keep manual.
  - `docs`: the install and remove commands of `docs/reference/packages.md`,
    with `wintun.dll` in the zip's folder.
- `run-installer.ps1`: runs the installer inside a try/catch in a child
  process of the same PowerShell, and prints the type, message and error id of
  whatever stopped it.
- `run-steps.ps1`: runs a file of commands one after the other in a new
  process of the same PowerShell, and records when each began and ended, its
  exit code and its errors.
- `upgrade-steps.txt`: the upgrade command of `docs/reference/packages.md`.
  `upgrade-steps-v0.6.0.txt`: the commands of the v0.6.0 release notes, for an
  installer that does not stop the service. A test in
  `crates/repo-checks/src/tests/packaging.rs` fails when either differs from
  its document.

## Rules

- Every check prints `CHECK <id> PASS|FAIL|DATA|NOTRUN :: <evidence>`. The
  script exits 1 if any check fails, is not run, or never reports; each mode
  lists the checks it must report.
- An expectation that depends on a version is a switch of
  `installer-checks.ps1` that `resolve.sh` sets, or a case `resolve.sh` leaves
  out. Neither the script nor the workflow compares versions.
- The new release reads nothing under `\etc\fips`. Each `\etc\fips` check
  therefore requires a file there to be ignored and reported, and is paired
  with a control that shows the same file in use by the old release, or named
  with `-c`.
- The installer runs under the PowerShell of the workflow step: Windows
  PowerShell 5.1 (`shell: powershell`) and PowerShell 7 (`shell: pwsh`) are
  separate jobs. `literal`, `steps` and `docs` type the documented commands,
  which name `powershell` themselves, so the installer runs under 5.1 there in
  both.
- Checks of `\etc\fips` run from the system drive. The path is relative to the
  current drive, and the runner's working directory is on another one.
- Results are runner evidence (Windows Server). They say nothing about a
  desktop edition, where default object owners and the ACL on `C:\` can
  differ.
