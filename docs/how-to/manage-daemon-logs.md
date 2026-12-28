# Manage the Daemon's Logs

By default the daemon writes its log to stdout, and the platform's
service manager or log service keeps it. This guide covers finding the
log, limiting the space it takes, letting the daemon keep its own file
where nothing else rotates it, and choosing what is logged.

## Find the log

The [Daemon log column](../reference/packages.md#installed-files) in
the packages reference gives the place for each package. In short:

| Platform | Read it with |
| -------- | ------------ |
| Linux with systemd | `sudo journalctl -u fips -f` |
| OpenWrt | `logread -e fips -f` |
| macOS | `tail -F /usr/local/var/log/fips/fips.log` |
| FreeBSD, pfSense | `tail -F /var/log/fips.log` |
| Windows | `C:\ProgramData\fips\fips.log`, from an elevated prompt |

Use `tail -F`, not `tail -f`: the live file keeps its name when it is
rotated, and `-F` follows the name.

The daemon writes plain text, so the journal and the system log do not
know its levels: `journalctl -p warning` misses its warnings. Match the
level in the line instead:

```sh
sudo journalctl -u fips -b | grep -E ' (WARN|ERROR) '
```

## Limit the space the log takes

Who rotates the log decides where its limits are:

- **systemd**: the journal's own limits, for every service together
  (`SystemMaxUse=` in `journald.conf`).
- **OpenWrt**: the system log's buffer in memory (`log_size` in
  `/etc/config/system`).
- **FreeBSD and pfSense**: `newsyslog`, at 1000 KB with five compressed
  files. The package owns that entry, so to keep more, let the daemon
  keep the file, as below.
- **macOS and Windows**: the daemon itself, by the two keys below.

Where the daemon keeps the file, set in `fips.yaml`:

```yaml
node:
  log_max_size_mb: 25   # roll the file at 25 MiB; default 10
  log_max_files: 9      # rolled files kept beside it; default 4
```

The log then takes at most about `log_max_size_mb` times one more than
`log_max_files`, here 250 MiB. The rolled files are `fips.log.1`, the
newest, to `fips.log.9`. They are not compressed. The limits apply from
the next [restart](#restart-the-daemon).

## Let the daemon keep its own file

Do this only where nothing rotates what the daemon prints: a
supervisor that appends stdout to a plain file, or a container whose
output is kept without a limit. Where the journal or the system log
holds the log already, leave it there.

1. Name the file in `fips.yaml`:

   ```yaml
   node:
     log_file: /var/log/fips/fips.log
   ```

   The daemon creates the directory if it can. The daemon's user must
   be able to write there, because rolling renames files. The file must
   not be a symlink on Unix: the daemon refuses one and does not start.

   To set it on the command line instead, start the daemon with
   `--log-file <file>`. The flag overrides the key, and also catches an
   error in the configuration itself, which is read before the key is
   known.

2. [Restart the daemon](#restart-the-daemon).

3. Check the first line of the new file:

   <!-- markdownlint-disable MD013 -->
   ```text
   2026-12-06T18:18:33.971777Z  INFO fips: Logging to file path=/var/log/fips/fips.log max_bytes=10485760 max_files=4
   ```
   <!-- markdownlint-enable MD013 -->

Stdout is empty from then on. Errors from before the file is open, such
as a configuration that does not load, still go to stderr.

Do not let a second tool rotate the file. The daemon does not reopen
its log when asked: it has no handler for `SIGHUP`, so the signal a
`logrotate` rule usually sends would stop it. On FreeBSD and pfSense
choose a path other than `/var/log/fips.log`, which `newsyslog` already
rotates.

On macOS and Windows the file is already set. The macOS service passes
`--log-file`, and the Windows service always writes `fips.log` beside
its configuration. A `node.log_file` there is ignored, with the warning
`node.log_file ignored: the log is already open`.

## Choose what is logged

`node.log_level` sets the level for the whole daemon: `error`, `warn`,
`info` (the default), `debug` or `trace`. The Nostr library is the
exception: it stays at `info` unless you choose `trace`.

```yaml
node:
  log_level: debug
```

To raise one part of the daemon only, set `RUST_LOG` in its
environment. It replaces `node.log_level`. With systemd:

```sh
sudo systemctl edit fips
# Add:
# [Service]
# Environment=RUST_LOG=info,fips::ipv6tun=debug
sudo systemctl restart fips
```

Begin the value with a level, as here. A part it does not name is not
logged at all, so `RUST_LOG=fips::ipv6tun=debug` alone silences the rest
of the daemon. A bare `RUST_LOG=debug` also logs every message to and
from the Nostr relays; use `debug,nostr=info,nostr_sdk=info` to keep
them out.

The filter names are the ones printed after the level in each line.
Useful ones:

<!-- markdownlint-disable MD013 -->
| To see | Add |
| ------ | --- |
| Link handshakes and rekeys | The filter in [read-handshake-and-rekey-logs.md](read-handshake-and-rekey-logs.md#turn-on-the-debug-lines) |
| Path changes on a multipath link | `fips::node::handlers::path=debug` |
| The TUN, `.fips` DNS and ICMPv6 | `fips::ipv6tun=debug` |
| Nostr discovery and NAT traversal | `fips::nostr=debug` |
| One transport | `fips::transport::udp=debug`, or `ethernet`, `tcp`, `tor`, `nym`, `ble` |
<!-- markdownlint-enable MD013 -->

Names from before v0.6.0, such as `fips::upper::tun`, still parse but
match nothing. The upgrade guide
[lists what moved](upgrade-a-node-to-v0.6.md#rust_log-targets), and the
[full list of targets](../reference/cli-fips.md#log-targets) is in the
`fips` reference.

`debug` is much larger than `info`. Raise the limits above before
leaving it on, and set it back when you are done. The journal also
drops lines from a service that logs very fast; its own log says how
many it suppressed.

## Restart the daemon

Every setting on this page is read when the daemon starts:

```sh
sudo systemctl restart fips                           # Linux with systemd
/etc/init.d/fips restart                              # OpenWrt
sudo launchctl kickstart -k system/com.fips.daemon    # macOS
sudo service fips restart                             # FreeBSD
/usr/local/etc/rc.d/fips.sh restart                   # pfSense
```

On Windows, run `Restart-Service fips` in an elevated PowerShell.

## When something is wrong

<!-- markdownlint-disable MD013 -->
| Symptom | Cause |
| ------- | ----- |
| `Cannot open log file <file>: <error>` on stderr, and the daemon exits | The path cannot be opened: no permission, a missing drive, or a symlink |
| The journal, or the old file, stops when you set `node.log_file` | The log moved to the new file |
| Few lines or none after you set `RUST_LOG` | The value does not begin with a level, or names a target from before v0.6.0 |
| The file grows past `log_max_size_mb` | A roll failed, which the daemon cannot log. The directory may not be writable, or on Windows a viewer may hold the file open. It tries again after another `log_max_size_mb` |
| Lines are missing after the disk was full | The daemon keeps running when a log write fails, and the line is lost |
<!-- markdownlint-enable MD013 -->

## See also

- [../reference/cli-fips.md](../reference/cli-fips.md): the start-up
  lines in order, log targets and exit codes
- [../reference/configuration.md](../reference/configuration.md#general):
  the `node.log_*` keys
- [../reference/packages.md](../reference/packages.md#log-rotation):
  how each package rotates the log
- [monitor-a-node-with-metrics.md](monitor-a-node-with-metrics.md):
  counters to alert on
