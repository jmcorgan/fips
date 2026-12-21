# Packages

What differs between the FIPS package formats. The first section is how
each format upgrades; the configuration and behaviour changes to check
before moving a node to a new release are in the how-to guides, such as
[../how-to/upgrade-a-node-to-v0.6.md](../how-to/upgrade-a-node-to-v0.6.md).
The sections after it give, for each format, the release files, the
install and remove commands, the installed paths, the services and how
they restart, `.fips` DNS integration, version numbers, declared
dependencies and logs. How to build each package is in
`packaging/README.md` in the source tree.

## Upgrading a packaged node

Every format keeps a `fips.yaml` you edited, and the identity key beside
it, across an upgrade.

<!-- markdownlint-disable MD013 -->
| Format | Upgrade with | The running daemon | Afterwards |
| ------ | ------------ | ------------------ | ---------- |
| `.deb` (Debian, Ubuntu) | `sudo apt install ./fips_<version>_<arch>.deb` | Stopped before the files are replaced, then enabled and started, even if it was stopped or disabled before, unless the unit is masked. `fips-dns` is started again if it is enabled, `fips-gateway` is restarted if it is enabled, and a running `fips-firewall` is reloaded in place | Nothing, unless you had stopped or disabled `fips`: stop and disable it again. A daemon or `fips-dns` that does not come up within 60 s fails the upgrade, which prints the unit's status but not the reason: read `sudo journalctl -u fips`, or `-u fips-dns`, fix the cause, then run `sudo dpkg --configure -a`. An upgrade without a terminal stops at dpkg's question about an edited `fips.nft`, with the services stopped; [the upgrade guide](../how-to/upgrade-a-node-to-v0.6.md#debian-and-ubuntu-an-edited-fipsnft) gives the options that answer it |
| RPM (Fedora, RHEL) | `sudo dnf install ./fips-mesh-<version>-<release>.<arch>.rpm` | `fips`, `fips-dns` and `fips-gateway` are restarted after the upgrade if they were running, and a running `fips-firewall` is reloaded in place. The restart is queued, so the upgrade does not wait for it | Check `systemctl status fips` |
| Arch (AUR) | `yay -S fips`, or `yay -Syu`. The first v0.6.0 build of the `fips` package needs the FIPS release key in your keyring: run `gpg --import keys/pgp/*.asc` in the package directory, or accept your AUR helper's offer to import it, and see [verify-downloads.md](../how-to/verify-downloads.md#6-arch-linux-aur) to check its fingerprint. The `fips-git` package does not need it | Keeps running the old binary | `sudo systemctl restart fips.service`, as the package prints, and `sudo systemctl restart fips-gateway.service` if you run the gateway |
| Linux tarball | `sudo ./fips-<version>-linux-<arch>/install.sh`, from the new tarball | `install.sh` installs the binaries, stops `fips`, `fips-dns` and `fips-gateway` if they are running, installs the units, and starts again the ones that were | Nothing, except that `install.sh` enables `fips.service` and `fips-dns.service` on every run: disable `fips-dns` again if you had turned it off |
| NixOS | Update the `fips` flake input, then `sudo nixos-rebuild switch` | The unit's command names the new package, so the switch restarts `fips.service` | Nothing, except from v0.5.x: copy the state from `/var/lib/fips` to `/etc/fips` before or straight after the switch, or `fips.service` refuses to start ([how](../how-to/upgrade-a-node-to-v0.6.md#nixos-state-moved-from-varlibfips-to-etcfips)) |
| FreeBSD | `pkg install ./fips-<version>-freebsd-amd64.pkg`, or `pkg upgrade` | Keeps running the old binary. An upgrade from 0.5.3 or earlier stops it | `service fips restart`, which also starts a stopped daemon, and `service fips_dns restart` if you use it. The package prints this |
| pfSense | `pkg install ./<file>.pkg`, not `pkg add`, which skips the package's upgrade steps | Stopped before its binary is replaced | Check `/usr/local/etc/rc.d/fips.sh status`, and start the daemon if it is not running |
| macOS | `sudo installer -pkg fips-<version>-macos-<arch>.pkg -target /` | Stopped, with the BLE agent, before the files are replaced; the installer waits for each to exit, and kills one still running after 30 s. Both are then started again | Nothing |
| OpenWrt 24.10 and earlier (`.ipk`) | `opkg install /tmp/fips_v<version>_<arch>.ipk` | `fips` and `fips-gateway` are stopped, without being disabled. Then `fips` is enabled and started, even if it was stopped or disabled before, and `fips-gateway` is started if it is enabled | Nothing, unless you had stopped or disabled `fips`: stop and disable it again. An upgrade from 0.5.1 or earlier also enables `fips-gateway`, so disable it again if it was off. Do not use `--force-reinstall`, which leaves `fips-gateway` disabled |
| OpenWrt 25 and later (`.apk`) | `apk add --allow-untrusted /tmp/fips_v<version>_<arch>.apk` | As for the `.ipk` | From v0.5.x, on a router that runs the gateway: once the LAN is back, run `/etc/init.d/fips restart` and check that `fipsctl show transports` lists the `lan` transport ([why](../how-to/upgrade-a-node-to-v0.6.md#restart-fips-after-upgrading-a-gateway-router)). If you had stopped or disabled `fips`, stop and disable it again |
| Windows (`.zip`) | The commands in [Upgrading on Windows](#upgrading-on-windows) | Must have exited first: with `fips.exe` still running, the installer fails copying `fips.exe` after it has already changed the configuration directory | Nothing |

<!-- markdownlint-enable MD013 -->

The RPM and pfSense packages are new in v0.6.0, so on those platforms a
node moving from v0.5.x installs the package rather than upgrading it.

A Fedora or RHEL node that runs the v0.5.x Linux tarball keeps running
it after the RPM is installed, with no warning: the tarball's units in
`/etc/systemd/system` take priority over the RPM's, and they start
`/usr/local/bin/fips`. Move it in this order:

1. Run the old tarball's `sudo ./uninstall.sh`. It keeps `/etc/fips`,
   with the config and the identity key.
2. Install the RPM.
3. If the tarball node ran `fips-firewall`, merge
   `/etc/fips/fips.nft.rpmnew` into `/etc/fips/fips.nft`, since the RPM
   keeps the tarball's file, and run
   `sudo systemctl enable --now fips-firewall`. Doing this now puts the
   firewall up before the daemon joins the mesh.
4. Run `sudo systemctl start fips fips-dns`.
5. If the tarball node ran `fips-gateway`, run
   `sudo systemctl enable --now fips-gateway`.

Steps 3 and 5 are needed because `uninstall.sh` disabled those units and
the RPM enables only `fips` and `fips-dns`.

Run `uninstall.sh` first, not after: it deletes `/usr/lib/fips`, which
the RPM installs. A node moving from the tarball to the `.deb` follows
the same five steps, with the `.deb` in place of the RPM: on a first
install the `.deb` also enables `fips` and `fips-dns` without starting
them, enables neither `fips-firewall` nor `fips-gateway`, and asks
whether to keep the tarball's `fips.nft`. If you keep it, the file to
merge in step 3 is `/etc/fips/fips.nft.dpkg-dist`.

On OpenWrt, `packaging/openwrt-ipk/README.md` in the source tree covers
the upgrade cases that need a step of their own: an older firewall
setup, the 802.11s mesh's basic rates, transport blocks without
`optional: true`, the gateway's old LAN prefix, and the restart a gateway
router on 25.12 needs. On pfSense, `packaging/pfsense/README.md` covers
firmware upgrades.

### Upgrading on Windows

In an elevated PowerShell, from the folder of the unpacked new zip:

```powershell
sc.exe stop fips
Wait-Process -Name fips -Timeout 30 -ErrorAction SilentlyContinue
Stop-Process -Name fips -Force -ErrorAction SilentlyContinue
Wait-Process -Name fips -Timeout 10 -ErrorAction SilentlyContinue
powershell -ExecutionPolicy Bypass -File .\install-service.ps1
sc.exe start fips
```

`sc.exe stop` returns before the service has stopped. The service can
take a few seconds more to exit, and a v0.5.4 service with a working TUN
may never exit, while the installer cannot replace `fips.exe` as long as
it runs. The next three commands therefore wait up to 30 seconds for
`fips.exe` to exit, end it if it has not, and wait for it to be gone.
They act on every running `fips.exe`, including one you started by hand.
When the process is ended this way, Windows marks the service stopped
and does not start the old binary again, because the service is
registered with no recovery actions. The `README.txt` in the v0.6.0 zip
gives a shorter sequence without the wait, which can fail; use this one.

If the installer stops with an error, fix what it names and run all the
commands again.

## Release files

Each release attaches these files to its GitHub release, with one
checksum file per platform (`checksums-linux.txt`,
`checksums-freebsd.txt`, `checksums-macos.txt`, `checksums-openwrt.txt`
and `checksums-windows.txt`) giving each file's SHA-256. The source
tarball, `fips-<version>-source.tar.gz`, has its own,
`checksums-source.txt`, from v0.6.0 on. `<version>` is
the release tag without its leading `v`, such as `0.6.0` or
`0.6.0-rc1`; the OpenWrt file names put the `v` back, as in
`fips_v0.6.0_x86_64.ipk`, and the FreeBSD and pfSense file names turn
the `-` into `.`, as in `fips-0.6.0.rc1-freebsd-amd64.pkg`. In the RPM
file name, `<version>-<release>` is the RPM version that
[Versions](#versions) gives, such as `0.6.0-1` for a release and
`0.6.0-rc1` for a release candidate.
[Versions](#versions) also gives the version each package manager sees.

<!-- markdownlint-disable MD013 -->
| Format | File | Architectures | Package name |
| ------ | ---- | ------------- | ------------ |
| `.deb` | `fips_<version>_<arch>.deb` | `amd64`, `arm64` | `fips` |
| RPM | `fips-mesh-<version>-<release>.<arch>.rpm` | `x86_64`, `aarch64` | `fips-mesh`, because Fedora's `fips` is an unrelated image viewer that owns `/usr/bin/fips`. The package conflicts with it |
| Linux tarball | `fips-<version>-linux-<arch>.tar.gz` | `x86_64`, `aarch64` | None |
| Arch (AUR) | No release file: the AUR builds from source | `x86_64` | `fips` (release tags) and `fips-git` (the default branch), which conflict with each other |
| NixOS | No release file: the flake at the repository root builds from source | `x86_64-linux`, `aarch64-linux` | `fips` (set by `nixosModules.default`, or `pkgs.fips` via `overlays.default`) |
| FreeBSD | `fips-<version>-freebsd-amd64.pkg` | `amd64` | `fips` |
| pfSense | `fips-<version>-pfsense-ce2.8-amd64.pkg` for CE 2.8.1, and `fips-<version>-pfsense-ce2.9-plus26-amd64.pkg` for CE 2.9.0 and Plus 26.x on Intel | `amd64` | `fips` |
| macOS | `fips-<version>-macos-<arch>.pkg` | `arm64`, `x86_64` | Installer package identifier `com.fips.pkg` |
| OpenWrt 24.10 and earlier | `fips_v<version>_<arch>.ipk` | `aarch64_cortex-a53`, `x86_64` | `fips` |
| OpenWrt 25 and later | `fips_v<version>_<arch>.apk` | `aarch64_cortex-a53`, `x86_64` | `fips` |
| Windows | `fips-<version>-windows-x86_64.zip` | `x86_64` | None |

<!-- markdownlint-enable MD013 -->

The `.ipk` and `.apk` are also announced over Nostr in NIP-94 events,
and the `.ipk` is uploaded to Blossom; see
`packaging/openwrt-ipk/README.md` in the source tree. No pfSense package
is published for ARM appliances, and no FreeBSD package for `aarch64`.

## Installing and removing

<!-- markdownlint-disable MD013 -->
| Format | Install | Remove, keeping configuration | Remove configuration and keys too |
| ------ | ------- | ----------------------------- | --------------------------------- |
| `.deb` | `sudo apt install ./fips_<version>_<arch>.deb` | `sudo apt remove fips` | `sudo apt purge fips` |
| RPM | `sudo dnf install ./fips-mesh-<version>-<release>.<arch>.rpm` | `sudo dnf remove fips-mesh` | `sudo dnf remove fips-mesh`, then delete `/etc/fips` yourself: RPM has no purge |
| Linux tarball | `tar -xzf fips-<version>-linux-<arch>.tar.gz`, then `sudo ./fips-<version>-linux-<arch>/install.sh` | `sudo ./fips-<version>-linux-<arch>/uninstall.sh` | `sudo ./fips-<version>-linux-<arch>/uninstall.sh --purge` |
| Arch (AUR) | `yay -S fips`, or `yay -S fips-git` | `sudo systemctl disable --now fips.service` and each other `fips` unit you enabled, then `sudo pacman -R fips` (or `fips-git`) | As for keeping it, then delete `/etc/fips` |
| NixOS | `services.fips.enable = true;` with the module from the flake, then `sudo nixos-rebuild switch` | `services.fips.enable = false;`, then `sudo nixos-rebuild switch` | As for keeping it, then delete `/etc/fips` |
| FreeBSD | `pkg add ./fips-<version>-freebsd-amd64.pkg`, then `sysrc fips_enable=YES fips_dns_enable=YES`, `service fips start` and `service fips_dns start` | `pkg delete fips` | As for keeping it, then delete `/usr/local/etc/fips` |
| pfSense | `pkg add ./<file>.pkg`, then `/usr/local/etc/rc.d/fips.sh start`, and `/usr/local/libexec/fips/fips-dns-setup` for `.fips` names | `pkg delete fips` | As for keeping it, then delete `/usr/local/etc/fips` |
| macOS | `sudo installer -pkg fips-<version>-macos-<arch>.pkg -target /` | `sudo packaging/macos/uninstall.sh`, from a copy of the source tree: the package does not install it | As for keeping it, then delete `/usr/local/etc/fips` and `/usr/local/var/log/fips` |
| OpenWrt (`.ipk`) | `opkg install /tmp/fips_v<version>_<arch>.ipk` | `opkg remove fips` | As for keeping it, then delete `/etc/fips` |
| OpenWrt (`.apk`) | `apk add --allow-untrusted /tmp/fips_v<version>_<arch>.apk`; add `--no-network --repositories-file /dev/null` on a router with no internet access | `apk del fips` | As for keeping it, then delete `/etc/fips` |
| Windows | Put `wintun.dll` from <https://www.wintun.net/> in the unpacked folder, then from that folder, elevated: `powershell -ExecutionPolicy Bypass -File install-service.ps1` | Elevated, from the unpacked folder: `powershell -ExecutionPolicy Bypass -File uninstall-service.ps1` | The same with `-RemoveAll` |

<!-- markdownlint-enable MD013 -->

The Arch package has no removal script, so `pacman -R` leaves a running
daemon running; stop it first, as the table shows.

### What a remove keeps

<!-- markdownlint-disable MD013 -->
| Format | A remove deletes | A remove keeps |
| ------ | ---------------- | -------------- |
| `.deb` | The binaries and units, after stopping and disabling all four units, and any resolver file `fips-dns-setup` wrote, restarting that resolver | `/etc/fips`: `fips.yaml`, `fips.key`, `fips.pub`, `hosts`, `fips.nft` and `fips.d/`. Also the `fips` group, and whether `fips-dns` was enabled (see [`.fips` DNS integration](#fips-dns-integration)). A purge deletes all of these and `/run/fips` |
| RPM | The binaries and units, after stopping and disabling them, `/run/fips`, and any resolver file `fips-dns-setup` wrote, restarting that resolver | `/etc/fips` with `fips.yaml`, `fips.key` and `fips.pub`, which are not package files, and the `fips` group. An edited `hosts` or `fips.nft` is kept as `hosts.rpmsave` or `fips.nft.rpmsave` |
| Linux tarball | The binaries, units, DNS helpers and tmpfiles entry, after stopping and disabling the units, and any resolver file `fips-dns-setup` wrote, restarting that resolver | `/etc/fips` and the `fips` group. `--purge` deletes both |
| Arch (AUR) | The package's files, including an unedited `fips.yaml`, `hosts` and `fips.nft` | An edited `fips.yaml`, `hosts` or `fips.nft`, as `<name>.pacsave`; `fips.key` and `fips.pub`; the `fips` group |
| NixOS | The units and the systemd-resolved settings | `/etc/fips` (`fips.yaml`, `fips.key`, `fips.pub`, `hosts`, `peers.allow`, `peers.deny`, `fips.d/`) |
| FreeBSD | The package's files, after stopping `fips_dns` and `fips` and removing the `fips.` resolver drop-in. `fips.yaml` and `hosts` only while they are still identical to the shipped samples | An edited `fips.yaml` or `hosts`, `fips.key`, `fips.pub`, `/var/log/fips.log` and its rotations, the `fips` group, and the `rc.conf` settings |
| pfSense | The package's files, after stopping the daemon and taking the `.fips` block out of the DNS Resolver's custom options. `fips.yaml`, `hosts` and `fips.conf` only while they are still identical to the shipped samples | An edited `fips.yaml`, `hosts` or `fips.conf`, `fips.key`, `fips.pub`, `/var/log/fips.log`, the `fips` group, and the log rotation entry under `/var/etc` |
| macOS | The binaries, the launchd daemon and BLE agent, after stopping them, and `/etc/resolver/fips` | `/usr/local/etc/fips` (`fips.yaml`, `fips.key`, `fips.pub`, `hosts`), `/usr/local/var/log/fips`, the `fips` group, and each user's `~/Library/Logs/fips` |
| OpenWrt | The package's files, after stopping and disabling `fips` and `fips-gateway`, including `fips.yaml` if it is unedited | An edited `fips.yaml`, `fips.key` and `fips.pub`; `/etc/fips/gateway-old-prefix.until`, which a first install writes; and everything the first-boot setup added. That is the `fips` firewall zone, with the lan-to-`fips` forwarding (`firewall.fips_lan`) and the IPv6 ping rule (`firewall.fips_ping`) it adds beside the zone; the module lists `/etc/modules.d/tun`, `/etc/modules.d/br-netfilter` and `/etc/modules.d/nf-conntrack`; and the dnsmasq `.fips` forwarding and its `fips` rebind domain. Where 802.11s mesh interfaces made by `fips-mesh-setup` existed, it also keeps their place in the `fips_mesh` firewall zone, and the zone if the setup created it, and the `basic_rate` the setup gave any of them that had none |
| Windows | The service, after stopping it, `C:\Program Files\fips`, its `PATH` entry and `FIPS_CONFIG` | `C:\ProgramData\fips`: `fips.yaml`, `fips.key`, `fips.pub`, `hosts`, `peers.allow`, `peers.deny` and the log. `-RemoveAll` deletes it |

<!-- markdownlint-enable MD013 -->

Wherever a remove keeps `fips.key`, it also keeps any `fips.key.unused`
beside it: the name a release before v0.6.0 moved a key to when it found
one at an ephemeral start.

## Installed files

`fips.key` is written only with `node.identity.persistent: true`;
`fips.pub` is written on every start. Both go beside the configuration
file the daemon reads.

<!-- markdownlint-disable MD013 -->
| Format | Binaries | Configuration and identity key | Daemon log |
| ------ | -------- | ------------------------------ | ---------- |
| `.deb`, RPM | `fips`, `fipsctl`, `fipstop`, `fips-gateway` in `/usr/bin` | `/etc/fips/fips.yaml`, seeded from `/usr/share/fips/fips.yaml.example` only when absent; `fips.key`, `fips.pub`, `hosts`, `fips.nft` and `fips.d/` beside it | The journal: `journalctl -u fips` |
| Linux tarball | The same four in `/usr/local/bin` | `/etc/fips/fips.yaml` and the rest as for the `.deb`. An existing `fips.yaml` or `fips.nft` is kept and the new one written beside it as `fips.yaml.template` or `fips.nft.template` | The journal |
| Arch (AUR) | The same four in `/usr/bin` | `/etc/fips/fips.yaml`, a package file. An upgrade keeps an edited one and writes a changed packaged one beside it as `fips.yaml.pacnew`; `hosts` and `fips.nft` are handled the same way. `fips.key` and `fips.pub` beside it | The journal |
| NixOS | The same four on the system `PATH` via `environment.systemPackages` | `/etc/fips/fips.yaml`, either rendered declaratively from `services.fips.settings` or seeded from `services.fips.configFile` only when absent, with `fips.key`, `fips.pub`, `hosts`, `peers.allow`, `peers.deny` and `fips.d/` beside it | The journal |
| FreeBSD | `fips`, `fipsctl`, `fipstop` in `/usr/local/bin` | `/usr/local/etc/fips/fips.yaml`, seeded from `fips.yaml.sample` only when absent; `fips.key`, `fips.pub` and `hosts` beside it. Service settings in `/etc/rc.conf` | `/var/log/fips.log` (`fips_logfile`) |
| pfSense | As for FreeBSD | As for FreeBSD. Service settings in `/usr/local/etc/fips/fips.conf`, which a firmware upgrade keeps | `/var/log/fips.log` |
| macOS | `fips`, `fipsctl`, `fipstop` in `/usr/local/bin`, and `fips-ble-agent`, a hard link to `fips` | `/usr/local/etc/fips/fips.yaml`, seeded from `fips.yaml.default` only when absent; `fips.key`, `fips.pub` and `hosts` beside it | `/usr/local/var/log/fips/fips.log`. `fips.stderr.log` beside it holds only what the daemon writes before it opens `fips.log`, chiefly a failure to open it. The BLE agent logs to `~/Library/Logs/fips/ble-agent.log` for each user, and the installer to `/var/log/fips-install.log` |
| OpenWrt | `fips`, `fipsctl`, `fipstop`, `fips-gateway`, `fips-mesh-setup` and `fips-ap-setup` in `/usr/bin` | `/etc/fips/fips.yaml`, a package config file, with `fips.key` and `fips.pub` beside it. `sysupgrade` keeps all of `/etc/fips` | The system log: `logread -e fips` |
| Windows | `fips.exe`, `fipsctl.exe`, `fipstop.exe` and `wintun.dll` in `C:\Program Files\fips`, which the installer adds to the system `PATH` | `C:\ProgramData\fips\fips.yaml`, copied only when absent and named by the machine-wide `FIPS_CONFIG`; `fips.key`, `fips.pub`, `hosts`, `peers.allow` and `peers.deny` beside it. Only SYSTEM and Administrators can read the directory | `C:\ProgramData\fips\fips.log` |

<!-- markdownlint-enable MD013 -->

No format installs `fips-gateway` on FreeBSD, pfSense, macOS or
Windows. The `.deb`, RPM, Arch package and tarball also install
`/usr/lib/fips/fips-dns-setup` and `fips-dns-teardown`, and the
FreeBSD and pfSense packages install them in `/usr/local/libexec/fips`.

## Services

<!-- markdownlint-disable MD013 -->
| Format | Services | Enabled by the package | Started by a first install |
| ------ | -------- | ---------------------- | -------------------------- |
| `.deb` | `fips.service`, `fips-dns.service`, `fips-gateway.service`, `fips-firewall.service` | `fips`, on every install and upgrade, and `fips-dns` as [`.fips` DNS integration](#fips-dns-integration) describes | None: the daemon starts at the next boot, or with `sudo systemctl start fips` |
| RPM | As for the `.deb` | `fips` and `fips-dns`, on a first install only | None |
| Linux tarball | As for the `.deb` | `fips` and `fips-dns`, on every run of `install.sh` | None |
| Arch (AUR) | As for the `.deb` | None; the package prints the `systemctl enable --now` commands | None |
| NixOS | `fips.service`, `fips-gateway.service` with `services.fips.gateway.enable`, and `fips-firewall.service` with `services.fips.firewall.enable` | `fips` | `fips`, when the switch activates the configuration |
| FreeBSD | `fips` and `fips_dns` rc.d services | None: set `fips_enable` and `fips_dns_enable` with `sysrc` | None |
| pfSense | `/usr/local/etc/rc.d/fips.sh` | `fips`, through `fips_enable="YES"` in `fips.conf` | None |
| macOS | launchd daemon `com.fips.daemon`, and launchd agent `com.fips.ble-agent` in each logged-in user's session | Both, at every boot or login | Both |
| OpenWrt | `/etc/init.d/fips`, `/etc/init.d/fips-gateway` | `fips` | `fips` |
| Windows | Service `fips` (display name "FIPS Mesh Network Daemon"), automatic start | `fips` | None: `sc.exe start fips` |

<!-- markdownlint-enable MD013 -->

No package enables `fips-gateway` or `fips-firewall` on a first
install. An OpenWrt upgrade from 0.5.1 or earlier enables
`fips-gateway`, as
[Upgrading a packaged node](#upgrading-a-packaged-node) says.
Reinstalling over an existing Windows service keeps the start type it
had.

### Restart after the daemon exits

<!-- markdownlint-disable MD013 -->
| Format | Behaviour |
| ------ | --------- |
| `.deb`, RPM, Linux tarball, Arch (AUR), NixOS | `fips` and `fips-gateway` restart when they fail (`Restart=on-failure`), with a delay that grows between consecutive automatic restarts: 5 s, 7 s, 10 s, 15 s, 21 s, then 30 s for every later one. They never give up. The step count is cleared by a stop then start, a restart while the unit is running, or `systemctl reset-failed`; a run that succeeds does not clear it. systemd older than v254 ignores the growth and restarts after 5 s each time |
| OpenWrt | procd restarts `fips` and `fips-gateway` 5 s after every exit, with no limit on the number of restarts |
| macOS | launchd restarts the daemon when it exits unsuccessfully, and restarts the BLE agent whenever it exits, at most once every 10 s |
| FreeBSD, pfSense | Not restarted: `daemon(8)` runs the process without its restart option. Start it again with `service fips start`, or `/usr/local/etc/rc.d/fips.sh start` on pfSense |
| Windows | Not restarted: the service is registered with no recovery actions |

<!-- markdownlint-enable MD013 -->

## `.fips` DNS integration

On the systemd formats, `fips-dns.service` runs
`/usr/lib/fips/fips-dns-setup` to route `.fips` names to the daemon's
responder in the host's resolver, and `fips-dns-teardown` to undo it. It
requires `fips.service`. Whether it is enabled differs:

<!-- markdownlint-disable MD013 -->
| Format | `fips-dns` |
| ------ | ---------- |
| `.deb` | Enabled on a first install. An upgrade or a reinstall keeps your choice, so a `fips-dns` you disabled stays disabled. A remove disables it and records whether it was enabled in `/var/lib/fips/fips-dns.at-remove`; installing the package again before a purge enables it only if it was enabled at the remove. A purge deletes the record, so the next install is a first install |
| RPM | Enabled on a first install only. An upgrade keeps your choice. On RHEL 9 and its rebuilds, `.fips` names need a resolver set up first; see below |
| Linux tarball | Enabled by every run of `install.sh`, including an upgrade. Disable it again afterwards if you had turned it off |
| Arch (AUR) | Never enabled by the package |
| NixOS | No `fips-dns` service. `services.fips.dns.enable`, on by default, installs a systemd-resolved drop-in (`/etc/systemd/dns-delegate.d/fips.dns-delegate` on systemd ≥ 258, or `/etc/systemd/resolved.conf.d/fips.conf` on older releases) to send `.fips` queries to `[::1]:5354` without forcing `systemd-resolved` on |
| FreeBSD | The `fips_dns` rc.d service, off until `fips_dns_enable=YES`. It configures base `local_unbound`, `unbound` or `dnsmasq`, in that order |
| pfSense | No service. Run `/usr/local/libexec/fips/fips-dns-setup` once, by hand: it adds a block to the DNS Resolver's custom options in `config.xml`. `pkg delete` takes the block out |
| macOS | No service. The package installs `/etc/resolver/fips`, which sends `.fips` queries to `::1` port 5354 |
| OpenWrt | No service. The first-boot setup registers `.fips` forwarding with dnsmasq |
| Windows | No resolver integration |

<!-- markdownlint-enable MD013 -->

`fips-dns-setup` needs a running resolver it can configure:
systemd-resolved, dnsmasq, or NetworkManager with its dnsmasq plugin. A
stock RHEL 9, or a rebuild of it, runs none of them. There `fips-dns`
starts without an error, logs `No supported DNS resolver detected`, and
`.fips` names do not resolve; the daemon and the mesh are not affected.
Set up systemd-resolved, point `/etc/resolv.conf` at it, then restart
`fips-dns`:

```sh
sudo dnf install systemd-resolved
sudo systemctl enable --now systemd-resolved
sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
sudo systemctl restart fips-dns
```

The third command is needed because NetworkManager writes
`/etc/resolv.conf` there with the network's own nameservers, and
programs would go on asking those. With it, all of the host's lookups go
through systemd-resolved, which takes the network's nameservers from
NetworkManager. If `getent ahosts` still does not answer for a `.fips`
name, see [diagnose-reachability.md](../how-to/diagnose-reachability.md).
If the host's resolver is a running dnsmasq instead, restarting
`fips-dns` is enough.

## Versions

The version a package manager compares, by release kind. A release
candidate is tagged `vX.Y.Z-rcN`.

<!-- markdownlint-disable MD013 -->
| Format | Release `vX.Y.Z` | Release candidate `vX.Y.Z-rcN` | Built from a development checkout |
| ------ | ---------------- | ------------------------------ | --------------------------------- |
| `.deb` | `X.Y.Z` | `X.Y.Z~rcN`. The file name keeps `X.Y.Z-rcN` | `X.Y.Z~dev+git<date>.<hash>-1` from `make deb`, with `.dirty` after the hash for a tree with uncommitted changes and `+<features>` for a build with extra features |
| RPM | `X.Y.Z-1` | `X.Y.Z-rcN` | `X.Y.Z-0.dev.git<date>.<hash>` from `make rpm`, with `.dirty` and `.features.<features>` suffixes as for the `.deb` |
| Arch (AUR) | `fips` `X.Y.Z-N`, `pkgver-pkgrel`: `N` is 1, or 2 and up for a packaging-only republish of the same tag | Not published | `fips-git`: `<last tag>.r<commits>.g<hash>-1`, from `git describe` |
| FreeBSD, pfSense | `X.Y.Z` | `X.Y.Z.rcN`, in the file name too | `X.Y.Z.dev` |
| OpenWrt (`.ipk`) | `vX.Y.Z` | `vX.Y.Z~rcN`. The file name keeps `vX.Y.Z-rcN` | The output of `git describe --tags --always --dirty` |
| OpenWrt (`.apk`) | `X.Y.Z-r0` | `X.Y.Z_rcN-r0` | `0.0.0_git<height>-r0`, where the height is the commit count |

<!-- markdownlint-enable MD013 -->

The `.deb`, RPM, `.ipk` and `.apk` sort a release candidate below its
release, so the release installs over the candidate as an upgrade. A
`.deb` or RPM development build sorts below the release of its version.
The tarball and Windows zip carry the version only in their file
names. The macOS package also records it in the installer receipt that
`pkgutil --pkg-info com.fips.pkg` shows. Packages that the GitHub
package workflows build from a branch rather than a tag carry
`<crate version>+<branch>.<height>.<hash>`,
where the height is the commit count, with `-` and `+` turned into `.`
for FreeBSD and pfSense. The OpenWrt ones carry `<branch>.<height>.<hash>`
in the file name and the `.ipk`, and `0.0.0_git<height>-r0` in the
`.apk`.

## Dependencies

<!-- markdownlint-disable MD013 -->
| Format | Requires | Recommends or optional |
| ------ | -------- | ---------------------- |
| `.deb` | The shared libraries the binaries link (glibc, libgcc and, for BLE, libdbus), with the versions they need, and `systemd` | `bluez` for the BLE transport, `nftables` for `fips-firewall.service` |
| RPM | `systemd`, the shared libraries the binaries link with their symbol versions, and `shadow-utils` (or `shadow`) to create the group. Conflicts with Fedora's `fips` | `bluez`, `nftables` |
| Linux tarball | None declared. `install.sh` stops if `systemctl` is missing, and warns when `/dev/net/tun` is missing | None |
| Arch (AUR) | `dbus`, `gcc-libs`, `glibc`; `cargo` to build, and `git` for `fips-git` | `systemd-resolved` for `.fips` names, `nftables` for `fips-firewall.service` |
| NixOS | Resolved by the flake | None |
| FreeBSD, pfSense, macOS | None | None |
| OpenWrt (`.ipk`, `.apk`) | `kmod-tun`, `kmod-br-netfilter`, `kmod-nft-nat`, `kmod-nf-conntrack`, `ip-full` | None |
| Windows | `wintun.dll`, which you download and put beside `fips.exe` | None |

<!-- markdownlint-enable MD013 -->

The Linux binaries in the `.deb`, RPM and tarball need glibc 2.34 or
later. The pfSense package is linked statically and needs no shared
libraries.

## Log rotation

<!-- markdownlint-disable MD013 -->
| Format | Rotation |
| ------ | -------- |
| `.deb`, RPM, Linux tarball, Arch (AUR), NixOS | The journal's own limits |
| OpenWrt | The system log's ring buffer |
| macOS | The daemon rolls `fips.log` itself at `node.log_max_size_mb` (10 MiB by default), keeping `node.log_max_files` rolled files (4 by default) as `fips.log.1` (newest) onwards. The BLE agent rolls its log the same way. `fips.stderr.log` is not rolled |
| FreeBSD | `newsyslog(8)`, from `/usr/local/etc/newsyslog.conf.d/fips.conf`: `/var/log/fips.log` is rotated at 1000 KB, keeping five bzip2-compressed generations, and `daemon(8)` reopens it on the signal newsyslog sends. The entry covers only the default `fips_logfile`; a log moved elsewhere needs its own entry. The package owns the entry and replaces it on upgrade |
| pfSense | `newsyslog(8)`, with the same limits, from `/usr/local/etc/fips/fips.newsyslog`, which `fips.sh` copies into `/var/etc/newsyslog.conf.d/` on every start |
| Windows | The service rolls `fips.log` itself, as on macOS |

<!-- markdownlint-enable MD013 -->
