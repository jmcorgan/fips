#!/bin/sh
# fips-gateway init script scenarios, run inside an openwrt/rootfs image so the
# image's own rc.common, procd.sh, flock and uci run the script under ash.
#
# Driven by testing/openwrt/maintainer-scripts-test.sh, once per pinned image,
# in a container with no network. There is no procd and no ubusd: ubus fails at
# once with "Failed to connect to ubus", so rc.common's procd calls return
# quickly and procd_running reports nothing running, unless a case installs
# the ubus stub. The gateway is a stub that records its open descriptors and
# sleeps until it is signalled; /etc/init.d/network, odhcpd and dnsmasq are
# recorders that log each call to $CALLS. The container cannot create the
# daemon's TUN, so ip is a stub that reports an interface <name> present to
# "ip link show <name>" exactly while $LINKS/<name> exists ($FIPS0 for fips0),
# records every "ip -6 route" call to $CALLS, and passes every call it does
# not answer to busybox. sleep is a stub that records the wait a start takes
# after deleting the prefix ($PREFIX_SLEEP) as it begins and as it ends, a
# second apart, and passes every other call to busybox.
#
# Seams:
#   INIT_GATEWAY  the init script under test; default the one built into the
#                 .ipk, as package-test.sh --keep extracts it under /apk.
#   PRERM         the prerm the removal case runs; default the package's, read
#                 from the checkout under $REPO.
#   POSTINST      the postinst the install and upgrade cases run; default the
#                 package's, read from the checkout under $REPO.
#   INIT_CASES    case function names to run, separated by spaces; default all.
#
# Facts about the images this allows for: /var links to /tmp and /var/lock
# does not exist, so it is created; there is no timeout binary, so a command
# that may hang is bounded by a background sleep and kill; there is no pkill,
# and sleep takes whole seconds only.
#
# Every case that reaches its end is counted, and a run that counts fewer
# cases than it selected exits 2.
#
# Exit 0 = every case passed. Exit 1 = at least one failed. Exit 2 = the
# harness could not run; never treated as a pass.

set -u

REPO="${REPO:-/src}"
INIT_GATEWAY="${INIT_GATEWAY:-/apk/ipk-root/etc/init.d/fips-gateway}"
PRERM="${PRERM:-$REPO/packaging/openwrt-ipk/scripts/prerm}"
POSTINST="${POSTINST:-$REPO/packaging/openwrt-ipk/scripts/postinst}"
# The init script and prerm v0.5.2 shipped, byte for byte: its stop deletes the
# LAN prefix, and its prerm stops the gateway on an upgrade.
RELEASED_GATEWAY_052="$REPO/testing/openwrt/fixtures/released-fips-gateway-0.5.2"
RELEASED_PRERM_052="$REPO/testing/openwrt/fixtures/released-prerm-0.5.2"
INIT_CASES="${INIT_CASES:-}"

INIT=/etc/init.d/fips-gateway
LOCK=/var/lock/procd_fips-gateway.lock
CALLS=/tmp/init-calls
FDS=/tmp/init-gateway-fds
SUPLOG=/tmp/init-supervise.log
LINKS=/tmp/init-links
FIPS0=$LINKS/fips0
UBUS_REAL=/tmp/init-ubus.real
EXITING=/tmp/init-exiting
DHCP_STOCK=/tmp/init-dhcp.stock
INSTROOT=/tmp/init-instroot
PREFIX=2001:2:f1b5::1/64
# The script's PREFIX_WAIT, as a call to sleep, and the line the sleep stub
# records when that wait ends.
PREFIX_SLEEP="sleep 15"
PREFIX_SLEPT="$PREFIX_SLEEP done"
OPERATOR=2001:db8:1::1/64
RA_SAVED=/etc/fips/gateway-ra-default.saved
# The init script's OLD_PREFIX_UNTIL, and the network its routes cover.
OLD_UNTIL=/etc/fips/gateway-old-prefix.until
OLD_NET=2001:2:f1b5::/64
# The init script's OLD_PREFIX_KEEP: seven days.
OLD_KEEP=604800

# The number of cases in the full run, counted by hand from the list at the
# end of this file. A run that completes fewer exits 2.
ALL_CASES=41

FAILURES=0
CASES=0
RAN=0
CUR=""

ok() {
	CASES=$((CASES + 1))
	echo "  ok   $CUR: $*"
	return 0
}

bad() {
	CASES=$((CASES + 1))
	FAILURES=$((FAILURES + 1))
	echo "  FAIL $CUR: $*"
	return 0
}

harness_fail() {
	echo "init-scenarios: $*" >&2
	exit 2
}

# check <description> <command...>: passes when the command succeeds.
check() {
	local d="$1"
	shift
	if "$@"; then ok "$d"; else bad "$d"; fi
	return 0
}

# precond <description> <command...>: like check, but returns the verdict so
# the case can skip to its end.
precond() {
	local d="$1"
	shift
	if "$@"; then
		ok "precondition: $d"
		return 0
	fi
	bad "precondition: $d"
	return 1
}

begin() {
	CUR="$1"
	echo "  $CUR"
}

finish() {
	RAN=$((RAN + 1))
	echo "  done $CUR"
}

# bounded <seconds> <command...>: run the command, killing it after <seconds>.
# Returns its status, or 124 when it had to be killed.
bounded() {
	local secs="$1" pid killer rc
	shift
	rm -f /tmp/init-timedout
	"$@" &
	pid=$!
	(
		sleep "$secs"
		if kill -0 "$pid" 2>/dev/null; then
			touch /tmp/init-timedout
			kill -KILL "$pid"
		fi
	) &
	killer=$!
	rc=0
	wait "$pid" || rc=$?
	kill "$killer" 2>/dev/null
	wait "$killer" 2>/dev/null
	[ -e /tmp/init-timedout ] && return 124
	return "$rc"
}

# Kill every process whose command line matches $1.
kill_matching() {
	local p
	for p in $(pgrep -f "$1"); do
		kill "$p" 2>/dev/null
	done
	return 0
}

# A recorder installed as $1: logs its own name and arguments. The path is
# removed first, since it may be a link to busybox.
recorder() {
	rm -f "$1"
	printf '#!/bin/sh\necho "%s $*" >> %s\nexit 0\n' "${1##*/}" "$CALLS" > "$1"
	chmod 0755 "$1"
}

# Install the ip stub at the path the image's ip has. In every pinned image
# that is a link to busybox, so it is removed first, and the calls the stub
# does not answer go to busybox's own ip rather than to a saved copy.
ip_stub() {
	local p
	p="$(command -v ip)"
	[ -n "$p" ] || p=/sbin/ip
	rm -f "$p"
	cat > "$p" <<STUB
#!/bin/sh
if [ "\$#" -eq 3 ] && [ "\$1" = link ] && [ "\$2" = show ]; then
	[ -e "$LINKS/\$3" ]
	exit \$?
fi
case "\$*" in
"-6 route "*) echo "ip \$*" >> $CALLS ;;
esac
exec /bin/busybox ip "\$@"
STUB
	chmod 0755 "$p"
}

# Install the sleep stub at the path the image's sleep has, a link to busybox
# in every pinned image, as for ip_stub. The prefix wait is recorded when it
# begins and again when it ends, one second later rather than fifteen, so the
# cases read from $CALLS whether the start waited for it before going on: a
# sleep run in the background records its end after what follows it. The
# GitHub CI step has a time limit, so no case pays for the whole wait.
sleep_stub() {
	local p
	p="$(command -v sleep)"
	[ -n "$p" ] || p=/bin/sleep
	rm -f "$p"
	cat > "$p" <<STUB
#!/bin/sh
if [ "sleep \$*" = "$PREFIX_SLEEP" ]; then
	echo "$PREFIX_SLEEP" >> $CALLS
	/bin/busybox sleep 1
	echo "$PREFIX_SLEPT" >> $CALLS
	exit 0
fi
exec /bin/busybox sleep "\$@"
STUB
	chmod 0755 "$p"
}

# The image as each case starts from: the init script under test, the stub
# gateway and the recorders, a gateway-enabled fips.yaml with
# gateway.global_prefix on, a LAN interface in the network config, no boot
# links, the real ubus, fips0 present, no saved ra_default, no upgrade marker,
# and OLD_UNTIL at 0, as a fresh install's postinst leaves it.
reset() {
	kill_matching "$INIT supervise"
	kill_matching /usr/bin/fips-gateway
	rm -f "$CALLS" "$FDS" "$SUPLOG" /var/run/fips-gateway.pid /var/run/fips-gateway-install-hold
	rm -f /var/run/fips-gateway-stopping
	rm -f "$RA_SAVED" "$EXITING" /var/run/fips-prerm-upgrade /tmp/fips-prerm-upgrade
	mkdir -p /var/lock /var/run /etc/fips /etc/rc.d
	echo 0 > "$OLD_UNTIL"
	cp "$INIT_GATEWAY" "$INIT" || harness_fail "cannot install $INIT_GATEWAY"
	chmod 0755 "$INIT"
	rm -f /etc/rc.d/S??fips-gateway /etc/rc.d/K??fips-gateway
	cat > /usr/bin/fips-gateway <<STUB
#!/bin/sh
ls /proc/\$\$/fd > $FDS.tmp && mv $FDS.tmp $FDS
trap 'exit 0' TERM INT
while :; do sleep 1; done
STUB
	chmod 0755 /usr/bin/fips-gateway
	recorder /etc/init.d/network
	recorder /etc/init.d/odhcpd
	recorder /etc/init.d/dnsmasq
	recorder /etc/init.d/fips
	recorder /usr/bin/logger
	ip_stub
	sleep_stub
	rm -rf "$LINKS"
	mkdir -p "$LINKS"
	touch "$FIPS0"
	cp "$DHCP_STOCK" /etc/config/dhcp
	cat > /etc/fips/fips.yaml <<'YAML'
gateway:
  enabled: true
  pool: "fd01::/112"
  lan_interface: br-lan
  global_prefix: true
YAML
	cat > /etc/config/network <<'UCI'
config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.1.1'
	option netmask '255.255.255.0'
UCI
	[ -e "$UBUS_REAL" ] && cp "$UBUS_REAL" /bin/ubus
	: > "$CALLS"
	return 0
}

# gateway_within <seconds>: wait up to <seconds> for the stub gateway to
# record its descriptors, which it does as it starts.
gateway_within() {
	local i=0
	while [ ! -s "$FDS" ] && [ "$i" -lt "$1" ]; do
		sleep 1
		i=$((i + 1))
	done
	[ -s "$FDS" ]
}

# Start supervise as procd would, in the background, without waiting.
supervise_spawn() {
	"$INIT" supervise > "$SUPLOG" 2>&1 &
	SUP=$!
}

# Start supervise as procd would, and wait for the stub gateway to record its
# descriptors.
supervise_start() {
	supervise_spawn
	gateway_within 10
}

# supervise_exits_within <seconds>: wait for supervise to exit, killing it
# when it is still running after <seconds>. Fails when it had to be killed.
supervise_exits_within() {
	local killer
	rm -f /tmp/init-timedout
	(
		sleep "$1"
		if kill -0 "$SUP" 2>/dev/null; then
			touch /tmp/init-timedout
			kill -KILL "$SUP"
		fi
	) &
	killer=$!
	wait "$SUP" >/dev/null 2>&1
	kill "$killer" 2>/dev/null
	wait "$killer" 2>/dev/null
	[ ! -e /tmp/init-timedout ]
}

# Stop supervise as procd would: SIGTERM to the shell, which passes it on,
# and wait up to 10 seconds for its teardown to finish, so it cannot run into
# the next case. Only this shell can wait for supervise, its child, so the
# wait runs here and a background sleep kills supervise if it overruns.
supervise_stop() {
	local killer
	kill -TERM "$SUP" 2>/dev/null
	(
		sleep 10
		kill -KILL "$SUP" 2>/dev/null
	) &
	killer=$!
	wait "$SUP" >/dev/null 2>&1
	kill "$killer" 2>/dev/null
	wait "$killer" 2>/dev/null
	kill_matching /usr/bin/fips-gateway
	return 0
}

# Make ubus report the gateway's instance as running, as procd would while
# it runs; reset puts the real ubus back.
ubus_running() {
	cat > /bin/ubus <<'UBUS'
#!/bin/sh
case "$*" in
"call service list"*) echo '{"fips-gateway":{"instances":{"instance1":{"running":true}}}}' ;;
esac
exit 0
UBUS
	chmod 0755 /bin/ubus
}

ubus_real() { cp "$UBUS_REAL" /bin/ubus; }

# Make the odhcpd recorder log the ra_default each call finds, so a case can
# tell a value odhcpd was given from one that only reached uci after its
# restart; reset puts the plain recorder back.
odhcpd_reports() {
	cat > /etc/init.d/odhcpd <<STUB
#!/bin/sh
echo "odhcpd \$* ra_default=\$(uci -q get dhcp.lan.ra_default)" >> $CALLS
exit 0
STUB
	chmod 0755 /etc/init.d/odhcpd
}

# ubus_exiting <seconds>: make ubus report the gateway's instance as running
# for <seconds> more, as procd does after a stop while the instance it was
# told to stop is still exiting, and then as gone.
ubus_exiting() {
	touch "$EXITING"
	cat > /bin/ubus <<UBUS
#!/bin/sh
case "\$*" in
"call service list"*) [ -e "$EXITING" ] && echo '{"fips-gateway":{"instances":{"instance1":{"running":true}}}}' ;;
esac
exit 0
UBUS
	chmod 0755 /bin/ubus
	( sleep "$1"; rm -f "$EXITING" ) &
}

# took <seconds> <command...>: run the command, and succeed when it returned
# within <seconds>, counted in the whole seconds date gives.
took() {
	local max="$1" t0
	shift
	t0=$(date +%s)
	"$@"
	[ $(($(date +%s) - t0)) -le "$max" ]
}

ip6addr() { uci -q get network.lan.ip6addr; }
has_prefix() { [ "$(ip6addr)" = "$PREFIX" ]; }
has_operator() { [ "$(ip6addr)" = "$OPERATOR" ]; }
no_prefix() { [ -z "$(ip6addr)" ]; }
no_ra_default() { [ -z "$(uci -q get dhcp.lan.ra_default)" ]; }
ra_default_is() { [ "$(uci -q get dhcp.lan.ra_default)" = "$1" ]; }
no_ra_saved() { [ ! -e "$RA_SAVED" ]; }
ra_saved_is() { [ -e "$RA_SAVED" ] && [ "$(cat "$RA_SAVED")" = "$1" ]; }
# The targets of every dhcp route6 section, one to a line.
route6_targets() { uci -q show dhcp | sed -n "s/^dhcp\.@route6\[[0-9]*\]\.target='\(.*\)'$/\1/p"; }
has_route6_target() { route6_targets | grep -qxF "$1"; }
# No dhcp route6 section names the pool, with or without a trailing comment.
no_pool_route6() { ! route6_targets | grep -q '^fd01::/112'; }
# The pool's kernel route went to device $1 since the mark.
pool_route_on() { since | grep -q "^ip -6 route replace fd01::/112 dev $1 "; }
pool_route_kernel_only() { pool_route_on br-lan && no_pool_route6; }
# route6_add <target>: a dhcp route6 section on lan, as v0.5.x wrote one.
route6_add() {
	uci add dhcp route6 >/dev/null
	uci set dhcp.@route6[-1].interface=lan
	uci set dhcp.@route6[-1].target="$1"
	uci commit dhcp
}

# The routes kept for an old prefix: both route6 sections, as the init script
# sets them, on interface $1.
old_routes_on() {
	[ "$(uci -q get network.fips_old_prefix)" = route6 ] &&
		[ "$(uci -q get network.fips_old_prefix.interface)" = "$1" ] &&
		[ "$(uci -q get network.fips_old_prefix.target)" = "$OLD_NET" ] &&
		[ "$(uci -q get network.fips_old_prefix.metric)" = 1 ] &&
		[ "$(uci -q get network.fips_old_prefix_src)" = route6 ] &&
		[ "$(uci -q get network.fips_old_prefix_src.interface)" = "$1" ] &&
		[ "$(uci -q get network.fips_old_prefix_src.type)" = unreachable ] &&
		[ "$(uci -q get network.fips_old_prefix_src.target)" = ::/0 ] &&
		[ "$(uci -q get network.fips_old_prefix_src.source)" = "$OLD_NET" ] &&
		[ "$(uci -q get network.fips_old_prefix_src.metric)" = 1 ]
}
# Neither section is there.
no_old_routes() {
	! uci -q get network.fips_old_prefix >/dev/null &&
		! uci -q get network.fips_old_prefix_src >/dev/null
}
# Plant both sections on lan, committed, with OLD_UNTIL at epoch $1, as a
# start after an upgrade leaves them.
plant_old_routes() {
	uci set network.fips_old_prefix=route6
	uci set network.fips_old_prefix.interface=lan
	uci set network.fips_old_prefix.target="$OLD_NET"
	uci set network.fips_old_prefix.metric=1
	uci set network.fips_old_prefix_src=route6
	uci set network.fips_old_prefix_src.interface=lan
	uci set network.fips_old_prefix_src.type=unreachable
	uci set network.fips_old_prefix_src.target=::/0
	uci set network.fips_old_prefix_src.source="$OLD_NET"
	uci set network.fips_old_prefix_src.metric=1
	uci commit network
	echo "$1" > "$OLD_UNTIL"
}
old_until_is() { [ "$(cat "$OLD_UNTIL" 2>/dev/null)" = "$1" ]; }
# OLD_UNTIL holds an epoch seven days from now, give or take a minute.
old_until_in_a_week() {
	local t now
	t="$(cat "$OLD_UNTIL" 2>/dev/null)"
	now=$(date +%s)
	case "$t" in "" | *[!0-9]*) return 1 ;; esac
	[ "$t" -ge $((now + OLD_KEEP - 60)) ] && [ "$t" -le $((now + OLD_KEEP + 60)) ]
}
# No hand-run route deletion names the old prefix since the mark; netifd is
# left to drop the routes at the reload.
no_old_route_del() { ! since | grep -q '^ip -6 route del.*2001:2:f1b5'; }

# global_prefix_line <line>: replace the fixture's gateway.global_prefix line;
# an empty <line> removes it.
global_prefix_line() {
	sed -i '/global_prefix:/d' /etc/fips/fips.yaml
	[ -z "$1" ] || sed -i "/lan_interface:/a\\$1" /etc/fips/fips.yaml
}

# Calls recorded since the last mark.
mark() { MARK=$(wc -l < "$CALLS"); }
since() { tail -n +"$((MARK + 1))" "$CALLS"; }
reloads_since() { since | grep -c '^network reload'; }
reloads_since_are() { [ "$(reloads_since)" = "$1" ]; }
odhcpd_restarts_since_are() { [ "$(since | grep -c '^odhcpd restart')" = "$1" ]; }
odhcpd_last_saw() { [ "$(since | grep '^odhcpd restart' | tail -n 1)" = "odhcpd restart ra_default=$1" ]; }
logged_since() { since | grep -qF "$1"; }
no_prefix_wait() { ! logged_since "$PREFIX_SLEEP"; }
# The first reload, the start and end of the wait, and the first odhcpd
# restart since the mark, in that order: the wait has ended before odhcpd
# restarts.
prefix_wait_is_before_odhcpd() {
	[ "$(since | grep -E "^(network reload|$PREFIX_SLEEP|odhcpd restart)" | head -n 4 | tr '\n' ,)" = "network reload,$PREFIX_SLEEP,$PREFIX_SLEPT,odhcpd restart," ]
}

# Run the init script with an action, as a user or procd would.
init() { "$INIT" "$@" >/dev/null 2>&1; }
enable_start() { init enable && init start; }

no_fd_1000() { ! grep -qx 1000 "$FDS"; }
lock_free() { flock -n "$LOCK" true; }
stop_returns() { bounded 10 "$INIT" stop >/dev/null 2>&1; [ "$?" -ne 124 ]; }

# ── Cases ───────────────────────────────────────────────────────────────────

# procd runs `fips-gateway supervise`; rc.common took procd's service lock on
# fd 1000 when it sourced procd.sh. Held for the gateway's lifetime, it makes
# every later stop, restart and reload wait forever.
lock_released_while_gateway_runs() {
	begin lock_released_while_gateway_runs
	reset
	if precond "supervise starts the stub gateway" supervise_start; then
		check "L1: the gateway does not hold fd 1000" no_fd_1000
		check "L2: procd's service lock is free while the gateway runs" lock_free
		check "L3: stop returns within 10 s while the gateway runs" stop_returns
	fi
	supervise_stop
	finish
}

# The first start sets the prefix and reloads the network once; a second
# start, a stop, and a start after the stop leave it and reload nothing.
prefix_kept_across_stops_and_starts() {
	begin prefix_kept_across_stops_and_starts
	reset
	if precond "enable" init enable; then
		mark
		init start
		check "P1: the first start sets network.lan.ip6addr to $PREFIX" has_prefix
		check "P1: the first start reloads the network once" reloads_since_are 1
		mark
		init start
		check "P2: a second start does not reload the network" reloads_since_are 0
		mark
		init stop
		check "P3: stop keeps the prefix" has_prefix
		check "P3: stop does not reload the network" reloads_since_are 0
		check "P3: stop deletes dhcp.lan.ra_default" no_ra_default
		# One restart comes with the pool route's removal, the other applies
		# ra_default's.
		check "P3: stop restarts odhcpd twice, for the pool route and for ra_default" odhcpd_restarts_since_are 2
		mark
		init start
		check "P4: a start after a stop does not reload the network" reloads_since_are 0
		check "P4: the prefix is still set" has_prefix
	fi
	finish
}

# The stops an upgrade and a shutdown make, with the service enabled.
stop_of_an_enabled_gateway_keeps_prefix() {
	begin stop_of_an_enabled_gateway_keeps_prefix
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		mark
		init stop
		check "P12: stop of an enabled gateway keeps the prefix" has_prefix
		check "P12: stop of an enabled gateway does not reload the network" reloads_since_are 0
		init start
		mark
		init shutdown
		check "P12: shutdown keeps the prefix" has_prefix
		check "P12: shutdown does not reload the network" reloads_since_are 0
	fi
	finish
}

# disable of a stopped gateway deletes the prefix it set, and only that.
disable_deletes_prefix() {
	begin disable_deletes_prefix
	reset
	init enable
	uci set network.lan.ip6addr="$PREFIX"
	uci commit network
	mark
	init disable
	check "P5: disable deletes the prefix" no_prefix
	check "P5: disable reloads the network once" reloads_since_are 1
	reset
	init enable
	uci set network.lan.ip6addr="$OPERATOR"
	uci commit network
	mark
	init disable
	check "P5: disable leaves an operator's address alone" has_operator
	check "P5: disable reloads nothing when the address is not the prefix" reloads_since_are 0
	finish
}

# In an image build IPKG_INSTROOT names the image's root, and the build host's
# uci must not be touched.
disable_in_image_build_changes_nothing() {
	begin disable_in_image_build_changes_nothing
	reset
	rm -rf "$INSTROOT"
	mkdir -p "$INSTROOT/etc/rc.d" "$INSTROOT/var/lock"
	ln -s /lib "$INSTROOT/lib"
	ln -s /usr "$INSTROOT/usr"
	ln -s ../init.d/fips-gateway "$INSTROOT/etc/rc.d/S96fips-gateway"
	uci set network.lan.ip6addr="$PREFIX"
	uci commit network
	mark
	IPKG_INSTROOT="$INSTROOT" "$INIT" disable >/dev/null 2>&1
	check "P6: the image's boot link is removed (the disable ran)" test ! -L "$INSTROOT/etc/rc.d/S96fips-gateway"
	check "P6: the host's prefix is untouched" has_prefix
	check "P6: the host's network is not reloaded" reloads_since_are 0
	rm -rf "$INSTROOT"
	finish
}

# Disabling a running gateway must not pull the prefix from under it.
disable_of_running_gateway_keeps_prefix() {
	begin disable_of_running_gateway_keeps_prefix
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		ubus_running
		mark
		check "P7: disable of a running gateway returns without waiting" took 1 init disable
		check "P7: disable of a running gateway keeps the prefix" has_prefix
		check "P7: disable of a running gateway does not reload the network" reloads_since_are 0
		check "P7: the boot links are removed" test ! -L /etc/rc.d/S96fips-gateway
	fi
	finish
}

# A start with the gateway turned off in fips.yaml declines and cleans up.
start_turned_off_in_config_deletes_prefix() {
	begin start_turned_off_in_config_deletes_prefix
	reset
	init enable
	uci set network.lan.ip6addr="$PREFIX"
	uci commit network
	sed -i 's/enabled: true/enabled: false/' /etc/fips/fips.yaml
	mark
	init start
	check "P8: the start declines (logged)" logged_since "gateway.enabled is not true"
	check "P8: the start deletes the prefix" no_prefix
	check "P8: the start reloads the network once" reloads_since_are 1
	check "P8: the start leaves no pool route6 section" test -z "$(uci -q get 'dhcp.@route6[0]')"
	finish
}

# Package removal: the prerm runs stop, then disable.
removal_deletes_prefix() {
	begin removal_deletes_prefix
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		mark
		sh "$PRERM" >/dev/null 2>&1
		check "P9: removal deletes the prefix" no_prefix
		check "P9: removal disables the gateway" test ! -L /etc/rc.d/S96fips-gateway
	fi
	finish
}

# stop, then disable at once, as typed on one line: procd still shows the
# instance while it exits, and the disable must still delete the prefix.
stop_then_disable_at_once_deletes_prefix() {
	begin stop_then_disable_at_once_deletes_prefix
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		ubus_exiting 3
		mark
		init stop
		init disable
		check "P13: disable waits for the exiting instance to go" test ! -e "$EXITING"
		check "P13: disable straight after stop deletes the prefix" no_prefix
		check "P13: disable straight after stop reloads the network once" reloads_since_are 1
	fi
	finish
}

# An instance that does not exit within the bound: the disable after a stop
# still deletes the prefix, once the bound runs out.
stop_then_disable_deletes_prefix_when_the_instance_lingers() {
	begin stop_then_disable_deletes_prefix_when_the_instance_lingers
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		ubus_running
		init stop
		mark
		check "P14: disable returns within the bound and 2 s" took 4 env STOP_WAIT=2 "$INIT" disable
		check "P14: disable after the bound deletes the prefix" no_prefix
	fi
	finish
}

# A stop, then a start, then disable of the running gateway: the stop is
# over, so the disable keeps the prefix and does not wait.
disable_after_a_stop_and_start_keeps_prefix() {
	begin disable_after_a_stop_and_start_keeps_prefix
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		init stop
		init start
		ubus_running
		mark
		check "P15: disable of the restarted gateway returns without waiting" took 1 init disable
		check "P15: disable of the restarted gateway keeps the prefix" has_prefix
		check "P15: disable of the restarted gateway does not reload the network" reloads_since_are 0
	fi
	finish
}

# Package removal while procd still shows the instance its stop ended.
removal_deletes_prefix_while_the_instance_exits() {
	begin removal_deletes_prefix_while_the_instance_exits
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		ubus_exiting 3
		mark
		sh "$PRERM" >/dev/null 2>&1
		check "P16: removal waits for the exiting instance to go" test ! -e "$EXITING"
		check "P16: removal deletes the prefix while the instance exits" no_prefix
		check "P16: removal disables the gateway" test ! -L /etc/rc.d/S96fips-gateway
	fi
	finish
}

# disable while the gateway runs, then stop: the stop deletes the prefix.
disable_then_stop_deletes_prefix() {
	begin disable_then_stop_deletes_prefix
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		ubus_running
		mark
		init disable
		check "P10: disable of the running gateway keeps the prefix" has_prefix
		check "P10: disable of the running gateway does not reload the network" reloads_since_are 0
		ubus_real
		mark
		init stop
		check "P10: the stop that follows deletes the prefix" no_prefix
		check "P10: the stop that follows reloads the network once" reloads_since_are 1
	fi
	finish
}

# restart of a disabled but running gateway: the stop half runs with action
# restart, keeps the prefix, and so nothing reloads the network.
restart_of_disabled_gateway_keeps_prefix() {
	begin restart_of_disabled_gateway_keeps_prefix
	reset
	if precond "enable and start" enable_start && precond "the prefix is set" has_prefix; then
		ubus_running
		init disable
		ubus_real
		if precond "disabled with the prefix kept" has_prefix; then
			mark
			init restart
			check "P11: restart of a disabled gateway does not reload the network" reloads_since_are 0
			check "P11: the prefix is still set" has_prefix
		fi
	fi
	finish
}

# An upgrade restarts fips and the gateway together, and the gateway exits
# when fips0 does not exist yet. supervise waits for fips0 before starting it.
gateway_waits_for_fips0() {
	begin gateway_waits_for_fips0
	reset
	rm -f "$FIPS0"
	supervise_spawn
	sleep 3
	check "W1: the gateway is not started while fips0 is absent" test ! -s "$FDS"
	touch "$FIPS0"
	check "W2: the gateway starts within 5 s of fips0 appearing" gateway_within 5
	supervise_stop
	finish
}

# procd's stop arrives while supervise is still waiting for fips0.
stop_during_the_fips0_wait_starts_nothing() {
	begin stop_during_the_fips0_wait_starts_nothing
	reset
	rm -f "$FIPS0"
	supervise_spawn
	sleep 2
	kill -TERM "$SUP" 2>/dev/null
	check "W3: supervise exits within 5 s" supervise_exits_within 5
	check "W4: the gateway was never started" test ! -e "$FDS"
	supervise_stop
	finish
}

# fips0 never appears: the gateway is started once the wait runs out, so its
# own error is reported and procd's respawn takes over, and the timeout is
# logged.
gateway_starts_after_the_fips0_wait_runs_out() {
	begin gateway_starts_after_the_fips0_wait_runs_out
	reset
	rm -f "$FIPS0"
	mark
	FIPS0_WAIT=2 "$INIT" supervise > "$SUPLOG" 2>&1 &
	SUP=$!
	check "W5: the gateway is started after the bound" gateway_within 5
	check "W6: the timeout is logged" logged_since "fips0 did not appear"
	supervise_stop
	finish
}

# A daemon whose tun.name renames its TUN: supervise waits for that name, and
# a fips0 that exists does not start the gateway.
gateway_waits_for_a_renamed_tun() {
	begin gateway_waits_for_a_renamed_tun
	reset
	cat >> /etc/fips/fips.yaml <<'YAML'
tun:
  enabled: true
  name: fipsx
YAML
	supervise_spawn
	sleep 3
	check "W7: the gateway is not started while fipsx is absent, though fips0 exists" test ! -s "$FDS"
	touch "$LINKS/fipsx"
	check "W8: the gateway starts within 5 s of fipsx appearing" gateway_within 5
	supervise_stop
	finish
}

# An operator's own LAN address survives the gateway: start does not replace
# it, and nothing the gateway does deletes it.
operator_ip6addr_is_kept() {
	begin operator_ip6addr_is_kept
	reset
	uci set network.lan.ip6addr="$OPERATOR"
	uci commit network
	enable_start
	check "O1: start keeps the operator's network.lan.ip6addr" has_operator
	init stop
	init disable
	check "O2: stop and disable keep the operator's network.lan.ip6addr" has_operator
	finish
}

# An operator's dhcp.lan.ra_default is put back when the gateway stops, and
# a value the operator sets after that is the one the next stop puts back.
operator_ra_default_is_restored_by_stop() {
	begin operator_ra_default_is_restored_by_stop
	reset
	uci set dhcp.lan.ra_default=1
	uci commit dhcp
	enable_start
	check "D1: the running gateway sets ra_default 2" test "$(uci -q get dhcp.lan.ra_default)" = 2
	init stop
	check "D2: stop puts the operator's ra_default 1 back" test "$(uci -q get dhcp.lan.ra_default)" = 1
	uci set dhcp.lan.ra_default=0
	uci commit dhcp
	init start
	init stop
	check "D4: a later start and stop put back the operator's new ra_default 0" test "$(uci -q get dhcp.lan.ra_default)" = 0
	finish
}

# A router that loses power while the gateway runs never runs stop; the next
# boot's start must not take the gateway's own ra_default 2 for the operator's.
operator_ra_default_survives_a_power_loss() {
	begin operator_ra_default_survives_a_power_loss
	reset
	uci set dhcp.lan.ra_default=1
	uci commit dhcp
	enable_start
	kill_matching "$INIT supervise"
	kill_matching /usr/bin/fips-gateway
	init start
	init stop
	check "D3: after a start with no stop, then start and stop, ra_default is 1" test "$(uci -q get dhcp.lan.ra_default)" = 1
	finish
}

# A stop with nothing saved changes the operator's ra_default only when it is
# 2, the value an older package's start left. The prerm stops the gateway on
# every package upgrade and removal, whether or not it ever ran.
stop_with_nothing_saved_keeps_ra_default() {
	begin stop_with_nothing_saved_keeps_ra_default
	reset
	uci set dhcp.lan.ra_default=1
	uci commit dhcp
	PKG_UPGRADE=1 sh "$PRERM" upgrade >/dev/null 2>&1
	rm -f /var/run/fips-prerm-upgrade
	check "D5: an upgrade's stop of a gateway that never ran keeps ra_default 1" test "$(uci -q get dhcp.lan.ra_default)" = 1
	init stop
	check "D6: a stop of a gateway that never ran keeps ra_default 1" test "$(uci -q get dhcp.lan.ra_default)" = 1
	init enable
	sed -i 's/enabled: true/enabled: false/' /etc/fips/fips.yaml
	init start
	init stop
	check "D7: a stop after a start declined by fips.yaml keeps ra_default 1" test "$(uci -q get dhcp.lan.ra_default)" = 1
	uci set dhcp.lan.ra_default=2
	uci commit dhcp
	init stop
	check "D8: a stop with nothing saved deletes an older package's ra_default 2" no_ra_default
	finish
}

# gateway.lan_interface names the LAN bridge; the pool's kernel route
# follows it.
pool_route_follows_lan_interface() {
	begin pool_route_follows_lan_interface
	reset
	sed -i 's/lan_interface: br-lan/lan_interface: br-guest/' /etc/fips/fips.yaml
	cat >> /etc/config/network <<'UCI'

config interface 'guest'
	option device 'br-guest'
	option proto 'static'
UCI
	mark
	enable_start
	check "I1: the kernel pool route is on br-guest" sh -c "grep -q '^ip -6 route replace fd01::/112 dev br-guest' $CALLS"
	finish
}

# A LAN on a VLAN device: the whole device name, dot and all, picks the
# interface, so the pool route goes to its device and the prefix and
# ra_default to the guest interface, and none to lan.
lan_interface_on_a_vlan_device() {
	begin lan_interface_on_a_vlan_device
	reset
	sed -i 's/lan_interface: br-lan/lan_interface: br-lan.3/' /etc/fips/fips.yaml
	cat >> /etc/config/network <<'UCI'

config interface 'guest'
	option device 'br-lan.3'
	option proto 'static'
UCI
	cat >> /etc/config/dhcp <<'UCI'

config dhcp 'guest'
	option interface 'guest'
	option ra 'server'
UCI
	mark
	enable_start
	check "V1: the kernel pool route is on br-lan.3" sh -c "grep -q '^ip -6 route replace fd01::/112 dev br-lan.3' $CALLS"
	check "V3: the prefix is on network.guest, not network.lan" sh -c "[ \"\$(uci -q get network.guest.ip6addr)\" = $PREFIX ] && [ -z \"\$(uci -q get network.lan.ip6addr)\" ]"
	check "V4: ra_default 2 is on dhcp.guest, not dhcp.lan" sh -c "[ \"\$(uci -q get dhcp.guest.ra_default)\" = 2 ] && [ -z \"\$(uci -q get dhcp.lan.ra_default)\" ]"
	finish
}

# guest_lan: the gateway's LAN is br-lan.3, interface guest, and network.lan
# holds the prefix, as v0.5.x left it whatever gateway.lan_interface named.
guest_lan() {
	sed -i 's/lan_interface: br-lan/lan_interface: br-lan.3/' /etc/fips/fips.yaml
	cat >> /etc/config/network <<'UCI'

config interface 'guest'
	option device 'br-lan.3'
	option proto 'static'
UCI
	cat >> /etc/config/dhcp <<'UCI'

config dhcp 'guest'
	option interface 'guest'
	option ra 'server'
UCI
	uci set network.lan.ip6addr="$PREFIX"
	uci commit network
}
guest_prefix() { uci -q get network.guest.ip6addr; }

# An older package set the prefix on network.lan even when the gateway served
# another interface. Turning the gateway off, or its prefix, deletes that copy
# too, and turning the prefix on moves it, so the same /64 is never on two
# devices. Each takes one commit and one reload.
older_prefix_on_network_lan_is_removed() {
	begin older_prefix_on_network_lan_is_removed
	reset
	guest_lan
	global_prefix_line ""
	mark
	enable_start
	check "N2a: a start without global_prefix deletes network.lan's prefix" no_prefix
	check "N2a: that start reloads the network once" reloads_since_are 1
	reset
	guest_lan
	init enable
	mark
	init disable
	check "N2b: disable deletes network.lan's prefix" no_prefix
	check "N2b: disable reloads the network once" reloads_since_are 1
	reset
	guest_lan
	mark
	enable_start
	check "N2c: a start with global_prefix sets it on network.guest" test "$(guest_prefix)" = "$PREFIX"
	check "N2c: that start deletes network.lan's copy" no_prefix
	check "N2c: that start reloads the network once" reloads_since_are 1
	reset
	guest_lan
	uci set network.lan.ip6addr="$OPERATOR"
	uci commit network
	enable_start
	init stop
	init disable
	check "N2d: an operator's address on network.lan stays" has_operator
	finish
}

# With bridge VLAN filtering, LuCI adds bridge-vlan sections that name the
# LAN bridge as their device, after the lan interface or before it. Only an
# interface section is the LAN's, so the prefix still goes to network.lan.
lan_interface_beside_a_bridge_vlan_section() {
	begin lan_interface_beside_a_bridge_vlan_section
	reset
	cat > /etc/config/network <<'UCI'
config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan1'

config bridge-vlan
	option device 'br-lan'
	option vlan '1'
	list ports 'lan1:u*'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.1.1'
	option netmask '255.255.255.0'
UCI
	enable_start
	check "B1: the prefix is on network.lan" test "$(uci -q get network.lan.ip6addr)" = "$PREFIX"
	check "B2: the bridge-vlan section is left alone" sh -c "! uci -q show network | grep -q 'bridge-vlan.*ip6addr'"
	check "B3: ra_default 2 is on dhcp.lan" ra_default_is 2
	finish
}

# v0.5.x wrote a dhcp route6 section for the pool, which odhcpd never read. A
# start removes it, with or without the trailing comment v0.5.x copied from a
# commented pool line, and leaves a route6 section for anything else.
start_removes_an_older_packages_pool_route6() {
	begin start_removes_an_older_packages_pool_route6
	reset
	route6_add fd01::/112
	route6_add 2001:db8:9::/64
	if precond "two route6 sections" test "$(route6_targets | wc -l)" = 2; then
		enable_start
		check "S1: a start removes an older package's route6 for the pool" no_pool_route6
		check "S2: a start leaves a route6 with another target" has_route6_target 2001:db8:9::/64
	fi
	reset
	route6_add "fd01::/112  # the pool"
	if precond "a route6 section with a commented target" test "$(route6_targets)" = "fd01::/112  # the pool"; then
		enable_start
		check "S3: a start removes the pool's route6 whose target carries a comment" no_pool_route6
	fi
	finish
}

# gateway_yaml <body>: replace fips.yaml with a gateway block of <body>
# lines, each given without the block's two-space indent; a line given as
# "@<text>" goes in at column 0.
gateway_yaml() {
	local line
	echo "gateway:" > /etc/fips/fips.yaml
	for line in "$@"; do
		case "$line" in
		@*) printf '%s\n' "${line#@}" ;;
		*) printf '  %s\n' "$line" ;;
		esac
	done >> /etc/fips/fips.yaml
}

# The start went past its gateway.enabled check: it did not decline, and it
# added the pool's kernel route.
started() { ! logged_since "gateway.enabled is not true" && pool_route_on br-lan; }
declined() { logged_since "gateway.enabled is not true"; }

# fips.yaml's gateway.enabled, gateway.global_prefix and gateway.pool are read
# the way the daemon reads them: a trailing comment and comment lines at any
# indent are ignored, only the gateway block's own keys count, and a boolean
# is true for exactly true, True and TRUE (the daemon refuses yes and a
# quoted "true", so the gateway cannot run on them).
gateway_yaml_reads_as_the_daemon_does() {
	begin gateway_yaml_reads_as_the_daemon_does
	local v
	for v in "true  # note" True TRUE; do
		reset
		global_prefix_line "  global_prefix: $v"
		enable_start
		check "N6: [global_prefix: $v]: a start sets the prefix" has_prefix
	done
	for v in yes '"true"' tRUE; do
		reset
		global_prefix_line "  global_prefix: $v"
		enable_start
		check "N6: [global_prefix: $v]: a start adds no prefix" no_prefix
	done
	reset
	gateway_yaml "enabled: true" 'pool: "fd01::/112"' "lan_interface: br-lan" "@other:" "global_prefix: true"
	enable_start
	check "N5: global_prefix in another top-level block is not the gateway's" no_prefix
	reset
	gateway_yaml "enabled: true" 'pool: "fd01::/112"' "lan_interface: br-lan" "dns:" "  global_prefix: true"
	enable_start
	check "N5: global_prefix in a block nested under gateway is not the gateway's" no_prefix
	for v in "true # on" True TRUE; do
		reset
		gateway_yaml "enabled: $v" 'pool: "fd01::/112"' "lan_interface: br-lan"
		mark
		enable_start
		check "E1: [enabled: $v]: the gateway starts" started
	done
	reset
	gateway_yaml "@# a note at column 0" "enabled: true" 'pool: "fd01::/112"' "lan_interface: br-lan"
	mark
	enable_start
	check "E2: a column-0 comment inside the block does not end it" started
	reset
	gateway_yaml "# enabled: false" "enabled: true" 'pool: "fd01::/112"' "lan_interface: br-lan"
	mark
	enable_start
	check "E3: a commented enabled: false before enabled: true is skipped" started
	for v in yes '"true"' tRUE; do
		reset
		gateway_yaml "enabled: $v" 'pool: "fd01::/112"' "lan_interface: br-lan"
		mark
		enable_start
		check "E4: [enabled: $v]: the start declines" declined
	done
	reset
	gateway_yaml "enabled: true" 'pool: "fd01::/112"  # the pool' "lan_interface: br-lan"
	mark
	enable_start
	check "PL1: a pool with a trailing comment gets its kernel route" sh -c "grep -qxF 'ip -6 route replace fd01::/112 dev br-lan proto static' $CALLS"
	finish
}

# An upgrade from v0.5.3 leaves the prefix for the first start to delete, and no
# OLD_UNTIL. With the key off, that start keeps the prefix routed for a week
# (two route6 sections), in the same commit and reload as the deletion, and
# still waits for the withdrawal before odhcpd restarts. A second start changes
# nothing.
old_prefix_routes_after_an_upgrade_from_053() {
	begin old_prefix_routes_after_an_upgrade_from_053
	reset
	global_prefix_line ""
	uci set network.lan.ip6addr="$PREFIX"
	uci commit network
	rm -f "$OLD_UNTIL"
	mark
	enable_start
	check "K1: the start deletes the prefix" no_prefix
	check "K1: the start sets both route6 sections on lan" old_routes_on lan
	check "K1: the start keeps them for a week" old_until_in_a_week
	check "K1: the start reloads the network once" reloads_since_are 1
	check "K1: the start waits for the withdrawal before it restarts odhcpd" prefix_wait_is_before_odhcpd
	cp "$OLD_UNTIL" /tmp/init-old-until
	mark
	init start
	check "K2: a second start does not reload the network" reloads_since_are 0
	check "K2: a second start keeps the sections" old_routes_on lan
	check "K2: a second start keeps the deadline" cmp -s "$OLD_UNTIL" /tmp/init-old-until
	finish
}

# From v0.5.0 to v0.5.2 the old package's own stop deletes the prefix during
# the upgrade, so the first start finds none, but no OLD_UNTIL either. It sets
# the sections on lan all the same, with one reload and no wait, since there is
# no withdrawal of its own to wait for.
old_prefix_routes_when_the_upgrade_deleted_the_prefix() {
	begin old_prefix_routes_when_the_upgrade_deleted_the_prefix
	reset
	global_prefix_line ""
	rm -f "$OLD_UNTIL"
	mark
	enable_start
	check "K1b: the start sets both route6 sections on lan" old_routes_on lan
	check "K1b: the start keeps them for a week" old_until_in_a_week
	check "K1b: the start reloads the network once" reloads_since_are 1
	check "K1b: the start does not wait" no_prefix_wait
	finish
}

# The routes go, with no hand-run route deletion, when gateway.global_prefix is
# turned on (the prefix comes back in the same reload), when the gateway is
# disabled, on package removal, and at the first start after their deadline.
old_prefix_routes_are_removed() {
	begin old_prefix_routes_are_removed
	reset
	plant_old_routes $(($(date +%s) + 3600))
	mark
	enable_start
	check "K3: a start with global_prefix removes both sections" no_old_routes
	check "K3: that start sets the prefix" has_prefix
	check "K3: that start writes 0" old_until_is 0
	check "K3: that start reloads the network once" reloads_since_are 1
	check "K3: no route is deleted by hand" no_old_route_del
	reset
	plant_old_routes $(($(date +%s) + 3600))
	uci set network.lan.ip6addr="$PREFIX"
	uci commit network
	init enable
	mark
	init disable
	check "K4: disable removes both sections" no_old_routes
	check "K4: disable deletes the prefix" no_prefix
	check "K4: disable writes 0" old_until_is 0
	check "K4: disable reloads the network once, for both" reloads_since_are 1
	reset
	global_prefix_line ""
	if precond "enable and start" enable_start; then
		plant_old_routes $(($(date +%s) + 3600))
		sh "$PRERM" >/dev/null 2>&1
		check "K5: removal removes both sections" no_old_routes
		check "K5: removal writes 0" old_until_is 0
	fi
	reset
	global_prefix_line ""
	plant_old_routes $(($(date +%s) - 60))
	mark
	enable_start
	check "K7: a start after the deadline removes both sections" no_old_routes
	check "K7: that start writes 0" old_until_is 0
	check "K7: that start reloads the network once" reloads_since_are 1
	check "K7: no route is deleted by hand" no_old_route_del
	finish
}

# A start with the gateway turned off in fips.yaml turns the routes kept for an
# old prefix off too, an hour before their deadline: both sections go, OLD_UNTIL
# reads 0, and the network reloads once. Only the deadline would remove them
# otherwise, so a start that kept them until then would leave all three.
start_turned_off_in_config_removes_old_prefix_routes() {
	begin start_turned_off_in_config_removes_old_prefix_routes
	reset
	init enable
	sed -i 's/enabled: true/enabled: false/' /etc/fips/fips.yaml
	plant_old_routes $(($(date +%s) + 3600))
	mark
	init start
	check "K11: the start declines (logged)" declined
	check "K11: the start removes both sections before their deadline" no_old_routes
	check "K11: the start writes 0" old_until_is 0
	check "K11: the start reloads the network once" reloads_since_are 1
	check "K11: no route is deleted by hand" no_old_route_del
	finish
}

# A gateway running with gateway.global_prefix off, its routes kept for an old
# prefix an hour from their deadline, disabled while it runs and then stopped:
# the disable leaves the routes for the stop, and the stop removes both
# sections, writes 0 and reloads the network once.
stop_of_a_disabled_gateway_removes_old_prefix_routes() {
	begin stop_of_a_disabled_gateway_removes_old_prefix_routes
	reset
	global_prefix_line ""
	plant_old_routes $(($(date +%s) + 3600))
	if precond "enable and start" enable_start && precond "the start keeps the sections" old_routes_on lan; then
		ubus_running
		init disable
		if precond "disable of the running gateway keeps the sections" old_routes_on lan; then
			ubus_real
			mark
			init stop
			check "K12: the stop removes both sections before their deadline" no_old_routes
			check "K12: the stop writes 0" old_until_is 0
			check "K12: the stop reloads the network once" reloads_since_are 1
			check "K12: no route is deleted by hand" no_old_route_del
		fi
	fi
	finish
}

# A fresh install's postinst records that there is no old prefix, so a start
# with the key off adds no routes; an upgrade's postinst leaves the record
# absent for the start to act on.
old_prefix_state_from_the_postinst() {
	begin old_prefix_state_from_the_postinst
	reset
	global_prefix_line ""
	rm -f "$OLD_UNTIL"
	sh "$POSTINST" >/dev/null 2>&1
	check "K6: a fresh install's postinst writes 0" old_until_is 0
	mark
	enable_start
	check "K6: a start after a fresh install adds no routes" no_old_routes
	check "K6: that start does not reload the network" reloads_since_are 0
	reset
	rm -f "$OLD_UNTIL"
	touch /var/run/fips-prerm-upgrade
	PKG_UPGRADE=1 sh "$POSTINST" >/dev/null 2>&1
	check "K9: an upgrade's postinst leaves OLD_UNTIL absent" test ! -e "$OLD_UNTIL"
	finish
}

# On a LAN that is not network.lan, the routes go where the older package put
# the prefix: network.lan.
old_prefix_routes_follow_the_older_prefix() {
	begin old_prefix_routes_follow_the_older_prefix
	reset
	guest_lan
	global_prefix_line ""
	rm -f "$OLD_UNTIL"
	enable_start
	check "K8: the sections name lan, where the older prefix was" old_routes_on lan
	check "K8: network.lan's prefix is deleted" no_prefix
	finish
}

# In an image build, disable touches none of the host's uci.
old_prefix_routes_untouched_in_an_image_build() {
	begin old_prefix_routes_untouched_in_an_image_build
	reset
	rm -rf "$INSTROOT"
	mkdir -p "$INSTROOT/etc/rc.d" "$INSTROOT/var/lock"
	ln -s /lib "$INSTROOT/lib"
	ln -s /usr "$INSTROOT/usr"
	plant_old_routes 12345
	mark
	IPKG_INSTROOT="$INSTROOT" "$INIT" disable >/dev/null 2>&1
	check "K10: the host's sections are untouched" old_routes_on lan
	check "K10: the host's OLD_UNTIL is untouched" old_until_is 12345
	check "K10: the host's network is not reloaded" reloads_since_are 0
	rm -rf "$INSTROOT"
	finish
}

# The upgrade the review reproduced: v0.5.2's prerm stops the gateway, and its
# stop deletes the prefix, reloads and restarts odhcpd at once. Then this
# package's postinst starts the gateway with the key off. It ends with the
# prefix gone and both sections set.
upgrade_from_052_keeps_the_old_prefix_routed() {
	begin upgrade_from_052_keeps_the_old_prefix_routed
	reset
	global_prefix_line ""
	rm -f "$OLD_UNTIL"
	cp "$RELEASED_GATEWAY_052" "$INIT"
	chmod 0755 "$INIT"
	uci set network.lan.ip6addr="$PREFIX"
	uci commit network
	init enable
	PKG_UPGRADE=1 sh "$RELEASED_PRERM_052" upgrade 0.6.0 >/dev/null 2>&1
	if precond "v0.5.2's prerm deleted the prefix" no_prefix; then
		cp "$INIT_GATEWAY" "$INIT"
		chmod 0755 "$INIT"
		PKG_UPGRADE=1 sh "$POSTINST" >/dev/null 2>&1
		check "U52: after the upgrade the prefix is absent" no_prefix
		check "U52: after the upgrade both sections are set on lan" old_routes_on lan
		check "U52: they are kept for a week" old_until_in_a_week
	fi
	finish
}

# gateway.global_prefix is off unless set: a start on a stock LAN adds no prefix
# and reloads nothing, but LAN clients keep the default route, which is how they
# reach the pool with no upstream IPv6. odhcpd has to see ra_default 2 when it
# restarts, or only uci holds it. Each way of leaving the key off reads the same.
global_prefix_off_adds_no_prefix_and_keeps_the_default_route() {
	begin global_prefix_off_adds_no_prefix_and_keeps_the_default_route
	local line
	for line in "" "  global_prefix: false" "  # global_prefix: true"; do
		reset
		odhcpd_reports
		global_prefix_line "$line"
		[ -z "$line" ] || precond "fips.yaml has [$line]" grep -qxF "$line" /etc/fips/fips.yaml
		mark
		enable_start
		check "G1: [$line]: a start adds no prefix" no_prefix
		check "G1: [$line]: a start does not reload the network" reloads_since_are 0
		check "G1: [$line]: a start with no prefix to delete does not wait" no_prefix_wait
		check "G1: [$line]: a start sets ra_default 2" ra_default_is 2
		check "G1: [$line]: odhcpd restarts with ra_default 2" odhcpd_last_saw 2
		check "G1: [$line]: a start saves the unset ra_default" ra_saved_is ""
		check "G1: [$line]: the pool gets a kernel route on br-lan and no route6 section" pool_route_kernel_only
		init stop
		check "G1: [$line]: a stop deletes ra_default" no_ra_default
		check "G1: [$line]: a stop removes what was saved" no_ra_saved
	done
	finish
}

# With it off, the operator's address is theirs through a start and a stop, and
# their ra_default gives way to 2 only while the gateway runs.
global_prefix_off_keeps_operator_settings() {
	begin global_prefix_off_keeps_operator_settings
	reset
	global_prefix_line ""
	uci set network.lan.ip6addr="$OPERATOR"
	uci commit network
	uci set dhcp.lan.ra_default=1
	uci commit dhcp
	mark
	enable_start
	check "G2: a start keeps the operator's address" has_operator
	check "G2: a start does not reload the network" reloads_since_are 0
	check "G2: a start that deletes nothing does not wait" no_prefix_wait
	check "G2: a start sets ra_default 2" ra_default_is 2
	check "G2: a start saves the operator's ra_default" ra_saved_is 1
	init stop
	check "G2: a stop keeps the operator's address" has_operator
	check "G2: a stop puts the operator's ra_default back" ra_default_is 1
	finish
}

# A router an older package set up holds the prefix; turning the option off, as
# an upgrade does, gives it back once. odhcpd withdraws it in the RAs after the
# reload and a restart loses those, so the start waits before its restart, or
# clients on OpenWrt 23.05 and 22.03 keep the prefix and fail on it. The default
# route stays.
global_prefix_off_gives_back_an_older_prefix() {
	begin global_prefix_off_gives_back_an_older_prefix
	reset
	global_prefix_line ""
	uci set network.lan.ip6addr="$PREFIX"
	uci commit network
	mark
	enable_start
	check "G3: a start deletes the prefix an older package set" no_prefix
	check "G3: that start reloads the network once" reloads_since_are 1
	check "G3: that start waits for the withdrawal before it restarts odhcpd" prefix_wait_is_before_odhcpd
	check "G3: that start sets ra_default 2" ra_default_is 2
	mark
	init start
	check "G3: the next start reloads nothing" reloads_since_are 0
	check "G3: the next start does not wait" no_prefix_wait
	finish
}

# A start with no stop before it, after a power loss or a sysupgrade that kept
# settings, finds the gateway's ra_default 2 with the replaced value saved. The
# gateway is still in charge of it, so the value waits for the next stop.
global_prefix_off_keeps_a_saved_ra_default_for_the_stop() {
	begin global_prefix_off_keeps_a_saved_ra_default_for_the_stop
	reset
	uci set dhcp.lan.ra_default=1
	uci commit dhcp
	enable_start
	if precond "the gateway set ra_default 2" ra_default_is 2; then
		kill_matching "$INIT supervise"
		kill_matching /usr/bin/fips-gateway
		global_prefix_line ""
		init start
		check "G4: a start keeps ra_default 2" ra_default_is 2
		check "G4: a start keeps what was saved" ra_saved_is 1
		init stop
		check "G4: a stop puts the saved ra_default back" ra_default_is 1
		check "G4: a stop removes what was saved" no_ra_saved
	fi
	finish
}

# ── Runner ──────────────────────────────────────────────────────────────────

[ -f "$INIT_GATEWAY" ] || harness_fail "no init script at $INIT_GATEWAY"
for tool in flock uci pgrep ip; do
	command -v "$tool" >/dev/null 2>&1 || harness_fail "$tool is missing from the image"
done
for f in /etc/rc.common /lib/functions/procd.sh; do
	[ -f "$f" ] || harness_fail "the image has no $f"
done
cp /bin/ubus "$UBUS_REAL" || harness_fail "cannot save /bin/ubus"
cp /etc/config/dhcp "$DHCP_STOCK" || harness_fail "cannot save /etc/config/dhcp"
[ -f "$PRERM" ] || harness_fail "no prerm at $PRERM"
[ -f "$POSTINST" ] || harness_fail "no postinst at $POSTINST"
for f in "$RELEASED_GATEWAY_052" "$RELEASED_PRERM_052"; do
	[ -f "$f" ] || harness_fail "no fixture at $f"
done

ALL="lock_released_while_gateway_runs
prefix_kept_across_stops_and_starts
stop_of_an_enabled_gateway_keeps_prefix
disable_deletes_prefix
disable_in_image_build_changes_nothing
disable_of_running_gateway_keeps_prefix
start_turned_off_in_config_deletes_prefix
removal_deletes_prefix
stop_then_disable_at_once_deletes_prefix
stop_then_disable_deletes_prefix_when_the_instance_lingers
disable_after_a_stop_and_start_keeps_prefix
removal_deletes_prefix_while_the_instance_exits
disable_then_stop_deletes_prefix
restart_of_disabled_gateway_keeps_prefix
gateway_waits_for_fips0
stop_during_the_fips0_wait_starts_nothing
gateway_starts_after_the_fips0_wait_runs_out
gateway_waits_for_a_renamed_tun
operator_ip6addr_is_kept
operator_ra_default_is_restored_by_stop
operator_ra_default_survives_a_power_loss
stop_with_nothing_saved_keeps_ra_default
pool_route_follows_lan_interface
lan_interface_on_a_vlan_device
lan_interface_beside_a_bridge_vlan_section
older_prefix_on_network_lan_is_removed
start_removes_an_older_packages_pool_route6
gateway_yaml_reads_as_the_daemon_does
old_prefix_routes_after_an_upgrade_from_053
old_prefix_routes_when_the_upgrade_deleted_the_prefix
old_prefix_routes_are_removed
start_turned_off_in_config_removes_old_prefix_routes
stop_of_a_disabled_gateway_removes_old_prefix_routes
old_prefix_state_from_the_postinst
old_prefix_routes_follow_the_older_prefix
old_prefix_routes_untouched_in_an_image_build
upgrade_from_052_keeps_the_old_prefix_routed
global_prefix_off_adds_no_prefix_and_keeps_the_default_route
global_prefix_off_keeps_operator_settings
global_prefix_off_gives_back_an_older_prefix
global_prefix_off_keeps_a_saved_ra_default_for_the_stop"

if [ -n "$INIT_CASES" ]; then
	SELECTED="$INIT_CASES"
	EXPECTED=$(echo "$INIT_CASES" | wc -w)
	for c in $INIT_CASES; do
		printf '%s\n' "$ALL" | grep -qxF "$c" || harness_fail "unknown case in INIT_CASES: $c"
	done
else
	SELECTED="$ALL"
	EXPECTED=$ALL_CASES
fi

for c in $SELECTED; do
	"$c"
done

echo ""
echo "ran $RAN of $EXPECTED cases"
if [ "$RAN" -ne "$EXPECTED" ]; then
	echo "init-scenarios: $((EXPECTED - RAN)) case(s) did not reach their end" >&2
	exit 2
fi
if [ "$FAILURES" -eq 0 ]; then
	echo "init-scenarios: all $CASES checks passed"
	exit 0
fi
echo "init-scenarios: $FAILURES of $CASES checks failed"
exit 1
