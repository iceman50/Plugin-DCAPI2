#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 iceman50
#
# Runs a program of the tests of the Now Playing example against two pretend MPRIS players on a private session bus, so that the
# D-Bus code is tried on a real dbus-daemon and not on recorded bytes only. Nothing outside the private bus is touched.
#
#   run_mpris_test.sh <fake_mpris.py> <program> [arguments...]
#
# The program finds the players by two variables: NP_TEST_MPRIS_STATE is the file that makes "fakeplayer" play or pause or hang
# (see fake_mpris.py), and NP_TEST_MPRIS_BROWSER_STATE the same for "firefox.instance42", which stands for a browser.
#
# Needs dbus-run-session, dbus-send and python3 (the CMake file registers this test only where all three are found).
set -eu

if [ $# -lt 2 ]; then
	echo "usage: $0 <fake_mpris.py> <program> [arguments...]" >&2
	exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
printf '{}' > "$work/player.json"
printf '{}' > "$work/browser.json"

# The part that runs inside the private bus (a new shell, so that the bus address is in its environment).
cat > "$work/inner.sh" <<'INNER'
#!/bin/sh
fake=$1
work=$2
shift 2
python3 "$fake" --name fakeplayer --state "$work/player.json" &
first=$!
python3 "$fake" --name firefox.instance42 --state "$work/browser.json" &
second=$!
cleanup() {
	kill "$first" "$second" 2>/dev/null || true
	wait "$first" "$second" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

# Wait (at most ~5 s) until both have a name on the bus.
for name in fakeplayer firefox.instance42; do
	tries=0
	until dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus \
		org.freedesktop.DBus.NameHasOwner "string:org.mpris.MediaPlayer2.$name" 2>/dev/null | grep -q 'boolean true'; do
		tries=$((tries + 1))
		if [ "$tries" -gt 50 ]; then echo "the pretend player $name did not appear on the bus" >&2; exit 3; fi
		sleep 0.1
	done
done

NP_TEST_MPRIS_STATE="$work/player.json" NP_TEST_MPRIS_BROWSER_STATE="$work/browser.json" "$@"
INNER

fake=$1
shift
dbus-run-session -- sh "$work/inner.sh" "$fake" "$work" "$@"
