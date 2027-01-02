#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/preinstall.sh
# Purpose:   Refuses a first install when the state folder's filesystem has under 200 MB free, on Linux and macOS
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash. The state is the cursors and the reject files, 30 MB at most,
# and 200 MB leaves room for both. The package manager checks the program files' own space.
set -eu

# deb passes `upgrade` and rpm `2` on an upgrade, which keeps its state and may be the fix for a full disk.
# install.sh passes `upgrade` for a tarball when the agent is there.
case "${1:-}" in
upgrade | 2) exit 0 ;;
*) ;;
esac

# deb gives an install over the config of a removed package its old version, as it does an upgrade.
if [ "${1:-}" = install ] && [ -n "${2:-}" ]; then (: >/run/hyperi-agent.reinstall) || true; fi

min_mb=200
dir=/var/lib/hyperi-agent
[ "$(uname -s)" = Darwin ] && dir="/Library/Application Support/HyperI/Agent"

# The folder is made at the first start, so until then its filesystem is the nearest parent's.
while [ ! -d "${dir}" ]; do dir=$(dirname "${dir}"); done
# Azure Linux has no awk, so the shell takes the fourth field of the second line.
free_kb=$(df -Pk "${dir}" 2>/dev/null | {
	read -r _ || true
	read -r _ _ _ free _ || true
	echo "${free:-}"
})
# A df that cannot be read is no reason to refuse.
case "${free_kb}" in
'' | *[!0-9]*) exit 0 ;;
*) ;;
esac
free_mb=$((free_kb / 1024))
if [ "${free_mb}" -lt "${min_mb}" ]; then
	rm -f /run/hyperi-agent.reinstall
	echo "hyperi-agent: ${dir} has ${free_mb} MB free, and the agent needs ${min_mb} MB for its state. Free some space and install again." >&2
	exit 1
fi
