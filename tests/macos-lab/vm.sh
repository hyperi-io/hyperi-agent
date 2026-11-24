#!/bin/sh
# Project:   hyperi-agent
# File:      tests/macos-lab/vm.sh
# Purpose:   Starts, stops and deletes the tart macOS VM on the lab host, from here over the host owner's normal ssh login
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Usage: vm.sh up | ip | down | destroy. tart runs as the host's login user, so nothing here needs root on the host.
# up clones HYPERI_AGENT_MAC_VM_IMAGE if the VM is missing and returns while the clone runs, then sizes the VM,
# boots it headless and waits for its address and for tart's guest agent. The disk grows to HYPERI_AGENT_MAC_VM_DISK_GB
# (default 64, sparse on the host) and only grows, so the guest needs `diskutil apfs resizeContainer` to use it.
set -eu

usage() {
	echo "usage: vm.sh up | ip | down | destroy" >&2
	exit 2
}

die() {
	echo "vm.sh: $1" >&2
	exit 1
}

[ "$#" -eq 1 ] || usage
cmd=$1
case ${cmd} in up | ip | down | destroy) ;; *) usage ;; esac

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lab-env.sh
. "${here}/lab-env.sh"

[ -n "${vm}" ] || die "no VM configured: set HYPERI_AGENT_MAC_VM_NAME and HYPERI_AGENT_MAC_VM_USER"
image=${HYPERI_AGENT_MAC_VM_IMAGE:-ghcr.io/cirruslabs/macos-tahoe-base:latest}
cpu=${HYPERI_AGENT_MAC_VM_CPU:-4}
memory=${HYPERI_AGENT_MAC_VM_MEMORY_MB:-8192}
disk=${HYPERI_AGENT_MAC_VM_DISK_GB:-64}
case ${image} in -* | *[!A-Za-z0-9./:_-]*) die "the image name has characters a shell could read as more than a name" ;; esac
for n in "${cpu}" "${memory}" "${disk}"; do
	case ${n} in '' | 0* | *[!0-9]*) die "the CPU, memory and disk settings are whole numbers" ;; esac
done

# Runs a script on the host with Homebrew's tools on the path, passed on standard input so no quoting is in the way.
remote() {
	host_ssh sh -s
}

case ${cmd} in
up)
	remote <<EOS
set -eu
PATH=/opt/homebrew/bin:/usr/local/bin:\$PATH
command -v tart >/dev/null || { echo "tart is missing: run host-setup.sh on the host" >&2; exit 1; }
lab="\$HOME/hyperi-agent-lab"
mkdir -p "\$lab"

if pgrep -f "tart clone .* ${vm}\$" >/dev/null; then
	echo "${vm} is still cloning: see \$lab/clone.log, then run up again"
	exit 0
fi
if ! tart list --source local --quiet | grep -qx "${vm}"; then
	nohup tart clone "${image}" "${vm}" </dev/null >"\$lab/clone.log" 2>&1 &
	echo "cloning ${image} as ${vm}: see \$lab/clone.log, then run up again"
	exit 0
fi

running() {
	pgrep -f "tart run .* ${vm}\$" >/dev/null || tart get "${vm}" --format json | grep -q '"Running" : true'
}

if ! running; then
	tart set "${vm}" --cpu ${cpu} --memory ${memory}
	have=\$(tart get "${vm}" --format json | sed -n 's/.*"[Dd]isk"[^0-9]*\([0-9][0-9]*\).*/\1/p' | head -n 1)
	if [ -z "\$have" ]; then
		echo "vm.sh: tart get gave no disk size, so the disk is left as it is" >&2
	elif [ "\$have" -lt ${disk} ]; then
		tart set "${vm}" --disk-size ${disk}
	fi
	nohup tart run --no-graphics "${vm}" </dev/null >"\$lab/${vm}.log" 2>&1 &
fi

ip=\$(tart ip "${vm}" --wait 180)
n=0
until tart exec "${vm}" true >/dev/null 2>&1; do
	n=\$((n + 1))
	[ "\$n" -le 90 ] || { echo "vm.sh: the guest agent didn't answer in 3 minutes, see \$lab/${vm}.log" >&2; exit 1; }
	sleep 2
done
echo "${vm} is up at \$ip"
EOS
	;;
ip)
	host_run "tart get ${vm} --format json | grep -q '\"Running\" : true' && tart ip ${vm}" </dev/null || die "${vm} isn't running"
	;;
down)
	host_run "tart stop ${vm}" </dev/null
	;;
destroy)
	host_run "tart stop ${vm} >/dev/null 2>&1; tart delete ${vm}" </dev/null
	;;
esac
