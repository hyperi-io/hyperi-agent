#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/test-package.sh
# Purpose:   Installs the package in a disposable container, then tests the service and the removal
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash. Runs as root in a privileged container with systemd as PID 1, or
# OpenRC installed. $1 is the folder holding install.sh and the packages.
set -eu
# A host's usual umask. Some runners hand containers 000, and the agent refuses a world-writable config.
umask 022

pkgs="${1:?the package folder}"
out=/var/log/hyperi-agent/out.ndjson

fail() {
	echo "FAIL: $1" >&2
	if [ -d /run/systemd/system ]; then
		systemctl is-system-running >&2 || true
		systemctl --no-pager status hyperi-agent >&2 || true
		systemctl --no-pager list-jobs >&2 || true
		systemctl --no-pager --failed >&2 || true
		journalctl -u hyperi-agent --no-pager | tail -n 30 >&2
	fi
	# OpenRC sends the agent's output to a syslog the container doesn't run, so ask it directly.
	if id hyperi-agent >/dev/null 2>&1 && [ -x /usr/bin/hyperi-agent ]; then
		echo "the agent, run in the foreground as its user for 5 s:" >&2
		su -s /bin/sh -c 'timeout 5 /usr/bin/hyperi-agent run' hyperi-agent 2>&1 | tail -n 30 >&2 || true
	fi
	exit 1
}

# Waits up to 30 s for a command to succeed.
wait_for() {
	n=0
	until eval "$1" >/dev/null 2>&1; do
		n=$((n + 1))
		[ "${n}" -le 30 ] || fail "$2"
		sleep 1
	done
	echo "ok: $2"
}

agent_pid() {
	if [ -d /run/systemd/system ]; then
		systemctl show -p MainPID --value hyperi-agent
	else
		pidof hyperi-agent || echo 0
	fi
}

# The site's config, placed before the install as a deployment tool would.
mkdir -p /etc/hyperi-agent
# A log only root can read, which the agent reads through CAP_DAC_READ_SEARCH.
log=/var/log/hyperi-agent-test.log
echo "only root reads this" >"${log}"
chmod 0600 "${log}"
printf 'sources:\n  - type: file\n    name: test\n    paths: [%s]\n    start: oldest\nsink:\n  type: file\n  path: %s\npipeline:\n  heartbeat_secs: 1\n' "${log}" "${out}" >/etc/hyperi-agent/agent.yaml
# As a tool running under umask 000 leaves them, which the install tightens.
chmod 0777 /etc/hyperi-agent
chmod 0666 /etc/hyperi-agent/agent.yaml
if [ -d /run/systemd/system ]; then
	# A short watchdog, so the test outlasts it.
	mkdir -p /run/systemd/system/hyperi-agent.service.d
	printf '[Service]\nWatchdogSec=4\n' >/run/systemd/system/hyperi-agent.service.d/test.conf
fi

# A state folder on 64 MB refuses a first install and leaves nothing behind. The tmpfs is the whole
# state folder's filesystem, as a small /var would be. apk unpacks before it runs pre-install, so
# its package has no such script and an Alpine install is not checked.
if command -v dpkg >/dev/null || command -v rpm >/dev/null; then
	mkdir -p /var/lib/hyperi-agent
	mount -t tmpfs -o size=64m tmpfs /var/lib/hyperi-agent
	refusal=$(mktemp)
	if HYPERI_AGENT_URL="${pkgs}" sh "${pkgs}/install.sh" >"${refusal}" 2>&1; then
		fail "the install went ahead with 64 MB free for its state"
	fi
	grep -q 'agent needs 200 MB for its state' "${refusal}" || fail "the refusal does not say what it needs: $(cat "${refusal}")"
	[ ! -e /usr/bin/hyperi-agent ] || fail "the refused install left the binary"
	sh "$(dirname "$0")/preinstall.sh" upgrade || fail "an upgrade was refused for space"
	umount /var/lib/hyperi-agent
	rmdir /var/lib/hyperi-agent
	rm -f "${refusal}"
	echo "ok: a first install is refused with 64 MB free for its state, and an upgrade is not"
else
	echo "skip: apk runs pre-install after it unpacks, so the space check is not tested on Alpine"
fi

HYPERI_AGENT_URL="${pkgs}" sh "${pkgs}/install.sh" || fail "the install failed"
# systemd holds a Type=notify unit at activating until the agent sends READY=1.
# shellcheck disable=SC2016 # wait_for evaluates it.
wait_for '[ "$(agent_pid)" -gt 0 ] && { [ ! -d /run/systemd/system ] || systemctl is-active --quiet hyperi-agent; }' \
	"the service runs after the install"
modes="$(stat -c %a /etc/hyperi-agent) $(stat -c %a /etc/hyperi-agent/agent.yaml)"
[ "${modes}" = "755 644" ] || fail "the install left the config's folder and file at ${modes}, not 755 644"
echo "ok: the install took group and world write off the site's config"
pid=$(agent_pid)
grep -q '^Uid:.*[[:space:]]0[[:space:]]' "/proc/${pid}/status" && fail "the agent runs as root"
grep -q '^CapAmb:[[:space:]]*0000000000000004$' "/proc/${pid}/status" || fail "the agent lacks CAP_DAC_READ_SEARCH alone"
echo "ok: the agent runs as $(stat -c %U "/proc/${pid}") with CAP_DAC_READ_SEARCH alone"
wait_for "grep -q 'only root reads this' ${out}" "the agent reads a root-only log"

if [ -d /run/systemd/system ]; then
	sleep 10
	[ "$(agent_pid)" = "${pid}" ] || fail "the watchdog restarted the agent"
	echo "ok: the watchdog kept the agent through 10 s"
fi

# A reload re-reads the config in the running agent, which keeps its PID.
if [ -d /run/systemd/system ]; then
	systemctl reload hyperi-agent || fail "the reload failed"
else
	rc-service hyperi-agent reload || fail "the reload failed"
fi
sleep 3
[ "$(agent_pid)" = "${pid}" ] || fail "the reload replaced the agent"
echo "ok: a reload keeps the agent running"

kill -9 "${pid}"
wait_for "p=\$(agent_pid); [ \"\$p\" -gt 0 ] && [ \"\$p\" != ${pid} ]" "the service restarts a killed agent"

if command -v dpkg >/dev/null; then
	dpkg -r hyperi-agent
elif command -v rpm >/dev/null; then
	rpm -e hyperi-agent
else
	apk del hyperi-agent
fi
[ ! -e /usr/bin/hyperi-agent ] || fail "the removal left the binary"
pidof hyperi-agent >/dev/null && fail "the removal left the agent running"
[ -f /etc/hyperi-agent/agent.yaml ] || fail "the removal took the site config"
echo "ok: the removal stopped the agent and kept the config"
