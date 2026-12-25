#!/bin/sh
# Project:   hyperi-agent
# File:      tests/macos-lab/helper.sh
# Purpose:   Root helper on a disposable test Mac: fixed verbs that install, test, signal and sleep the agent
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Accepted risk: install and test-install run staged scripts as root, so a key that reaches this helper is as strong as root on that Mac.
# setup.sh installs it as /usr/local/libexec/hyperi-agent-lab. The key's forced command hands over the client's command as ONE
# argument, which is split here by parameter expansion and matched exactly, never by word splitting or eval.
set -eu

PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022

label=io.hyperi.agent
support="/Library/Application Support/HyperI/Agent"
agent_log=/Library/Logs/HyperI/agent.log
agent_bin="${support}/bin/hyperi-agent"

usage() {
	echo "usage: hyperi-agent-lab <verb>. Verbs: test-install install uninstall config status logs [N] hup kill sleep-wake SECONDS" >&2
	exit 2
}

die() {
	echo "hyperi-agent-lab: $1" >&2
	exit 1
}

# A whole number of one to four digits without a leading zero, between $2 and $3.
number() {
	case $1 in '' | 0* | *[!0-9]* | ?????*) usage ;; esac
	{ [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]; } || usage
}

# Everything below this point acts on the Mac, so it runs only for a command that has already matched a verb.
begin() {
	[ "$(id -u)" -eq 0 ] || die "run it through sudo"
	[ "$(uname -s)" = Darwin ] || die "macOS only"
	case ${SUDO_USER:-} in '' | root | -* | .* | *[!A-Za-z0-9._-]*) die "no ssh user: run it through sudo" ;; esac
	stage="/Users/${SUDO_USER}/hyperi-agent-lab"
	{ [ -d "${stage}" ] && [ ! -L "${stage}" ]; } || die "${stage} is missing: stage first"
	[ "$(stat -f %Su "${stage}")" = "${SUDO_USER}" ] || die "${stage} isn't owned by ${SUDO_USER}"
	tree="${stage}/tree"
	dist="${stage}/dist"
	logger -t hyperi-agent-lab "${SUDO_USER}: ${verb}${arg:+ ${arg}}"
}

staged() {
	{ [ -f "$1" ] && [ ! -L "$1" ]; } || die "$1 isn't staged"
}

staged_dir() {
	{ [ -d "$1" ] && [ ! -L "$1" ]; } || die "$1 isn't staged"
}

agent_pid() {
	launchctl print "system/${label}" 2>/dev/null | awk '$1 == "pid" { print $3; exit }'
}

signal_agent() {
	pid=$(agent_pid)
	case ${pid} in '' | *[!0-9]*) die "the agent isn't running" ;; esac
	[ "$(ps -o comm= -p "${pid}")" = "${agent_bin}" ] || die "pid ${pid} isn't the agent"
	kill "-$1" "${pid}"
}

[ "$#" -eq 1 ] || usage
cmd=$1
verb=${cmd%% *}
arg=
has_arg=no
case ${cmd} in *" "*)
	has_arg=yes
	arg=${cmd#*" "}
	;;
esac

case ${verb} in
test-install | install | uninstall | config | status | hup | kill)
	[ "${has_arg}" = no ] || usage
	;;
logs)
	if [ "${has_arg}" = yes ]; then number "${arg}" 1 1000; else arg=50; fi
	;;
sleep-wake)
	[ "${has_arg}" = yes ] || usage
	number "${arg}" 30 600
	;;
*) usage ;;
esac

begin
case ${verb} in
test-install)
	staged "${tree}/installer/macos/test-install.sh"
	staged_dir "${dist}"
	exec env -i PATH="${PATH}" HOME=/var/root /bin/sh "${tree}/installer/macos/test-install.sh" "${dist}"
	;;
install)
	staged "${tree}/installer/linux/install.sh"
	staged_dir "${dist}"
	exec env -i PATH="${PATH}" HOME=/var/root HYPERI_AGENT_URL="${dist}" /bin/sh "${tree}/installer/linux/install.sh"
	;;
uninstall)
	staged "${tree}/installer/linux/install.sh"
	exec env -i PATH="${PATH}" HOME=/var/root /bin/sh "${tree}/installer/linux/install.sh" --uninstall
	;;
config)
	staged "${stage}/agent.yaml"
	install -d -o root -g wheel -m 0755 "${support}"
	install -o root -g wheel -m 0644 "${stage}/agent.yaml" "${support}/agent.yaml"
	echo "config: ${support}/agent.yaml"
	;;
status) exec launchctl print "system/${label}" ;;
logs) exec tail -n "${arg}" "${agent_log}" ;;
hup) signal_agent HUP ;;
kill) signal_agent KILL ;;
sleep-wake)
	pmset relative wake "${arg}"
	# Detached so the ssh session ends cleanly before the Mac sleeps.
	(
		sleep 3
		pmset sleepnow
	) </dev/null >/dev/null 2>&1 &
	echo "sleep-wake: the Mac sleeps in 3 s and wakes ${arg} s from now"
	;;
esac
