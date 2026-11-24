#!/bin/sh
# Project:   hyperi-agent
# File:      tests/macos-lab/mac-lab.sh
# Purpose:   Runs helper.sh's root verbs on a disposable test Mac or tart VM over a forced-command ssh key, with no sudo on this side
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Usage: mac-lab.sh ping | setup | stage <tree> <dist> [agent.yaml] | unstage | <verb> [N]
# lab-env.sh says where the settings come from. With a VM configured the lab is that VM, reached from the host over
# tart's guest agent for staging and over ProxyCommand ssh for the verbs. Without one the lab is the Mac, reached by its
# normal ssh login for staging. Verbs always use the restricted key, which only runs helper.sh.
# The remote commands are single-quoted so the lab's shell expands $HOME and $d.
# shellcheck disable=SC2016
set -eu

usage() {
	echo "usage: mac-lab.sh ping | setup | stage <tree> <dist> [agent.yaml] | unstage" >&2
	echo "       mac-lab.sh test-install | install | uninstall | config | status | logs [N] | hup | kill | sleep-wake SECONDS" >&2
	exit 2
}

die() {
	echo "mac-lab.sh: $1" >&2
	exit 1
}

[ "$#" -ge 1 ] || usage
cmd=$1
shift
case ${cmd} in
ping | setup | stage | unstage | test-install | install | uninstall | config | status | logs | hup | kill | sleep-wake) ;;
*) usage ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lab-env.sh
. "${here}/lab-env.sh"

# The staging folder as the lab's own shell sees it.
if [ -n "${vm}" ]; then
	rstage="/Users/${vm_user}/hyperi-agent-lab"
else
	rstage='$HOME/hyperi-agent-lab'
fi

# $1 with each single quote closed, escaped and reopened, so a shell reads it back as one single-quoted word.
quoted() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# Runs a command in the lab as its normal user, with standard input passed on. A VM has no password login to use,
# so the host runs it through tart's guest agent.
login() {
	if [ -n "${vm}" ]; then
		host_run "tart exec -i ${vm} /bin/sh -c $(quoted "$1")"
	else
		host_ssh "$1"
	fi
}

vm_ip() {
	ip=$(host_run "tart get ${vm} --format json | grep -q '\"Running\" : true' && tart ip ${vm}" </dev/null) || die "the VM ${vm} has no address: is it running? (vm.sh up)"
	case ${ip} in '' | *[!0-9.]*) die "tart gave '${ip}' for the VM's address" ;; esac
	echo "${ip}"
}

# One ssh with the restricted key and nothing else. The user's ssh config is skipped because it can add the normal
# login key for a host, and then the verb would run as a shell command instead of reaching helper.sh.
lab_ssh() {
	ssh -F /dev/null -n -i "${key}" -o IdentitiesOnly=yes -o IdentityAgent=none -o ControlMaster=no -o ControlPath=none \
		-o ClearAllForwardings=yes -o RequestTTY=no -o BatchMode=yes -o ConnectTimeout=10 \
		-o ProxyCommand="$2" -o UserKnownHostsFile="$3" -o StrictHostKeyChecking="$4" -o HostKeyAlias="$5" -- "$1" "$6"
}

# A verb through the restricted key. The VM's host key is the one pinned by setup, and the Mac's goes into known_hosts on first use.
lab() {
	if [ -n "${vm}" ]; then
		[ -f "${labdir}/known_hosts" ] || die "no pinned host key for ${vm}: run setup"
		target_ip=$(vm_ip) || exit 1
		lab_ssh "${vm_user}@${target_ip}" "ssh -o BatchMode=yes -W %h:%p -- ${host_user}@${host}" "${labdir}/known_hosts" yes "${vm}" "$1"
	else
		lab_ssh "${host_user}@${host}" none "${HOME}/.ssh/known_hosts" accept-new "${host}" "$1"
	fi
}

# Sends the members of a local folder to <staging>/<name> in the lab. Arguments: folder, name, members.
put_dir() {
	folder=$1
	name=$2
	shift 2
	tar -czf - -C "${folder}" "$@" | login "umask 077; d=\"${rstage}/${name}\"; rm -rf \"\$d\"; mkdir -p \"\$d\" && tar -xzf - -C \"\$d\""
}

number() {
	case $1 in '' | 0* | *[!0-9]*) usage ;; esac
}

# Makes the key pair if it's missing, and puts setup.sh and helper.sh in the lab.
put_setup() {
	[ -f "${key}" ] || ssh-keygen -q -t ed25519 -N '' -C hyperi-agent-mac-lab -f "${key}"
	put_dir "${here}" setup helper.sh setup.sh
}

case ${cmd} in
ping)
	login 'uname -sm; id -un' </dev/null
	;;
setup)
	put_setup
	pub=$(cat "${key}.pub")
	if [ -z "${vm}" ]; then
		echo "On the Mac, read ~/hyperi-agent-lab/setup/setup.sh, then run it as the ssh user:"
		echo "sudo sh ~/hyperi-agent-lab/setup/setup.sh --i-understand-this-grants-root '${pub}'"
		exit 0
	fi
	# Root in a disposable VM is the point, so the flag is passed here and nowhere else.
	[ -n "${labdir}" ] || die "a VM needs a lab folder for its pinned host key: set HYPERI_AGENT_MAC_CONF"
	login 'sudo -n true' </dev/null || die "${vm_user} has no passwordless sudo in ${vm}"
	hostkey=$(login 'cat /etc/ssh/ssh_host_ed25519_key.pub' </dev/null)
	case ${hostkey} in ssh-ed25519\ *) ;; *) die "the VM has no ed25519 host key to pin" ;; esac
	mkdir -p "${labdir}"
	printf '%s %s\n' "${vm}" "$(printf '%s' "${hostkey}" | cut -d' ' -f1,2)" >"${labdir}/known_hosts"
	login "sudo sh \"${rstage}/setup/setup.sh\" --i-understand-this-grants-root $(quoted "${pub}")" </dev/null
	;;
stage)
	[ "$#" -ge 2 ] && [ "$#" -le 3 ] || usage
	[ -f "$1/installer/macos/test-install.sh" ] || die "$1 has no installer/macos/test-install.sh"
	[ -f "$1/installer/linux/install.sh" ] || die "$1 has no installer/linux/install.sh"
	[ -f "$1/installer/update-key.txt" ] || die "$1 has no installer/update-key.txt"
	ls "$2"/hyperi-agent-macos-*.tar.gz >/dev/null 2>&1 || die "$2 has no hyperi-agent-macos-<arch>.tar.gz"
	put_dir "$1" tree installer
	put_dir "$2" dist .
	if [ "$#" -eq 3 ]; then
		[ -f "$3" ] || die "$3 isn't a file"
		login "umask 077; mkdir -p \"${rstage}\" && cat >\"${rstage}/agent.yaml\"" <"$3"
	fi
	echo "staged in the lab at ${rstage}"
	;;
unstage)
	login "rm -rf \"${rstage}\"" </dev/null
	;;
test-install | install | uninstall | config | status | hup | kill)
	[ "$#" -eq 0 ] || usage
	lab "${cmd}"
	;;
logs)
	[ "$#" -le 1 ] || usage
	if [ "$#" -eq 1 ]; then
		number "$1"
		lab "logs $1"
	else
		lab logs
	fi
	;;
sleep-wake)
	[ "$#" -eq 1 ] || usage
	number "$1"
	lab "sleep-wake $1"
	;;
esac
