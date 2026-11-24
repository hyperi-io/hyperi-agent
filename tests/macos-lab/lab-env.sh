# Project:   hyperi-agent
# File:      tests/macos-lab/lab-env.sh
# Purpose:   Sourced by mac-lab.sh and vm.sh: finds the lab host, VM and key, and runs commands on the host
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Settings come from the environment, else KEY=value lines in $HYPERI_AGENT_MAC_CONF, else .hyperi-ai/lab/mac.conf
# beside the main checkout. HOST and HOST_USER name the Mac and its login. VM_NAME and VM_USER name a tart VM on
# it, and without them the Mac itself is the lab. KEY is the forced-command key (default ~/.ssh/hyperi-agent-mac-lab).
# The caller defines die() and here, and uses the variables set here.
# shellcheck shell=sh disable=SC2154,SC2034

env_file=${HYPERI_AGENT_MAC_CONF:-}
if [ -z "${env_file}" ]; then
	common=$(git -C "${here}" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || common=
	[ -z "${common}" ] || env_file="$(dirname "${common}")/.hyperi-ai/lab/mac.conf"
fi
f_host=
f_host_user=
f_vm=
f_vm_user=
f_key=
if [ -n "${env_file}" ] && [ -f "${env_file}" ]; then
	while IFS='=' read -r k v || [ -n "${k}" ]; do
		case ${k} in
		HYPERI_AGENT_MAC_HOST) f_host=${v} ;;
		HYPERI_AGENT_MAC_HOST_USER) f_host_user=${v} ;;
		HYPERI_AGENT_MAC_VM_NAME) f_vm=${v} ;;
		HYPERI_AGENT_MAC_VM_USER) f_vm_user=${v} ;;
		HYPERI_AGENT_MAC_KEY) f_key=${v} ;;
		esac
	done <"${env_file}"
fi
host=${HYPERI_AGENT_MAC_HOST:-${f_host}}
host_user=${HYPERI_AGENT_MAC_HOST_USER:-${f_host_user}}
vm=${HYPERI_AGENT_MAC_VM_NAME:-${f_vm}}
vm_user=${HYPERI_AGENT_MAC_VM_USER:-${f_vm_user}}
key=${HYPERI_AGENT_MAC_KEY:-${f_key:-${HOME}/.ssh/hyperi-agent-mac-lab}}
labdir=
[ -z "${env_file}" ] || labdir=$(dirname "${env_file}")

if [ -z "${host}" ] || [ -z "${host_user}" ]; then
	die "no Mac lab host configured: set HYPERI_AGENT_MAC_HOST and HYPERI_AGENT_MAC_HOST_USER, or put them in ${env_file:-a mac.conf file}"
fi
if [ -n "${vm}" ] && [ -z "${vm_user}" ]; then
	die "HYPERI_AGENT_MAC_VM_NAME is set without HYPERI_AGENT_MAC_VM_USER"
fi
# Names that ssh could read as an option, or that a remote shell would read as more than a name, stop here.
case ${host} in -* | *[!A-Za-z0-9._:-]*) die "the host has characters ssh could read as an option" ;; esac
case ${host_user} in -* | *[!A-Za-z0-9._-]*) die "the host user has characters ssh could read as an option" ;; esac
case ${vm} in -* | *[!A-Za-z0-9._-]*) die "the VM name has characters a shell could read as more than a name" ;; esac
case ${vm_user} in -* | *[!A-Za-z0-9._-]*) die "the VM user has characters ssh could read as an option" ;; esac
case ${key} in /*) ;; *) die "the key path must be absolute" ;; esac

# The host owner's normal login, with the command read by the host's login shell.
host_ssh() {
	ssh -o BatchMode=yes -o ConnectTimeout=10 -- "${host_user}@${host}" "$@"
}

# A command on the host with Homebrew's tools on the path.
host_run() {
	host_ssh "export PATH=/opt/homebrew/bin:/usr/local/bin:\$PATH; $1"
}
