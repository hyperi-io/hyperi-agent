#!/bin/sh
# Project:   hyperi-agent
# File:      tests/macos-lab/setup.sh
# Purpose:   One-time setup of a disposable test Mac for helper.sh: the helper, a sudoers drop-in and a forced-command ssh key
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Run as root from the ssh user's login: sudo sh setup.sh --i-understand-this-grants-root '<ssh-ed25519 public key line>'
# `sudo sh setup.sh --remove` undoes all three. Rerunning replaces the key and leaves one lab key line.
# Never run it on a Mac you work from: the holder of the private key gets root there.
set -eu

PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077

helper=/usr/local/libexec/hyperi-agent-lab
sudoers=/etc/sudoers.d/hyperi-agent-lab
# Every key line this script writes carries this text, which is how a rerun and --remove find it.
mark="sudo -n ${helper} "

die() {
	echo "setup.sh: $1" >&2
	exit 1
}

# A directory only root can change, since whoever can swap the helper or a directory above it runs code as root.
root_dir() {
	{ [ -d "$1" ] && [ ! -L "$1" ]; } || die "$1 isn't a plain directory"
	[ "$(stat -f %Su "$1")" = root ] || die "$1 isn't owned by root"
	case $(stat -f %Sp "$1") in d????w* | d???????w*) die "$1 is writable by group or others" ;; esac
}

mode=install
ack=no
key=
for a in "$@"; do
	case ${a} in
	--remove) mode=remove ;;
	--i-understand-this-grants-root) ack=yes ;;
	-*) die "usage: setup.sh --i-understand-this-grants-root '<public key>' | --remove" ;;
	*)
		[ -z "${key}" ] || die "give the public key as one quoted argument"
		key=${a}
		;;
	esac
done

[ "$(uname -s)" = Darwin ] || die "macOS only"
[ "$(id -u)" -eq 0 ] || die "run it through sudo"
user=${SUDO_USER:-}
case ${user} in '' | root | -* | .* | *[!A-Za-z0-9._-]*) die "run it through sudo from the ssh user's login" ;; esac
home="/Users/${user}"
[ -d "${home}" ] || die "${home} doesn't exist"
group=$(id -gn "${user}")
auth="${home}/.ssh/authorized_keys"

# Drops this script's key lines from authorized_keys, in place so the owner and mode stay.
drop_key_lines() {
	[ -f "${auth}" ] || return 0
	kept=$(mktemp "${TMPDIR:-/tmp}/hyperi-lab.XXXXXX")
	# 1 says no line is left. Anything above is a failed read, which must not empty the file.
	grep -vF "${mark}" "${auth}" >"${kept}" || [ "$?" -eq 1 ] || die "couldn't read ${auth}"
	cat "${kept}" >"${auth}"
	rm -f "${kept}"
}

if [ "${mode}" = remove ]; then
	rm -f "${sudoers}" "${helper}"
	[ ! -L "${auth}" ] || die "root access is removed. ${auth} is a symlink, so take the lab key line out of it by hand"
	drop_key_lines
	echo "removed the lab key line, ${sudoers} and ${helper}. ${home}/hyperi-agent-lab stays."
	exit 0
fi

[ ! -L "${auth}" ] || die "${auth} is a symlink"
[ "${ack}" = yes ] || die "this gives whoever holds the matching private key root on this Mac. Rerun with --i-understand-this-grants-root, and never on a Mac you work from."
[ -n "${key}" ] || die "give the public key as one quoted argument"
[ "$(printf '%s\n' "${key}" | wc -l | tr -d ' ')" -eq 1 ] || die "the public key must be one line"
printf '%s\n' "${key}" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9@._-]+)?$' || die "the public key must be an ssh-ed25519 line"
here=$(cd "$(dirname "$0")" && pwd)
[ -f "${here}/helper.sh" ] || die "${here}/helper.sh is missing"
grep -Eq '^[#@]includedir +(/private)?/etc/sudoers\.d' /etc/sudoers || die "/etc/sudoers doesn't include /etc/sudoers.d"

root_dir /usr
root_dir /usr/local
[ -d /usr/local/libexec ] || install -d -o root -g wheel -m 0755 /usr/local/libexec
root_dir /usr/local/libexec
install -o root -g wheel -m 0755 "${here}/helper.sh" "${helper}"

draft=$(mktemp "${TMPDIR:-/tmp}/hyperi-lab.XXXXXX")
trap 'rm -f "${draft}"' EXIT
printf '%s ALL=%s NOPASSWD: %s\n' "${user}" '(root)' "${helper}" >"${draft}"
visudo -cf "${draft}" >/dev/null || die "visudo rejects the drop-in"
install -o root -g wheel -m 0440 "${draft}" "${sudoers}"

[ -d "${home}/.ssh" ] || install -d -o "${user}" -g "${group}" -m 0700 "${home}/.ssh"
[ -e "${auth}" ] || install -o "${user}" -g "${group}" -m 0600 /dev/null "${auth}"
drop_key_lines
# The forced command gets the client's command in $SSH_ORIGINAL_COMMAND, so it's left for the login shell to expand.
# shellcheck disable=SC2016
printf 'restrict,command="sudo -n %s \\"$SSH_ORIGINAL_COMMAND\\"",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty %s\n' "${helper}" "${key}" >>"${auth}"
[ -d "${home}/hyperi-agent-lab" ] || install -d -o "${user}" -g "${group}" -m 0700 "${home}/hyperi-agent-lab"

echo "installed ${helper}, ${sudoers} and the lab key line in ${auth}. Remote Login must be on."
