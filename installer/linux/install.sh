#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/install.sh
# Purpose:   Installs the agent from HyperI's signed package repo for this distro or its tarball, and on macOS as a LaunchDaemon
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash. Usage: curl -fsSLO <base>/install.sh && sudo sh install.sh
# `sudo sh install.sh --uninstall` removes the agent, its config and its state, however it was installed.
# Files that may hold the only copy of a record stay and are named. `--uninstall --purge` removes them too.
set -eu

os=linux
[ "$(uname -s)" = Darwin ] && os=macos
# HYPERI_AGENT_URL replaces the tarball base. A local folder there installs the packages in it
# without a signature check, as the package tests do. HYPERI_AGENT_REPO replaces the package repo base.
base="${HYPERI_AGENT_URL:-@DOWNLOADS@/${os}/latest}"
repo="${HYPERI_AGENT_REPO:-https://downloads.hyperi.io/hyperi-agent}"
# With a slash at its end, a removal would look for another entry than the one there.
while [ "${repo}" != "${repo%/}" ]; do repo="${repo%/}"; done
channel="@CHANNEL@"
suite="${channel}"
[ "${channel}" = release ] && suite=stable

die() {
	echo "install.sh: $1" >&2
	exit 1
}

get() {
	if command -v curl >/dev/null; then
		curl -fsSL --connect-timeout 30 --speed-limit 1 --speed-time 60 -o "$2" "$1"
	elif command -v wget >/dev/null; then
		wget -q -T 60 -O "$2" "$1"
	else
		die "needs curl or wget"
	fi
}

fetch() {
	case "${base}" in
	/*) cp "${base}/$1" "$2" ;;
	*) get "${base}/$1" "$2" ;;
	esac
}

# HyperI's packaging key (C08F3236AF2116E9AE2B9485A4930B5339C05336).
# It's carried here, not fetched, so a changed download host can't swap it with the tarball.
packaging_key="-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEadmNNxYJKwYBBAHaRw8BAQdAn6j5WTY7zsaTRyaGOSQQjNicX5GF7xRWwKPU
Gs+H4lu0JEh5cGVySSBQYWNrYWdlcyA8c2VjdXJpdHlAaHlwZXJpLmlvPoiQBBMW
CgA4FiEEwI8yNq8hFumuK5SFpJMLUznAUzYFAmnZjTcCGwMFCwkIBwIGFQoJCAsC
BBYCAwECHgECF4AACgkQpJMLUznAUzalZwD/WWKUrzDdqdtDt3Z91W5YwJGPmbEd
aDHtYb3pjtYMZngBANErSaD6ADrE9K9KEopf60qy1NIzDypaVMDP9D8HqNUMuDgE
admNNxIKKwYBBAGXVQEFAQEHQK/XvIxN08GWfYKr5CgK+0kn9ci7mJHa6B+A5wpF
6P5QAwEIB4h4BBgWCgAgFiEEwI8yNq8hFumuK5SFpJMLUznAUzYFAmnZjTcCGwwA
CgkQpJMLUznAUzZnlQD/TBQCV0OVjT3ySbkkaJYHXFHQKO/priUF0s63QT7+QvkA
/jvJxsaaNbEE6vO/dQ/BUa2tuwme+K5vVj2cNt+lOKoJuDMEawTOkRYJKwYBBAHa
Rw8BAQdAbpvBikIcnTTElTyCnG3WfThWQJYHaOTkFbfP/A+us3CI7wQYFgoAIBYh
BMCPMjavIRbpriuUhaSTC1M5wFM2BQJrBM6RAhsCAIEJEKSTC1M5wFM2diAEGRYK
AB0WIQTiobJTjdAmavp59nn8KqH3Q+qXtAUCawTOkQAKCRD8KqH3Q+qXtPh8AQDU
8HeWl4Cx6wXW2WqTXLeZbg2SVITwaqbXn9yipBArJAEA6np4Zyea6WQTRjy00LzH
ehK8JJRDfW/s//tSyjCyYQsjBQD+MgJP9gKKp3A4Z4gILdibq33sN+8kokkngRsm
8expBdcBAIDc3MyGGkyf885pZ6oWDyzzA8ReanF8Bn1Q8Orh/sEO
=i6r3
-----END PGP PUBLIC KEY BLOCK-----"

# Checks SHA384SUMS against its RSA signature by HyperI's update key, with the openssl $1.
verify_rsa() {
	fetch SHA384SUMS.sig "${work}/SHA384SUMS.sig"
	printf '%s' "${update_key}" | "$1" base64 -d -A -out "${work}/update-key.der"
	"$1" base64 -d -A -in "${work}/SHA384SUMS.sig" -out "${work}/SHA384SUMS.bin"
	"$1" dgst -sha384 -verify "${work}/update-key.der" -keyform DER -signature "${work}/SHA384SUMS.bin" "${work}/SHA384SUMS" >/dev/null 2>&1 ||
		die "SHA384SUMS has no good signature from HyperI's update key"
}

# Checks SHA384SUMS against its signature by HyperI's packaging key.
verify_gpg() {
	fetch SHA384SUMS.asc "${work}/SHA384SUMS.asc"
	# gpgv takes a binary keyring, so the armor comes off.
	printf '%s\n' "${packaging_key}" | sed -e '/^[-=]/d' | base64 -d >"${work}/packaging.gpg"
	env GNUPGHOME="${work}" gpgv --keyring "${work}/packaging.gpg" "${work}/SHA384SUMS.asc" "${work}/SHA384SUMS" 2>/dev/null ||
		die "SHA384SUMS has no good signature from HyperI's packaging key"
}

# Checks the tarball against the signed SHA384SUMS beside it, and stops the install on any failure.
verify_tarball() {
	command -v sha384sum >/dev/null || die "needs sha384sum to check the tarball"
	fetch SHA384SUMS "${work}/SHA384SUMS"
	# The packaging key is Ed25519, which GnuPG before 2.1 can't check, as on RHEL 7 and Amazon Linux 2.
	case "$(gpgv --version 2>/dev/null | sed -n '1s/.* //p')" in
	'' | 1.* | 2.0.*)
		command -v openssl >/dev/null || die "needs gpgv 2.1 or openssl to check the tarball's signature"
		verify_rsa openssl
		;;
	*) verify_gpg ;;
	esac
	sum=$(grep " hyperi-agent-linux-${arch}.tar.gz\$" "${work}/SHA384SUMS" | cut -d' ' -f1)
	[ -n "${sum}" ] || die "SHA384SUMS doesn't list hyperi-agent-linux-${arch}.tar.gz"
	echo "${sum}  ${work}/hyperi-agent.tar.gz" | sha384sum -c - >/dev/null 2>&1 ||
		die "the tarball doesn't match its signed checksum"
}

# Unpacks the tarball as root's own files. With the owners stored in it, a local user holding one of
# those uids could change what runs next.
unpack() {
	tar -xzof "${work}/hyperi-agent.tar.gz" -C "${work}"
}

# Copies program $1 to $2 whole or not at all, so a full disk leaves the old one working.
put_program() {
	install -m 0755 "$1" "$2.new" || {
		rm -f "$2.new"
		die "couldn't write $2"
	}
	mv -f "$2.new" "$2"
}

# Copies the licence files in the tarball to folder $1. The program is in place by then, so a folder
# that can't be written is told and the install goes on.
put_licences() {
	install -d -m 0755 "$1" || true
	for file in LICENSE THIRD-PARTY-NOTICES; do
		[ -f "${work}/${file}" ] || continue
		install -m 0644 "${work}/${file}" "$1/${file}" || echo "install.sh: couldn't write $1/${file}" >&2
	done
}

# Removes the licence files in folder $1, and the folder. One that stays is told and the removal goes on.
remove_licences() {
	rm -f "$1/LICENSE" "$1/THIRD-PARTY-NOTICES" || echo "install.sh: couldn't remove the licence files in $1" >&2
	rmdir "$1" 2>/dev/null || true
}

licences=/usr/share/doc/hyperi-agent

tarball() {
	fetch "hyperi-agent-linux-${arch}.tar.gz" "${work}/hyperi-agent.tar.gz"
	${local_pkgs} || verify_tarball
	unpack
	kind=install
	[ -e /usr/bin/hyperi-agent ] && kind=upgrade
	sh "${work}/preinstall.sh" "${kind}"
	put_program "${work}/hyperi-agent" /usr/bin/hyperi-agent
	put_licences "${licences}"
	mkdir -p /etc/hyperi-agent
	if [ ! -d /run/systemd/system ] && command -v openrc-run >/dev/null; then
		install -m 0755 "${work}/hyperi-agent.openrc" /etc/init.d/hyperi-agent
	elif command -v systemctl >/dev/null; then
		# Ubuntu 18.04 has its units in /lib and not this folder.
		install -D -m 0644 "${work}/hyperi-agent.service" /usr/lib/systemd/system/hyperi-agent.service
	fi
	sh "${work}/postinstall.sh" "${kind}"
}

# The files in folder $1 that may hold the only copy of a record: the disk queue, what a receiver
# turned down and a file sink's output. Those are *.q and names like $2, *.ndjson* by default.
records() {
	[ ! -d "$1" ] || find "$1" -type f -size +0c \( -name '*.q' -o -name "${2:-*.ndjson*}" \)
}

# Removes folder $1. Files that may hold the only copy of a record stay, for root alone, unless
# `--purge` was given. $2 is as for `records`.
remove_folder() {
	kept=""
	${purge} || kept=$(records "$@")
	if [ -z "${kept}" ]; then
		rm -rf "$1" 2>/dev/null || echo "install.sh: couldn't remove $1, which may be a mount" >&2
		return
	fi
	find "$1" ! -type d \( ! -type f -o -size 0 -o ! \( -name '*.q' -o -name "${2:-*.ndjson*}" \) \) -exec rm -f {} +
	find "$1" -depth -type d -exec rmdir {} + 2>/dev/null || true
	chown -hR 0:0 "$1"
	chmod 0700 "$1"
	echo "These may hold records that weren't sent, so they stay. --uninstall --purge removes them:"
	echo "${kept}"
}

# Names a folder outside $2, and on Linux the other two, that the config $1 moved the state to, as that is the site's own.
name_moved_state() {
	# As YAML, or as the JSON that the Ansible role writes.
	moved=$(sed -n -e "s/^state_dir: *[\"']\{0,1\}\([^\"'#]*[^\"'# ]\).*/\1/p" \
		-e 's/^  "state_dir": *"\([^"]*\)".*/\1/p' "$1" 2>/dev/null || true)
	case "${moved}" in
	'' | "$2" | "$2"/* | /etc/hyperi-agent | /etc/hyperi-agent/* | /var/log/hyperi-agent | /var/log/hyperi-agent/*) ;;
	*) echo "The config's state_dir, ${moved}, stays." ;;
	esac
}

# Removes the user and group postinstall.sh made. The comment is the one it gives, so a user the site made stays.
remove_user() {
	[ "$(getent passwd hyperi-agent | cut -d: -f5)" = "HyperI Agent" ] || return 0
	if command -v userdel >/dev/null; then userdel hyperi-agent; else deluser hyperi-agent; fi ||
		echo "install.sh: couldn't remove the user hyperi-agent" >&2
	getent group hyperi-agent >/dev/null || return 0
	if command -v groupdel >/dev/null; then groupdel hyperi-agent; else delgroup hyperi-agent; fi ||
		echo "install.sh: couldn't remove the group hyperi-agent" >&2
}

# Removes the repo entry, its key and what was downloaded from it. A key another entry uses stays.
remove_repo() {
	rm -f /etc/apt/sources.list.d/hyperi-agent.list /etc/yum.repos.d/hyperi-agent.repo /etc/zypp/repos.d/hyperi-agent.repo
	# apt names a repo's lists by its URL.
	lists=$(printf %s "${repo#*://}" | tr / _)
	rm -rf "/var/lib/apt/lists/${lists}_apt_"* /var/cache/dnf/hyperi-agent* /var/lib/dnf/repos/hyperi-agent* \
		/var/cache/libdnf5/hyperi-agent* /var/cache/zypp/*/hyperi-agent
	rm -f /var/cache/apt/archives/hyperi-agent_*.deb
	grep -rqs RPM-GPG-KEY-hyperi-agent /etc/yum.repos.d /etc/zypp/repos.d || rm -f /etc/pki/rpm-gpg/RPM-GPG-KEY-hyperi-agent
	# SUSE has no such folder until an install makes it.
	rmdir /etc/pki/rpm-gpg 2>/dev/null || true
	if [ -f /etc/apk/repositories ]; then
		sed -i "\\|^${repo}/apk/|d" /etc/apk/repositories
		# apk names a repo's index by the hash of its URL.
		index=$(printf %s "${repo}/apk/${channel}/$(uname -m)/APKINDEX.tar.gz" | sha1sum | cut -c1-8)
		rm -f "/var/cache/apk/APKINDEX.${index}.tar.gz"
	fi
	# apk can't read the repo of a mirror's entry without the key.
	grep -qs "/apk/${channel}\$" /etc/apk/repositories || rm -f /etc/apk/keys/hyperi-agent.rsa.pub
	! grep -rqs -e hyperi-packages.asc -e downloads.hyperi.io -e RPM-GPG-KEY-hyperi-agent /etc/apt/sources.list /etc/apt/sources.list.d \
		/etc/yum.repos.d /etc/zypp/repos.d || return 0
	rm -f /etc/apt/keyrings/hyperi-packages.asc
	if command -v rpm >/dev/null; then
		rpm -qa 'gpg-pubkey-*39c05336-*' | while read -r one; do rpm -e "${one}" || true; done
	fi
}

# A stop that failed leaves the agent writing to its folders.
stopped() {
	if [ -d /run/systemd/system ]; then
		! systemctl is-active --quiet hyperi-agent || die "${still}"
		return
	fi
	# One in a container isn't this host's, and a dead one that wasn't reaped has no program.
	for pid in $(pidof hyperi-agent 2>/dev/null); do
		[ ! -e "/proc/${pid}/exe" ] || [ "$(readlink "/proc/${pid}/ns/mnt")" != "$(readlink /proc/self/ns/mnt)" ] || die "${still}"
	done
}
still="hyperi-agent still runs, so its config and state are as they were"

# Removes the package, where a package manager put the agent here, and otherwise the tarball's files.
# A Fedora host can have dpkg as a tool too, so each is asked. Nothing else goes until this has.
remove_program() {
	refused="the package manager couldn't remove hyperi-agent, so its config and state are as they were"
	if dpkg -s hyperi-agent >/dev/null 2>&1; then
		dpkg --remove hyperi-agent || die "${refused}"
		stopped
		# A purge takes the folders whole, so dpkg keeps the package's name unless each was read and has no records.
		if ${purge} || { left=$(records /etc/hyperi-agent && records /var/lib/hyperi-agent && records /var/log/hyperi-agent '*') && [ -z "${left}" ]; }; then
			dpkg --purge hyperi-agent || die "${refused}"
		fi
	elif rpm -q hyperi-agent >/dev/null 2>&1; then
		rpm -e hyperi-agent || die "${refused}"
	elif apk info -e hyperi-agent >/dev/null 2>&1; then
		apk del -q hyperi-agent || die "${refused}"
	elif [ -e /usr/bin/hyperi-agent ] || [ -e /usr/lib/systemd/system/hyperi-agent.service ] || [ -e /etc/init.d/hyperi-agent ]; then
		remove_tarball
	fi
	# systemctl leaves it for a unit the site masked, and doesn't run in an image build.
	rm -f /etc/systemd/system/multi-user.target.wants/hyperi-agent.service
	rmdir /usr/share/licenses/hyperi-agent 2>/dev/null || true
}

# Removes the files of a tarball install, as preremove.sh and the package manager do a package's.
remove_tarball() {
	if [ -d /run/systemd/system ]; then
		systemctl stop hyperi-agent.service || true
		systemctl disable hyperi-agent.service || true
	elif command -v rc-update >/dev/null; then
		rc-service hyperi-agent stop || true
		rc-update del hyperi-agent default || true
	fi
	remove_licences "${licences}"
	rm -f /usr/lib/systemd/system/hyperi-agent.service.d/old-systemd.conf
	rmdir /usr/lib/systemd/system/hyperi-agent.service.d 2>/dev/null || true
	rm -f /usr/bin/hyperi-agent /usr/lib/systemd/system/hyperi-agent.service /etc/init.d/hyperi-agent
	if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
}

linux_uninstall() {
	command -v find >/dev/null || die "needs find to uninstall"
	name_moved_state /etc/hyperi-agent/agent.yaml /var/lib/hyperi-agent
	for folder in /etc/hyperi-agent /var/lib/hyperi-agent /var/log/hyperi-agent; do
		[ ! -L "${folder}" ] || echo "${folder} is a link, so what it leads to stays: $(readlink "${folder}")"
	done
	remove_program
	stopped
	remove_repo
	remove_folder /etc/hyperi-agent
	remove_folder /var/lib/hyperi-agent
	# The agent's own log is in the journal or the syslog, so all that is here is a file sink's.
	remove_folder /var/log/hyperi-agent '*'
	remove_user
	echo "hyperi-agent is removed."
}

# The apk repo's signing key, carried for the same reason.
apk_key="-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA0+f0KfXJbAFX2YAEbTbc
WHQG2auS9WAAmwA/9/cu1RiDKh8hfNUqanunGQvEQAhacHjxOvEN46RO3MVmKWqL
JaxmxuBbpqIi99vUBzxqXXytlvvpxY93efkvVL+URzI+yP5gkGFe8+ecJthmdBbF
RwUAIZXTE3PWk9wF2ZlVLY1ogebpnbHJJrinoUpnS3ygciUBllLE5PWApH8Vy2y7
Vgfwcf4HhJiF0WvHo6jlC2LQBwnVTfbfalBCZx6pBn6IUOpkLA4d68zXFGdZCIgh
Pozbp+OrGg9TxxI6GwxKXpFBawKyaaSTUqvHLQckRKMqGtDC4BhWzMmwhEL4rRr5
XKQzVLv+wDhxTidJMPa9XlvTnlRc7OuGfXUn9RgutSYPPVzn4EgljqLfdo8gAGPi
lUlH0LjPfyNos6o2hxNsnUnahGPq2o1CTuTILxTp8c8FnIMrcLBps0Oj5HhVLg4E
PjA+ndEqCAWsD7rtEcLhrDxSslh3YugiWdk4VYidrqkJUGfADRJ62mKg3VvLwFvu
FrABtZ++dEbkYTj26n92LzYab2zeEeeKv3vANymfrDclGZJQ+PazYLk1k3Z/e7/y
JisA/DlOd1Fes8No/kCfz2jKhzOpnnSIuf7RtcmNAFz09y+MeE2ju8dWoH8OwWEg
i/hArmqdBcqBN1hzLDBLvPcCAwEAAQ==
-----END PUBLIC KEY-----"

# Writes the repo key $1, one of those carried here, to $2.
repo_key() {
	printf '%s\n' "$1" >"${work}/repo.key"
	# apt reads the key as its own user, and `cp` would keep the mode of a key already there.
	install -m 0644 "${work}/repo.key" "$2"
}

# HyperI's update key (installer/update-key.txt) as a DER public key, base64 encoded.
# It's carried here, not fetched, so a changed download host can't swap it with the tarball.
update_key=MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAo3NlI7vxhYq1r7vtNgrYNRgBmCZ303Sjgy4QCLrn8Yv0iWmnshhTJ+ijRWZigyD1cTwzbCTPi+zeAQeL4XynbmsK4ZVCjxN8tmkOYL9QBGAceUpi2tq5c/AdfPb2xezdYO7t5aXH9EQ9ZOg0+On/oPib2dIXIi/06IIz/zn9Wk35wAkrE2/WgLmRjKn4qDq0K7AdqZXDKhGGynNcV8KLTm0NysUw6xZfTpkr4rsJvY6tI6yYVES2/gUaVnDCpmlqsEBP3WBD2REhO92RgTaGzFQrmHDc0ch2BRjLUMtDkY87+HORCe06Yy9jATpNsqBs3nD+4Z/H3qzLqy+j/T+l1hmghlfVm2I73D4PsLNhyW/FEY6/zKosdSudd/FmxNZJiNJWD7EjnFoJaEFkiZd1WB1XA7xa0fIoXYyV3SeKzuXtojAxFpQs5YbBxevpXqQn3cOMl8EdOBPFVLDWn/gWt4VeuuFhYrALgb2jAd1F1CmhrfGUieJnYzPjqg2W6GDMOt2Ju10bXjaVeNpfds1lPixBI0ZKfPYqk3oD30SLx7i/iVf/B6deB1fvuTM4oT/ijHHQfhagJp2ab3LYA89afdwkp21Z4JIAzGmJah8kTDiFTIRRA86Xc3JHUB7BmG6Wm815wu2b/0KklVl2Hyql5Wn/dCmtyhd+ZYJ0fIkqomECAwEAAQ==

# Checks SHA384SUMS against its RSA signature, then the tarball against its line in it, and stops
# the install on any failure. /usr/bin/openssl is the system's LibreSSL, which SIP keeps unchanged.
verify_macos() {
	fetch SHA384SUMS "${work}/SHA384SUMS"
	verify_rsa /usr/bin/openssl
	sum=$(grep " ${name}\$" "${work}/SHA384SUMS" | cut -d' ' -f1)
	[ -n "${sum}" ] || die "SHA384SUMS doesn't list ${name}"
	[ "$(shasum -a 384 "${work}/hyperi-agent.tar.gz" | cut -d' ' -f1)" = "${sum}" ] ||
		die "the tarball doesn't match its signed checksum"
}

label=io.hyperi.agent
plist="/Library/LaunchDaemons/${label}.plist"
support="/Library/Application Support/HyperI/Agent"
# Only root can write here. Homebrew on an Intel Mac gives /usr/local/bin to a user, who could then
# replace what launchd runs as root, so that folder has only a link for the command line.
program="${support}/bin/hyperi-agent"
command_link=/usr/local/bin/hyperi-agent
managed="/Library/Managed Preferences/${label}.plist"
logs=/Library/Logs/HyperI
# There from before an install stops the service until it's started again, so a run after one that was
# cut off doesn't take the stop for the site's own.
installing="${support}/.installing"

# True while the service is running.
service_running() {
	if [ "${os}" = macos ]; then
		launchctl print "system/${label}" 2>/dev/null | awk '$1 == "pid" { found = 1 } END { exit !found }'
	elif [ -d /run/systemd/system ]; then
		systemctl is-active --quiet hyperi-agent
	elif command -v rc-service >/dev/null; then
		rc-service hyperi-agent status >/dev/null 2>&1 || return 1
		# The supervisor counts as started while the agent it starts again and again is down.
		! command -v pidof >/dev/null || pidof hyperi-agent >/dev/null
	else
		pidof hyperi-agent >/dev/null 2>&1
	fi
}

# True when the service runs now and 3 s later, which one that stops as it starts does not.
service_stays() {
	service_running && sleep 3 && service_running
}

# The agent's log lines since the install began. None under OpenRC, as each syslog daemon has its own file.
agent_log() {
	if [ "${os}" = macos ]; then
		# A log rotated since is smaller than it was.
		[ "$(wc -c 2>/dev/null <"${logs}/agent.log" || echo 0)" -ge "${logged}" ] || logged=0
		tail -c "+$((logged + 1))" "${logs}/agent.log" 2>/dev/null || true
	elif [ -d /run/systemd/system ]; then
		journalctl -u hyperi-agent --since "${began}" --output=cat --no-pager --quiet 2>/dev/null || true
	fi
}

# Whether the agent has delivered since it last started: yes, no, or quiet for a log with no start in
# it. At log level warn it logs neither.
delivered() {
	case "$(agent_log | grep -e 'agent starting' -e 'the first records since the start are delivered' | tail -n 1)" in
	*'are delivered'*) echo yes ;;
	'') echo quiet ;;
	*) echo no ;;
	esac
}

# Whether the site keeps launchd from starting the service. One that runs goes on until it's stopped.
macos_disabled() {
	# Older macOS says true where a newer one says disabled.
	launchctl print-disabled system | grep -Eq "\"${label}\" => (true|disabled)"
}

# Whether the service should be up once the install ends: not in an image build, which has no init,
# and not where the site has stopped or masked it. One that fails to start isn't stopped.
should_run() {
	if [ "${os}" = macos ]; then
		! macos_disabled || return 1
		[ ! -e "${plist}" ] || [ -e "${installing}" ] || launchctl print "system/${label}" >/dev/null 2>&1
	elif [ -d /run/systemd/system ]; then
		[ "$(systemctl is-enabled hyperi-agent 2>/dev/null)" != masked ] || return 1
		[ ! -e /usr/bin/hyperi-agent ] || [ "$(systemctl is-active hyperi-agent)" != inactive ]
	elif [ -d /run/openrc ]; then
		[ ! -e /usr/bin/hyperi-agent ] || rc-service hyperi-agent status >/dev/null 2>&1
	else
		return 1
	fi
}

# Ends the install with what's left to do, and fails when a service that should be up is down. A
# config or a macOS profile has started it. $1 is the version line, $2 the config path and $3 where to look.
finish() {
	if [ ! -f "$2" ] && { [ "${os}" = linux ] || [ ! -f "${managed}" ]; }; then
		if [ "${os}" = macos ]; then
			echo "$1 is installed. Put the config at $2, and launchd starts the agent once it's there."
		else
			echo "$1 is installed. Put the config at $2, then start the hyperi-agent service."
		fi
		return
	fi
	n=0
	until service_running || [ "${n}" -ge 10 ]; do
		n=$((n + 1))
		sleep 1
	done
	n=0 up=true
	while ${up} && [ "${n}" -lt 20 ]; do
		n=$((n + 1))
		service_stays || up=false
		case "$(delivered)" in
		yes) break ;;
		# launchd counts the agent as running before it logs a start.
		quiet) if [ "${os}" = linux ] || [ "${n}" -ge 10 ]; then break; fi ;;
		*) ;;
		esac
	done
	if ! ${up}; then
		echo "$1 is installed, but the service isn't running. Look in $3."
		! ${expected} || exit 1
		return
	fi
	case "$(delivered)" in
	yes) echo "$1 is installed and running, and its first records are delivered." ;;
	no)
		echo "$1 is installed and running, but it delivered nothing in a minute. Look in $3."
		agent_log | grep -e WARN -e ERROR | tail -n 1
		;;
	*) echo "$1 is installed and running." ;;
	esac
}

# Unloads the daemon and waits until launchd lets it go, as a bootstrap before then fails. bootout
# fails for a daemon that is not loaded and for one still stopping, so only the label's absence counts.
macos_stop() {
	launchctl bootout "system/${label}" 2>/dev/null || true
	n=0
	while launchctl print "system/${label}" >/dev/null 2>&1; do
		n=$((n + 1))
		[ "${n}" -le 30 ] || die "launchd still holds ${label} after 30 s"
		sleep 1
	done
}

# Removes the agent's own log. Other HyperI products log here too, so a file sink's output is named and stays.
remove_macos_logs() {
	for file in "${logs}"/agent.log* "${logs}/agent-launchd.log"; do
		case "${file}" in *.ndjson*) ;; *) rm -f "${file}" ;; esac
	done
	kept=$(records "${logs}")
	[ -z "${kept}" ] || printf 'These may hold records, so they stay:\n%s\n' "${kept}"
}

macos() {
	if [ "${action}" = uninstall ]; then
		for folder in "${support}" "${support%/*}"; do
			[ ! -L "${folder}" ] || die "${folder} is a link, and an uninstall would delete what it leads to"
		done
		macos_stop
		rm -f "${plist}" "${program}" "${command_link}"
		# Through a link, it would delete what the link leads to.
		[ -L "${logs}" ] || remove_macos_logs
		name_moved_state "${support}/agent.yaml" "${support}"
		remove_folder "${support}"
		rmdir "${support%/*}" 2>/dev/null || true
		rmdir "${logs}" 2>/dev/null || true
		echo "hyperi-agent is removed."
		return
	fi
	# Asks the hardware, as Rosetta reports an Intel shell on Apple silicon.
	[ "$(sysctl -in hw.optional.arm64)" = 1 ] || die "hyperi-agent runs on Apple silicon Macs only"
	name="hyperi-agent-macos-aarch64.tar.gz"
	fetch "${name}" "${work}/hyperi-agent.tar.gz"
	${local_pkgs} || verify_macos
	unpack
	kind=install
	if [ -e "${program}" ]; then kind=upgrade; fi
	sh "${work}/preinstall.sh" "${kind}"
	mkdir -p /usr/local/bin
	[ ! -L "${logs}" ] || die "${logs} is a link, and an uninstall would delete what it leads to"
	install -d -o root -g wheel -m 0755 "${support%/*}" "${support}" "${program%/*}" "${logs}"
	put_program "${work}/hyperi-agent" "${program}"
	put_licences "${support}/doc"
	if ${expected}; then : >"${installing}"; else rm -f "${installing}"; fi
	ran=false
	! service_running || ran=true
	macos_stop
	ln -sfn "${program}" "${command_link}" || echo "install.sh: no link at ${command_link}, so run ${program}" >&2
	install -o root -g wheel -m 0644 "${work}/${label}.plist" "${plist}"
	if ! ${expected}; then
		why="was stopped, so it stays stopped"
		! macos_disabled || why="is disabled, so it isn't started"
		! ${ran} || why="ran though it's disabled, and nothing starts it again"
		echo "$("${program}" --version) is installed. Its service ${why}."
		return
	fi
	logged=$(wc -c 2>/dev/null <"${logs}/agent.log" || echo 0)
	launchctl bootstrap system "${plist}"
	rm -f "${installing}"
	finish "$("${program}" --version)" "${support}/agent.yaml" "${logs}/agent.log"
}

# The rpm signatures are Ed25519, which rpm before 4.16 can't verify (EL8, SLES 15).
rpm_verifies() {
	v=$(env LC_ALL=C rpm --version | sed -n 's/^RPM version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
	[ -n "${v}" ] || return 1
	# shellcheck disable=SC2086 # split into major and minor
	set -- ${v}
	[ "$1" -gt 4 ] || { [ "$1" -eq 4 ] && [ "$2" -ge 16 ]; }
}

main() {
# The files installed are for every user to read, whatever the caller's umask.
umask 022
action=install
purge=false
case "$*" in
'') ;;
--uninstall) action=uninstall ;;
'--uninstall --purge') action=uninstall purge=true ;;
*) die "usage: install.sh [--uninstall [--purge]]" ;;
esac

[ "$(id -u)" -eq 0 ] || die "run it as root"
# sudo can leave the caller's home here, and curl would read the caller's .curlrc as root.
HOME=~root
export HOME
local_pkgs=false
case "${base}" in /*) local_pkgs=true ;; esac
work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
began=$(date '+%Y-%m-%d %H:%M:%S')
expected=false
if should_run; then expected=true; fi

if [ "${os}" = macos ]; then
	macos
	exit 0
fi
if [ "${action}" = uninstall ]; then
	linux_uninstall
	exit 0
fi

case "$(uname -m)" in
x86_64 | amd64) deb_arch=amd64 arch=x86_64 ;;
aarch64 | arm64) deb_arch=arm64 arch=aarch64 ;;
*) die "no build for $(uname -m)" ;;
esac

distro=""
if [ -r /etc/os-release ]; then
	# shellcheck disable=SC1091
	distro=$(. /etc/os-release && echo "${ID:-} ${ID_LIKE:-}")
fi

case " ${distro} " in
*" debian "* | *" ubuntu "*)
	if ${local_pkgs}; then
		dpkg -i "${base}/hyperi-agent_${deb_arch}.deb"
	else
		install -d -m 0755 /etc/apt/keyrings
		repo_key "${packaging_key}" /etc/apt/keyrings/hyperi-packages.asc
		echo "deb [signed-by=/etc/apt/keyrings/hyperi-packages.asc] ${repo}/apt ${suite} main" >/etc/apt/sources.list.d/hyperi-agent.list
		apt-get update -qq
		# Ubuntu's needrestart would restart services that aren't ours.
		DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y -qq hyperi-agent
	fi
	;;
*" rhel "* | *" fedora "* | *" centos "* | *" suse "*)
	if ${local_pkgs}; then
		rpm -U --replacepkgs "${base}/hyperi-agent.${arch}.rpm"
	elif ! rpm_verifies; then
		echo "install.sh: this rpm can't verify the repo's signatures, so the tarball goes in instead" >&2
		tarball
	else
		mkdir -p /etc/pki/rpm-gpg
		rpm_key=/etc/pki/rpm-gpg/RPM-GPG-KEY-hyperi-agent
		repo_key "${packaging_key}" "${rpm_key}"
		rpm --import "${rpm_key}"
		# $basearch is the package manager's, not the shell's.
		# shellcheck disable=SC2016
		entry=$(printf '[hyperi-agent]\nname=hyperi-agent\nbaseurl=%s/rpm/%s/$basearch\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://%s\n' "${repo}" "${channel}" "${rpm_key}")
		if command -v zypper >/dev/null; then
			printf '%s\ntype=rpm-md\nautorefresh=1\n' "${entry}" >/etc/zypp/repos.d/hyperi-agent.repo
			zypper --non-interactive --quiet install hyperi-agent
		else
			printf '%s\n' "${entry}" >/etc/yum.repos.d/hyperi-agent.repo
			if command -v dnf >/dev/null; then
				dnf install -y -q hyperi-agent
			else
				yum install -y -q hyperi-agent
			fi
		fi
	fi
	;;
*" alpine "*)
	if ${local_pkgs}; then
		apk add --allow-untrusted "${base}/hyperi-agent_${arch}.apk"
	else
		repo_key "${apk_key}" /etc/apk/keys/hyperi-agent.rsa.pub
		if ! grep -qxF "${repo}/apk/${channel}" /etc/apk/repositories; then
			# A last line with no newline would run into this one.
			if [ -n "$(tail -c 1 /etc/apk/repositories)" ]; then echo >>/etc/apk/repositories; fi
			echo "${repo}/apk/${channel}" >>/etc/apk/repositories
		fi
		apk add -q --update-cache hyperi-agent
	fi
	;;
*) tarball ;;
esac
if [ -d /run/systemd/system ]; then
	where="journalctl -u hyperi-agent"
else
	where="the syslog"
fi
# A container that can't give the program its capability can't run it either, as in an image build.
version=$(/usr/bin/hyperi-agent --version) || version=hyperi-agent
finish "${version}" /etc/hyperi-agent/agent.yaml "${where}"
}

# Called last, so a download cut short runs nothing.
main "$@"
