#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/install.sh
# Purpose:   Installs the agent from HyperI's signed package repo for this distro, or its tarball where none fits
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash. Usage: curl -fsSL <base>/install.sh | sudo sh
# HYPERI_AGENT_URL replaces the tarball base. A local folder there installs the packages in it
# without a signature check, as the package tests do. HYPERI_AGENT_REPO replaces the package repo base.
set -eu

base="${HYPERI_AGENT_URL:-@BASE_URL@}"
repo="${HYPERI_AGENT_REPO:-https://downloads.hyperi.io/hyperi-agent}"
channel="@CHANNEL@"
keys=https://downloads.hyperi.io/keys
suite="${channel}"
[ "${channel}" = release ] && suite=stable

die() {
	echo "install.sh: $1" >&2
	exit 1
}

get() {
	if command -v curl >/dev/null; then
		curl -fsSL -o "$2" "$1"
	elif command -v wget >/dev/null; then
		wget -q -O "$2" "$1"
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

# HyperI's packaging key (C08F3236AF2116E9AE2B9485A4930B5339C05336), dearmored and base64 encoded.
# It's carried here, not fetched, so a changed download host can't swap it with the tarball.
packaging_key="
mDMEadmNNxYJKwYBBAHaRw8BAQdAn6j5WTY7zsaTRyaGOSQQjNicX5GF7xRWwKPUGs+H4lu0JEh5cGVySSBQYWNrYWdlcyA8c2Vj
dXJpdHlAaHlwZXJpLmlvPoiQBBMWCgA4FiEEwI8yNq8hFumuK5SFpJMLUznAUzYFAmnZjTcCGwMFCwkIBwIGFQoJCAsCBBYCAwEC
HgECF4AACgkQpJMLUznAUzalZwD/WWKUrzDdqdtDt3Z91W5YwJGPmbEdaDHtYb3pjtYMZngBANErSaD6ADrE9K9KEopf60qy1NIz
DypaVMDP9D8HqNUMuDgEadmNNxIKKwYBBAGXVQEFAQEHQK/XvIxN08GWfYKr5CgK+0kn9ci7mJHa6B+A5wpF6P5QAwEIB4h4BBgW
CgAgFiEEwI8yNq8hFumuK5SFpJMLUznAUzYFAmnZjTcCGwwACgkQpJMLUznAUzZnlQD/TBQCV0OVjT3ySbkkaJYHXFHQKO/priUF
0s63QT7+QvkA/jvJxsaaNbEE6vO/dQ/BUa2tuwme+K5vVj2cNt+lOKoJuDMEawTOkRYJKwYBBAHaRw8BAQdAbpvBikIcnTTElTyC
nG3WfThWQJYHaOTkFbfP/A+us3CI7wQYFgoAIBYhBMCPMjavIRbpriuUhaSTC1M5wFM2BQJrBM6RAhsCAIEJEKSTC1M5wFM2diAE
GRYKAB0WIQTiobJTjdAmavp59nn8KqH3Q+qXtAUCawTOkQAKCRD8KqH3Q+qXtPh8AQDU8HeWl4Cx6wXW2WqTXLeZbg2SVITwaqbX
n9yipBArJAEA6np4Zyea6WQTRjy00LzHehK8JJRDfW/s//tSyjCyYQsjBQD+MgJP9gKKp3A4Z4gILdibq33sN+8kokkngRsm8exp
BdcBAIDc3MyGGkyf885pZ6oWDyzzA8ReanF8Bn1Q8Orh/sEO
"

# Checks the tarball against the signed SHA256SUMS beside it, and stops the install on any failure.
verify_tarball() {
	command -v gpgv >/dev/null || die "needs gpgv to check the tarball's signature"
	command -v sha256sum >/dev/null || die "needs sha256sum to check the tarball"
	fetch SHA256SUMS "${work}/SHA256SUMS"
	fetch SHA256SUMS.asc "${work}/SHA256SUMS.asc"
	printf '%s' "${packaging_key}" | base64 -d >"${work}/packaging.gpg"
	env GNUPGHOME="${work}" gpgv --keyring "${work}/packaging.gpg" "${work}/SHA256SUMS.asc" "${work}/SHA256SUMS" 2>/dev/null ||
		die "SHA256SUMS has no good signature from HyperI's packaging key"
	sum=$(grep " hyperi-agent-linux-${arch}.tar.gz\$" "${work}/SHA256SUMS" | cut -d' ' -f1)
	[ -n "${sum}" ] || die "SHA256SUMS doesn't list hyperi-agent-linux-${arch}.tar.gz"
	echo "${sum}  ${work}/hyperi-agent.tar.gz" | sha256sum -c - >/dev/null 2>&1 ||
		die "the tarball doesn't match its signed checksum"
}

tarball() {
	fetch "hyperi-agent-linux-${arch}.tar.gz" "${work}/hyperi-agent.tar.gz"
	${local_pkgs} || verify_tarball
	tar -xzf "${work}/hyperi-agent.tar.gz" -C "${work}"
	sh "${work}/preinstall.sh"
	install -m 0755 "${work}/hyperi-agent" /usr/bin/hyperi-agent
	mkdir -p /etc/hyperi-agent
	chmod 0755 /etc/hyperi-agent
	if [ -d /run/systemd/system ]; then
		install -m 0644 "${work}/hyperi-agent.service" /usr/lib/systemd/system/hyperi-agent.service
	elif command -v openrc-run >/dev/null; then
		install -m 0755 "${work}/hyperi-agent.openrc" /etc/init.d/hyperi-agent
	fi
	sh "${work}/postinstall.sh"
}

# The rpm signatures are Ed25519, which rpm before 4.16 can't verify (EL8, SLES 15).
rpm_verifies() {
	v=$(rpm --version | sed -n 's/^RPM version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
	[ -n "${v}" ] || return 1
	# shellcheck disable=SC2086 # split into major and minor
	set -- ${v}
	[ "$1" -gt 4 ] || { [ "$1" -eq 4 ] && [ "$2" -ge 16 ]; }
}

[ "$(id -u)" -eq 0 ] || die "run it as root"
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

local_pkgs=false
case "${base}" in /*) local_pkgs=true ;; esac

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
case " ${distro} " in
*" debian "* | *" ubuntu "*)
	if ${local_pkgs}; then
		dpkg -i "${base}/hyperi-agent_${deb_arch}.deb"
	else
		mkdir -p /etc/apt/keyrings
		get "${keys}/hyperi-packages.asc" /etc/apt/keyrings/hyperi-packages.asc
		echo "deb [signed-by=/etc/apt/keyrings/hyperi-packages.asc] ${repo}/apt ${suite} main" >/etc/apt/sources.list.d/hyperi-agent.list
		apt-get update -qq
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq hyperi-agent
	fi
	;;
*" rhel "* | *" fedora "* | *" centos "* | *" suse "*)
	if ${local_pkgs}; then
		rpm -U --replacepkgs "${base}/hyperi-agent.${arch}.rpm"
	elif ! rpm_verifies; then
		echo "install.sh: this rpm can't verify the repo's signatures, so the tarball goes in instead" >&2
		tarball
	else
		rpm --import "${keys}/hyperi-packages.asc"
		# $basearch is the package manager's, not the shell's.
		# shellcheck disable=SC2016
		entry=$(printf '[hyperi-agent]\nname=hyperi-agent\nbaseurl=%s/rpm/%s/$basearch\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=%s/hyperi-packages.asc\n' "${repo}" "${channel}" "${keys}")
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
		get "${keys}/hyperi-agent.rsa.pub" /etc/apk/keys/hyperi-agent.rsa.pub
		grep -qxF "${repo}/apk/${channel}" /etc/apk/repositories || echo "${repo}/apk/${channel}" >>/etc/apk/repositories
		apk add -q --update-cache hyperi-agent
	fi
	;;
*) tarball ;;
esac
echo "$(/usr/bin/hyperi-agent --version) is installed. Put the config at /etc/hyperi-agent/agent.yaml, then start the hyperi-agent service."
