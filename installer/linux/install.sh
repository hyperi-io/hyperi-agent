#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/install.sh
# Purpose:   Installs the agent's package for this distro, or its tarball where none fits
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash. Usage: curl -fsSL <base>/install.sh | sudo sh
# HYPERI_AGENT_URL replaces the download base, a URL or a local folder.
set -eu

base="${HYPERI_AGENT_URL:-@BASE_URL@}"

die() {
	echo "install.sh: $1" >&2
	exit 1
}

fetch() {
	case "${base}" in
	/*) cp "${base}/$1" "$2" ;;
	*)
		if command -v curl >/dev/null; then
			curl -fsSL -o "$2" "${base}/$1"
		elif command -v wget >/dev/null; then
			wget -q -O "$2" "${base}/$1"
		else
			die "needs curl or wget"
		fi
		;;
	esac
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

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
case " ${distro} " in
*" debian "* | *" ubuntu "*)
	fetch "hyperi-agent_${deb_arch}.deb" "${work}/hyperi-agent.deb"
	dpkg -i "${work}/hyperi-agent.deb"
	;;
*" rhel "* | *" fedora "* | *" centos "* | *" suse "*)
	fetch "hyperi-agent.${arch}.rpm" "${work}/hyperi-agent.rpm"
	rpm -U --replacepkgs "${work}/hyperi-agent.rpm"
	;;
*" alpine "*)
	fetch "hyperi-agent_${arch}.apk" "${work}/hyperi-agent.apk"
	apk add --allow-untrusted "${work}/hyperi-agent.apk"
	;;
*)
	fetch "hyperi-agent-linux-${arch}.tar.gz" "${work}/hyperi-agent.tar.gz"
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
	;;
esac
echo "$(/usr/bin/hyperi-agent --version) is installed. Put the config at /etc/hyperi-agent/agent.yaml, then start the hyperi-agent service."
