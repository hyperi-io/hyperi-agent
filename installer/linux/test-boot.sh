#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/test-boot.sh
# Purpose:   PID 1 of a package test's container: installs what the test needs, then runs the distro's service manager
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash. test-package.sh runs once /ready is there and systemd has booted.
set -eu

if command -v apk >/dev/null; then
	apk add -q openrc coreutils diffutils curl gnupg gpgv openssl
	mkdir -p /run/openrc
	touch /run/openrc/softlevel
	openrc -q default || true
	touch /ready
	exec sleep infinity
fi

if command -v apt-get >/dev/null; then
	if [ -n "${UBUNTU_MIRROR:-}" ]; then
		for list in /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources; do
			[ ! -f "${list}" ] || sed -i -e "s|http://archive.ubuntu.com|${UBUNTU_MIRROR}|" -e "s|http://security.ubuntu.com|${UBUNTU_MIRROR}|" "${list}"
		done
	fi
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd procps curl gpg gpgv openssl ca-certificates >/dev/null
elif command -v zypper >/dev/null; then
	# By default zypp waits 3 minutes on a mirror that stops sending, 5 times a file, which outlasts the test.
	printf '[main]\ndownload.connect_timeout = 20\ndownload.transfer_timeout = 20\ndownload.min_download_speed = 1024\n' >>/etc/zypp/zypp.conf
	zypper -n -q refresh || zypper -n -q refresh || zypper -n -q refresh
	zypper -n -q install --no-recommends systemd procps diffutils findutils curl gpg2 openssl tar gzip shadow util-linux >/dev/null
elif command -v dnf >/dev/null; then
	# Amazon's images hold cut-down builds of curl and gnupg2, which the full ones replace.
	dnf install -y -q --allowerasing systemd procps-ng diffutils findutils curl gnupg2 openssl tar gzip shadow-utils util-linux >/dev/null
else
	yum install -y -q systemd procps-ng diffutils findutils curl gnupg2 openssl tar gzip shadow-utils util-linux >/dev/null
fi
if [ "$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')" -lt 230 ]; then
	# It knows no cgroup v2, so it gets a v1 hierarchy with no controllers. The kernel makes one
	# only for the host's cgroup namespace.
	umount /sys/fs/cgroup
	mount -t tmpfs -o mode=755 tmpfs /sys/fs/cgroup
	mkdir /sys/fs/cgroup/systemd
	mount -t cgroup -o none,name=systemd cgroup /sys/fs/cgroup/systemd
else
	# systemd makes its own groups under the container's.
	mount -o remount,rw /sys/fs/cgroup
fi
touch /ready
for init in /usr/lib/systemd/systemd /lib/systemd/systemd; do
	[ ! -x "${init}" ] || exec "${init}"
done
echo "no systemd to run" >&2
exit 1
