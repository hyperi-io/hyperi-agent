#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/postinstall.sh
# Purpose:   Creates the agent's user, enables and starts a new install, and restarts a running one
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash.
set -eu

user=hyperi-agent
# The site or an install that was cut short can have made either alone, and the service names both.
if ! getent group "${user}" >/dev/null; then
	if command -v groupadd >/dev/null; then groupadd --system "${user}"; else addgroup -S "${user}"; fi
fi
if ! getent passwd "${user}" >/dev/null; then
	if command -v useradd >/dev/null; then
		useradd --system --gid "${user}" --home-dir /var/lib/hyperi-agent --no-create-home \
			--shell /sbin/nologin --comment "HyperI Agent" "${user}"
	else
		adduser -S -D -H -h /var/lib/hyperi-agent -s /sbin/nologin -G "${user}" -g "HyperI Agent" "${user}"
	fi
fi
# An uninstall leaves unsent records as root's, and systemd before 235 and OpenRC give the folder alone back.
for folder in /var/lib/hyperi-agent /var/log/hyperi-agent; do
	if [ -d "${folder}" ] && [ ! -L "${folder}" ] && [ "$(stat -c %u "${folder}")" = 0 ]; then
		chown -hR "${user}:${user}" "${folder}"
	fi
done
# Members read the whole journal.
if getent group systemd-journal >/dev/null; then
	if command -v usermod >/dev/null; then
		usermod -a -G systemd-journal "${user}"
	else
		addgroup "${user}" systemd-journal
	fi
fi

# The config is the site's, placed by its deployment tool, so the service starts only once it is there.
config=/etc/hyperi-agent/agent.yaml
service=hyperi-agent
# rpm passes the number of versions installed and install.sh `upgrade`. deb and apk pass the old version second.
upgrade=false
case "${1:-}" in
upgrade | [2-9]) upgrade=true ;;
*) if [ -n "${2:-}" ]; then upgrade=true; fi ;;
esac
# preinstall.sh leaves this where deb installs a package that was removed.
if [ -e /run/hyperi-agent.reinstall ]; then
	upgrade=false
	rm -f /run/hyperi-agent.reinstall
fi

# A failure here would leave the package half installed, which stops the package manager's later runs.
warn() {
	echo "hyperi-agent: the package is installed, but the service did not $1. Look in $2." >&2
}

# systemd before 239 has no @system-service, and its filter would then stop the agent at its first
# call. Before 231 it has no groups of calls at all. Before 235 it also makes no state or log folder, passes no capability to a program that
# isn't root's, and has no strict ProtectSystem.
old_systemd=/usr/lib/systemd/system/hyperi-agent.service.d/old-systemd.conf
if command -v systemctl >/dev/null; then
	version=$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
	if [ "${version:-999}" -ge 239 ]; then
		rm -f "${old_systemd}"
		rmdir "${old_systemd%/*}" 2>/dev/null || true
	else
		mkdir -p "${old_systemd%/*}"
		{
			echo "[Service]"
			echo "SystemCallFilter="
			[ "${version}" -lt 231 ] ||
				echo "SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @raw-io @reboot @swap"
		} >"${old_systemd}"
	fi
	if [ "${version:-999}" -lt 235 ]; then
		# A program's own capability is lost under NoNewPrivileges.
		printf 'NoNewPrivileges=no\nProtectSystem=full\n' >>"${old_systemd}"
		install -d -m 0700 -o "${user}" -g "${user}" /var/lib/hyperi-agent
		install -d -m 0750 -o "${user}" -g "${user}" /var/log/hyperi-agent
		# Whoever runs the program can then read every file, so that is root and the agent alone.
		chgrp "${user}" /usr/bin/hyperi-agent
		chmod 0750 /usr/bin/hyperi-agent
		setcap cap_dac_read_search+ep /usr/bin/hyperi-agent || warn "get leave to read every log" "setcap's message above"
	fi
fi

# The agent refuses a config others can write, as one made under umask 000 would be.
if [ -d /etc/hyperi-agent ]; then chmod -R go-w /etc/hyperi-agent; fi
# An upgrade restarts a running service and changes nothing about one the site stopped, disabled or masked.
if [ -d /run/systemd/system ]; then
	logs="journalctl -u ${service}"
	systemctl daemon-reload || warn "reload its unit" "${logs}"
	if [ "$(systemctl is-enabled "${service}.service" 2>/dev/null)" = masked ]; then
		:
	elif ${upgrade}; then
		verb=try-restart
		# With `try-restart`, systemd 239 leaves the old program in a service that is still starting.
		[ "$(systemctl show -p ActiveState "${service}.service")" != ActiveState=activating ] || verb=restart
		systemctl "${verb}" "${service}.service" || warn restart "${logs}"
	else
		systemctl enable "${service}.service" || warn enable "${logs}"
		if [ -f "${config}" ]; then systemctl restart "${service}.service" || warn start "${logs}"; fi
	fi
elif command -v rc-update >/dev/null; then
	if ${upgrade}; then
		if rc-service "${service}" status >/dev/null 2>&1; then
			rc-service "${service}" restart || warn restart "the syslog"
		fi
	else
		rc-update add "${service}" default >/dev/null || warn enable "the syslog"
		if [ -f "${config}" ]; then rc-service "${service}" restart || warn start "the syslog"; fi
	fi
elif command -v systemctl >/dev/null && ! ${upgrade}; then
	# An image being built has no systemd running, and enable changes files alone.
	if [ "$(systemctl is-enabled "${service}.service" 2>/dev/null)" != masked ]; then
		systemctl enable "${service}.service" || warn enable "the image's /etc/systemd/system"
	fi
fi
