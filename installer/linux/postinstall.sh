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

# A failure here would leave the package half installed, which stops the package manager's later runs.
warn() {
	echo "hyperi-agent: the package is installed, but the service did not $1. Look in $2." >&2
}

# The agent refuses a config others can write, as one made under umask 000 would be.
if [ -d /etc/hyperi-agent ]; then chmod -R go-w /etc/hyperi-agent; fi
# An upgrade restarts a running service and changes nothing about one the site stopped, disabled or masked.
if [ -d /run/systemd/system ]; then
	logs="journalctl -u ${service}"
	systemctl daemon-reload || warn "reload its unit" "${logs}"
	if [ "$(systemctl is-enabled "${service}.service" 2>/dev/null)" = masked ]; then
		:
	elif ${upgrade}; then
		systemctl try-restart "${service}.service" || warn restart "${logs}"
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
