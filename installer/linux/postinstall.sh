#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/postinstall.sh
# Purpose:   Creates the agent's user, then enables the service and starts it once a config is there
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash.
set -eu

user=hyperi-agent
if ! getent passwd "${user}" >/dev/null; then
	if command -v useradd >/dev/null; then
		useradd --system --user-group --home-dir /var/lib/hyperi-agent --no-create-home \
			--shell /sbin/nologin --comment "HyperI Agent" "${user}"
	else
		addgroup -S "${user}"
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
# The agent refuses a config others can write, as one made under umask 000 would be.
if [ -d /etc/hyperi-agent ]; then chmod -R go-w /etc/hyperi-agent; fi
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl enable hyperi-agent.service
	if [ -f "${config}" ]; then systemctl restart hyperi-agent.service; fi
elif command -v rc-update >/dev/null; then
	rc-update add hyperi-agent default >/dev/null
	if [ -f "${config}" ]; then rc-service hyperi-agent restart; fi
fi
