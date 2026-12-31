#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/postremove.sh
# Purpose:   Removes the config, state, logs and user when dpkg purges the package
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as dpkg runs it with whatever /bin/sh is. A plain removal keeps them all, so a reinstall resumes.
set -eu

[ "${1:-}" = purge ] || exit 0

# One that is a mount is emptied and stays.
rm -rf /etc/hyperi-agent /var/lib/hyperi-agent /var/log/hyperi-agent || true
# The comment is the one postinstall.sh gives, so a user the site made stays.
if [ "$(getent passwd hyperi-agent | cut -d: -f5)" = "HyperI Agent" ]; then
	userdel hyperi-agent || true
	if getent group hyperi-agent >/dev/null; then groupdel hyperi-agent || true; fi
fi
