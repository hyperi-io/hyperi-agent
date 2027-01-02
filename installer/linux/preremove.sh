#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/preremove.sh
# Purpose:   Stops and disables the service on removal, and leaves it running through an upgrade
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash. deb passes `upgrade` and rpm `1` on an upgrade. apk runs this
# on removal alone. The user, config and state stay, so a reinstall resumes from its cursors.
set -eu

case "${1:-}" in
upgrade | 1) exit 0 ;;
*) ;;
esac

# postinstall.sh writes this one on an old systemd, so no package lists it.
rm -f /usr/lib/systemd/system/hyperi-agent.service.d/old-systemd.conf
rmdir /usr/lib/systemd/system/hyperi-agent.service.d 2>/dev/null || true
if [ -d /run/systemd/system ]; then
	systemctl stop hyperi-agent.service || true
	systemctl disable hyperi-agent.service || true
elif command -v rc-update >/dev/null; then
	rc-service hyperi-agent stop || true
	rc-update del hyperi-agent default || true
fi
# systemctl leaves it for a unit the site masked, and doesn't run in an image build.
rm -f /etc/systemd/system/multi-user.target.wants/hyperi-agent.service
