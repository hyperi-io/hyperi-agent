#!/bin/sh
# Project:   hyperi-agent
# File:      tests/macos-lab/host-setup.sh
# Purpose:   One-time setup of a Mac that hosts the tart test VM: Homebrew, trust for tart's two formulae, and tart
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Run as the Mac's normal user, not root: sh host-setup.sh. Homebrew's own installer asks for sudo when it's missing.
# Rerunning changes nothing once tart is installed.
set -eu

die() {
	echo "host-setup.sh: $1" >&2
	exit 1
}

[ "$(uname -s)" = Darwin ] || die "macOS only"
[ "$(uname -m)" = arm64 ] || die "tart's macOS VMs need Apple silicon"
[ "$(id -u)" -ne 0 ] || die "run it as your own user, not root"

PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export PATH

if ! command -v brew >/dev/null; then
	NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
fi
command -v brew >/dev/null || die "Homebrew didn't install under /opt/homebrew"

# Only these two formulae are trusted, not their tap.
brew trust --formula openai/tools/softnet
brew trust --formula openai/tools/tart
command -v tart >/dev/null || brew install openai/tools/tart
tart --version
