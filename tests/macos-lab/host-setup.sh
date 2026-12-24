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

# Homebrew's installer as of 2026-12-02. Bump both together.
BREW_COMMIT=d17e74230425aaad45f4c5da9c7d563744cb9b80
BREW_SHA256=1a3e980f037257256f665a6dd3a67091d6f760e62459ea73c1bbd2e454c6530b

if ! command -v brew >/dev/null; then
	installer=$(mktemp) || die "no temporary file for Homebrew's installer"
	curl --proto '=https' --tlsv1.2 -fsSL -o "$installer" "https://raw.githubusercontent.com/Homebrew/install/$BREW_COMMIT/install.sh"
	echo "$BREW_SHA256  $installer" | shasum -a 256 -c - || die "Homebrew's installer doesn't match its pinned checksum"
	NONINTERACTIVE=1 /bin/bash "$installer"
	rm "$installer"
fi
command -v brew >/dev/null || die "Homebrew didn't install under /opt/homebrew"

# Only these two formulae are trusted, not their tap.
brew trust --formula openai/tools/softnet
brew trust --formula openai/tools/tart
command -v tart >/dev/null || brew install openai/tools/tart
tart --version
