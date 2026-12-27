#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/test-keys.sh
# Purpose:   Checks that install.sh writes the two repo keys whole, by their digests
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Run from the repo root. The package tests install local files, which needs neither key.
set -eu

installer=installer/linux/install.sh
work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
{
	sed -n '/^packaging_key="/,/"$/p; /^apk_key="/,/"$/p' "${installer}"
	sed -n '/^repo_key() {/,/^}/p' "${installer}"
} >"${work}/keys.sh"
# shellcheck source=/dev/null
. "${work}/keys.sh"

# shellcheck disable=SC2154 # keys.sh sets both.
repo_key "${packaging_key}" "${work}/packaging.asc"
# shellcheck disable=SC2154
repo_key "${apk_key}" "${work}/apk.pub"

sha256sum --check --strict --quiet <<-EOF
	e0b9a78eafc7565ec6fa7c90dac7bf928ccda996299bd744b93266f154dd6d04  ${work}/packaging.asc
	e0ca9f14b376c45b2a4b2d9a137bc3c2da77f470ffe3d1f832efe2c729c5c2a3  ${work}/apk.pub
EOF
