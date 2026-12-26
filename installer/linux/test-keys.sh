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

found=$(gpg --homedir "${work}" --batch --quiet --with-colons --show-keys "${work}/packaging.asc" | awk -F: '$1 == "fpr" { print $10; exit }')
if [ "${found}" != C08F3236AF2116E9AE2B9485A4930B5339C05336 ]; then
	echo "packaging_key in ${installer} has the fingerprint '${found}'" >&2
	exit 1
fi
openssl pkey -pubin -in "${work}/apk.pub" -outform DER -out "${work}/apk.der"
found=$(sha256sum "${work}/apk.der" | cut -d' ' -f1)
if [ "${found}" != 2ffb6240d2452088992393eaeed172d69291c491d754443a2a06a3d395ae8f6c ]; then
	echo "apk_key in ${installer} has the SHA-256 '${found}'" >&2
	exit 1
fi
