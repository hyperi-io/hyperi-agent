#!/usr/bin/env bash
#
# Project:   hyperi-agent
# File:      scripts/windows-check.sh
# Purpose:   Lints and tests the working tree on a Windows host over ssh, as the Windows CI leg does
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: scripts/windows-check.sh <user@host> [work dir on the host, default C:\work]
# It copies tracked files with their uncommitted edits, so `git add` a new file first.
# The host needs OpenSSH, tar, and a Rust toolchain with cargo-nextest.

set -euo pipefail

default_work='C:\work'
host="${1:?usage: scripts/windows-check.sh <user@host> [work dir]}"
work="${2:-${default_work}}"
run="hyperi-agent-$(date +%Y%m%d-%H%M%S)-$$"
min_free_gb=5
# Before the copy, which hangs for good on a full disk.
free="$(ssh -o ConnectTimeout=10 "${host}" powershell -NoProfile -Command '[int]((Get-PSDrive C).Free/1GB)' | tr -d '\r')"
if ! [[ "${free}" =~ ^[0-9]+$ ]] || ((free < min_free_gb)); then
	echo "${host} has ${free:-no answer about} GB free, and the check needs ${min_free_gb}" >&2
	exit 1
fi
ref="$(git stash create)"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

git -C "$(git rev-parse --show-toplevel)" archive --format=tar -o "${tmp}/${run}.tar" "${ref:-HEAD}"
cp "$(dirname "${BASH_SOURCE[0]}")/windows-check.ps1" "${tmp}/${run}.ps1"
scp -q "${tmp}/${run}.tar" "${tmp}/${run}.ps1" "${host}:"
# A dropped link ends the run in two minutes, not hours.
ssh -o ServerAliveInterval=15 -o ServerAliveCountMax=8 "${host}" powershell -NoProfile -ExecutionPolicy Bypass -File "${run}.ps1" -Work "${work}" -Run "${run}"
