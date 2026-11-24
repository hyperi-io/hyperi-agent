#!/bin/sh
# Project:   hyperi-agent
# File:      tests/macos-lab/test-helper.sh
# Purpose:   Checks which commands helper.sh accepts, as a table, without root and without touching a Mac
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Run as a normal user. A command that matches a verb stops at the root check (exit 1), anything else exits 2.
# Each command goes through `sh -c 'helper "$SSH_ORIGINAL_COMMAND"'`, which is how the forced command hands it over.
# The hostile commands are single-quoted so nothing here expands them.
# shellcheck disable=SC2016,SC1003
set -eu

[ "$(id -u)" -ne 0 ] || {
	echo "test-helper.sh: not as root, the accepted verbs would run" >&2
	exit 1
}

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/helper-test.XXXXXX")
trap 'rm -rf "${work}"' EXIT
failed=0

# check <expected exit> <command text>
check() {
	got=0
	env SSH_ORIGINAL_COMMAND="$2" sh -c 'sh "$1" "$SSH_ORIGINAL_COMMAND"' sh "${here}/helper.sh" >/dev/null 2>&1 || got=$?
	if [ "${got}" -ne "$1" ]; then
		printf 'FAIL: expected %s got %s for [%s]\n' "$1" "${got}" "$2"
		failed=$((failed + 1))
	fi
}

for c in test-install install uninstall config status hup kill 'logs' 'logs 1' 'logs 1000' 'sleep-wake 30' 'sleep-wake 600'; do
	check 1 "${c}"
done

for c in \
	'' ' ' ' status' 'status ' 'status  ' 'STATUS' 'Status' 'bogus' 'sh' \
	'status x' 'config /etc/passwd' 'install --uninstall' 'kill -9' 'hup 1' \
	'logs ' 'logs 0' 'logs 01' 'logs 1001' 'logs 99999' 'logs -1' 'logs 1e2' 'logs 1 2' 'logs ../x' 'logs 1.5' \
	'sleep-wake' 'sleep-wake ' 'sleep-wake 29' 'sleep-wake 601' 'sleep-wake 030' 'sleep-wake 0x40' 'sleep-wake 60 60' 'sleep-wake -60' \
	'status;touch '"${work}"'/canary' 'status && touch '"${work}"'/canary' 'status | touch '"${work}"'/canary' \
	'status$(touch '"${work}"'/canary)' 'status`touch '"${work}"'/canary`' 'logs $(touch '"${work}"'/canary)' \
	'logs 5;touch '"${work}"'/canary' 'logs 5
touch '"${work}"'/canary' 'status
touch '"${work}"'/canary' 'status
' '
status' 'status	' 'logs	5' "status'" 'status"' 'status\' 'status > '"${work}"'/canary' 'sleep-wake 60;touch '"${work}"'/canary'; do
	check 2 "${c}"
done

# Two arguments, as a direct call with a loose shell would give.
got=0
sh "${here}/helper.sh" status extra >/dev/null 2>&1 || got=$?
[ "${got}" -eq 2 ] || {
	echo "FAIL: two arguments gave ${got}"
	failed=$((failed + 1))
}
got=0
sh "${here}/helper.sh" >/dev/null 2>&1 || got=$?
[ "${got}" -eq 2 ] || {
	echo "FAIL: no argument gave ${got}"
	failed=$((failed + 1))
}

[ ! -e "${work}/canary" ] || {
	echo "FAIL: a command ran"
	failed=$((failed + 1))
}

if [ "${failed}" -ne 0 ]; then
	echo "${failed} helper checks failed"
	exit 1
fi
echo "ok: helper.sh accepts only the fixed verbs"
