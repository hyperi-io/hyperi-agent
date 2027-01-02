#!/bin/sh
# Project:   hyperi-agent
# File:      installer/macos/test-install.sh
# Purpose:   Tests install.sh on macOS: the signature check, the LaunchDaemon, a reload, a restart and the removal
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Run as root on an Apple silicon Mac without the agent: test-install.sh <folder holding hyperi-agent-macos-aarch64.tar.gz>.
# The signature cases sign with throwaway RSA keys in place of HyperI's update key.
set -eu

pkgs=$(cd "${1:?the tarball folder}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
installer="${here}/../linux/install.sh"
label=io.hyperi.agent
support="/Library/Application Support/HyperI/Agent"
config="${support}/agent.yaml"
program="${support}/bin/hyperi-agent"
command_link=/usr/local/bin/hyperi-agent
plist="/Library/LaunchDaemons/${label}.plist"
ssl=/usr/bin/openssl
name="hyperi-agent-macos-aarch64.tar.gz"
work=$(mktemp -d)
log=/var/log/hyperi-agent-test.log
out=/var/log/hyperi-agent-test/out.ndjson

fail() {
	echo "FAIL: $1" >&2
	launchctl print "system/${label}" >&2 || true
	tail -n 30 /Library/Logs/HyperI/agent.log >&2 || true
	tail -n 30 /Library/Logs/HyperI/agent-launchd.log >&2 || true
	exit 1
}

# Waits up to 30 s for a command to succeed.
wait_for() {
	n=0
	until eval "$1" >/dev/null 2>&1; do
		n=$((n + 1))
		[ "${n}" -le 30 ] || fail "$2"
		sleep 1
	done
	echo "ok: $2"
}

agent_pid() {
	launchctl print "system/${label}" 2>/dev/null | awk '$1 == "pid" { print $3 }'
}

# True when neither the program nor its link is there.
no_agent() {
	[ ! -e "${program}" ] && [ ! -e "${command_link}" ] && [ ! -L "${command_link}" ]
}

# Runs install.sh with the arguments given, and passes when it stops with the message given.
refuses() {
	why="$1"
	shift
	if "$@" >"${work}/refusal" 2>&1; then
		fail "install.sh went ahead: ${why}"
	fi
	grep -q "${why}" "${work}/refusal" || fail "the refusal does not say '${why}': $(cat "${work}/refusal")"
	no_agent || fail "the refused install left the binary"
	echo "ok: install.sh stops: ${why}"
}

[ "$(id -u)" -eq 0 ] || fail "run it as root"
no_agent || fail "the agent is already installed"
[ -f "${pkgs}/${name}" ] || fail "${pkgs} has no ${name}"

key=$(sed -n 's/^update_key=//p' "${installer}")
embedded=$(printf '%s' "${key}" | "${ssl}" base64 -d -A | "${ssl}" rsa -pubin -inform DER -modulus -noout)
committed=$("${ssl}" base64 -d -A -in "${here}/../update-key.txt" | xxd -p | tr -d '\n' | tr 'a-f' 'A-F')
[ "${embedded}" = "Modulus=${committed}" ] || fail "install.sh carries a key other than installer/update-key.txt"
echo "ok: install.sh carries installer/update-key.txt"

# A download folder signed by a throwaway key, and install.sh carrying that key. A file:// URL
# is fetched as a download is, so the checks run.
signed="${work}/signed"
mkdir -p "${signed}"
cp "${pkgs}/${name}" "${signed}/"
(cd "${signed}" && shasum -a 384 "${name}" >SHA384SUMS)
"${ssl}" genrsa -out "${work}/good.key" 2048 2>/dev/null
"${ssl}" genrsa -out "${work}/bad.key" 2048 2>/dev/null
throwaway=$("${ssl}" rsa -in "${work}/good.key" -pubout -outform DER 2>/dev/null | "${ssl}" base64 -A)
sed "s|^update_key=.*|update_key=${throwaway}|" "${installer}" >"${work}/install.sh"
sign() {
	"${ssl}" dgst "-${2:-sha384}" -sign "$1" "${signed}/SHA384SUMS" | "${ssl}" base64 -A >"${signed}/SHA384SUMS.sig"
}

sign "${work}/bad.key"
refuses "no good signature" env HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh"
sign "${work}/good.key" sha256
refuses "no good signature" env HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh"
sign "${work}/good.key"
cp "${signed}/${name}" "${work}/${name}"
printf 'x' >>"${signed}/${name}"
refuses "doesn't match its signed checksum" env HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh"
cp "${work}/${name}" "${signed}/${name}"

# A df reporting 64 MB free, as a small volume would, refuses a first install and leaves nothing behind.
stubs="${work}/stubs"
mkdir -p "${stubs}"
printf '%s\n' '#!/bin/sh' \
	'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"' \
	'echo "stub 65536 0 65536 0% /"' >"${stubs}/df"
chmod +x "${stubs}/df"
refuses "agent needs 200 MB for its state" env PATH="${stubs}:${PATH}" HYPERI_AGENT_URL="${pkgs}" sh "${installer}"

# Root runs scripts from the unpacked folder, so another user must never own it.
owned="${work}/owned"
mkdir -p "${owned}/tree"
tar -xzf "${pkgs}/${name}" -C "${owned}/tree"
[ -f "${owned}/tree/LICENSE" ] && [ -f "${owned}/tree/THIRD-PARTY-NOTICES" ] || fail "the tarball has no licence files"
# shellcheck disable=SC2016 # preinstall.sh evaluates it.
printf 'echo "unpacked as uid $(stat -f %%u "$(dirname "$0")") $(stat -f %%u "$0")"\nexit 1\n' >"${owned}/tree/preinstall.sh"
env COPYFILE_DISABLE=1 tar --uid 501 --gid 20 -czf "${owned}/${name}" -C "${owned}/tree" .
refuses "unpacked as uid 0 0" env HYPERI_AGENT_URL="${owned}" sh "${installer}"

# The site's config, placed before the install as a deployment tool would, and a log only root reads.
echo "only root reads this" >"${log}"
chmod 0600 "${log}"
mkdir -p "$(dirname "${out}")"
mkdir -p "$(dirname "${config}")"
printf 'sources:\n  - type: file\n    name: test\n    paths: [%s]\n    start: oldest\nsink:\n  type: file\n  path: %s\npipeline:\n  heartbeat_secs: 1\n' "${log}" "${out}" >"${config}"

# The caller's curl settings, which would fail each download.
mkdir "${work}/caller"
echo 'max-filesize = 1' >"${work}/caller/.curlrc"
if ! env HOME="${work}/caller" HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh" >"${work}/install.out" 2>&1; then
	cat "${work}/install.out" >&2
	fail "the signed install failed"
fi
cat "${work}/install.out"
grep -q 'is installed and running, and its first records are delivered\.$' "${work}/install.out" || fail "install.sh does not say the agent delivered"
[ -s "${support}/doc/LICENSE" ] && [ -s "${support}/doc/THIRD-PARTY-NOTICES" ] || fail "the install left out the licence files"
echo "ok: install.sh says the agent runs and delivers when the config was already there"
# shellcheck disable=SC2016 # wait_for evaluates it.
wait_for '[ -n "$(agent_pid)" ]' "the daemon runs after a signed install"
first=$(agent_pid)
wait_for "grep -q 'agent starting' /Library/Logs/HyperI/agent.log" "the agent writes agent.log itself"

# launchd runs the program as root, so no other user may be able to replace it.
for path in "${program}" "${support}/bin" "${support}" "${support%/*}"; do
	[ "$(stat -f '%u %Lp' "${path}")" = "0 755" ] || fail "${path} is $(stat -f '%u %Lp' "${path}"), not root's with mode 755"
done
[ "$(readlink "${command_link}")" = "${program}" ] || fail "${command_link} does not link to the program"
[ "$(ps -o comm= -p "${first}")" = "${program}" ] || fail "launchd does not run ${program}"
echo "ok: launchd runs the program from a folder only root can write"

# A reinstall from a local folder skips the check, and replaces the running agent.
starts=$(grep -c 'agent starting' /Library/Logs/HyperI/agent.log)
deliveries=$(grep -c 'the first records since the start are delivered' /Library/Logs/HyperI/agent.log)
env HYPERI_AGENT_URL="${pkgs}" sh "${installer}" >"${work}/install.out" 2>&1 || fail "the reinstall failed: $(cat "${work}/install.out")"
grep -q 'its first records are delivered' "${work}/install.out" || fail "the reinstall does not say the agent delivered: $(cat "${work}/install.out")"
[ "$(grep -c 'the first records since the start are delivered' /Library/Logs/HyperI/agent.log)" -gt "${deliveries}" ] ||
	fail "the reinstall took the last run's delivery as its own"
wait_for "p=\$(agent_pid); [ -n \"\$p\" ] && [ \"\$p\" != ${first} ]" "a reinstall restarts the daemon"
# The reload below needs the new agent's start line, which it logs once its SIGHUP watch runs.
wait_for "[ \$(grep -c 'agent starting' /Library/Logs/HyperI/agent.log) -gt ${starts} ]" "the reinstalled agent has started"
pid=$(agent_pid)
[ "$(ps -o user= -p "${pid}" | tr -d ' ')" = root ] || fail "the agent does not run as root"
[ "$(ps -o comm= -p "${pid}")" = "${program}" ] || fail "the upgrade left launchd running $(ps -o comm= -p "${pid}")"
[ "$(readlink "${command_link}")" = "${program}" ] || fail "the upgrade left ${command_link} in place of a link"
"${command_link}" --version | grep -q '^hyperi-agent ' || fail "the binary does not answer --version"
echo "ok: $("${command_link}" --version) runs as root"
wait_for "grep -q 'only root reads this' ${out}" "the agent ships a root-only log to the file sink"

launchctl bootout "system/${label}" || true
wait_for "! launchctl print system/${label}" "the daemon stops"
env HYPERI_AGENT_URL="${pkgs}" sh "${installer}" >"${work}/install.out" 2>&1 || fail "the upgrade of a stopped agent failed: $(cat "${work}/install.out")"
grep -q 'stays stopped' "${work}/install.out" || fail "install.sh does not say the service stays stopped: $(cat "${work}/install.out")"
[ -z "$(agent_pid)" ] || fail "the upgrade started a stopped agent"
echo "ok: an upgrade leaves a stopped agent stopped"

# An install that is killed with the service down, as the link comes after the stop.
cut="${work}/cut"
mkdir "${cut}"
# shellcheck disable=SC2016 # The stub evaluates it.
printf '%s\n' '#!/bin/sh' 'kill -9 "$PPID"' >"${cut}/ln"
chmod +x "${cut}/ln"
cut_install() {
	! env PATH="${cut}:${PATH}" HYPERI_AGENT_URL="${pkgs}" sh "${installer}" >"${work}/install.out" 2>&1 || fail "the install wasn't cut off"
	[ -z "$(agent_pid)" ] || fail "the install was cut off with the service up"
	env HYPERI_AGENT_URL="${pkgs}" sh "${installer}" >"${work}/install.out" 2>&1 || fail "the install after a cut one failed: $(cat "${work}/install.out")"
	[ ! -e "${support}/.installing" ] || fail "the install left its mark behind"
}
cut_install
[ -z "$(agent_pid)" ] || fail "an install after a cut one started a stopped agent"
echo "ok: an install after one that was cut off leaves a stopped agent stopped"
launchctl bootstrap system "${plist}"
# shellcheck disable=SC2016 # wait_for evaluates it.
wait_for '[ -n "$(agent_pid)" ]' "the stopped agent runs again"
cut_install
# shellcheck disable=SC2016 # wait_for evaluates it.
wait_for '[ -n "$(agent_pid)" ]' "an install after one that was cut off starts the agent"

launchctl disable "system/${label}"
for says in "ran though it's disabled, and nothing starts it again" "is disabled, so it isn't started"; do
	env HYPERI_AGENT_URL="${pkgs}" sh "${installer}" >"${work}/install.out" 2>&1 || fail "the upgrade of a disabled agent failed: $(cat "${work}/install.out")"
	grep -q "${says}" "${work}/install.out" || fail "install.sh does not say the service ${says}: $(cat "${work}/install.out")"
	[ -z "$(agent_pid)" ] || fail "the upgrade started a disabled agent"
done
echo "ok: an upgrade leaves a disabled agent disabled"
launchctl enable "system/${label}"

starts=$(grep -c 'agent starting' /Library/Logs/HyperI/agent.log)
launchctl bootstrap system "${plist}"
wait_for "[ \$(grep -c 'agent starting' /Library/Logs/HyperI/agent.log) -gt ${starts} ]" "the stopped agent starts again"
pid=$(agent_pid)

kill -HUP "${pid}"
sleep 3
[ "$(agent_pid)" = "${pid}" ] || fail "the reload replaced the agent"
echo "after the reload" >>"${log}"
wait_for "grep -q 'after the reload' ${out}" "a reload keeps the agent running and reading"

kill -9 "${pid}"
echo "while the agent was down" >>"${log}"
wait_for "p=\$(agent_pid); [ -n \"\$p\" ] && [ \"\$p\" != ${pid} ]" "launchd restarts a killed agent"
wait_for "grep -q 'while the agent was down' ${out}" "the restarted agent ships what was written while it was down"

# A configuration profile lands its payload here, and the agent reads the file directly.
managed="/Library/Managed Preferences/io.hyperi.agent.plist"
mkdir -p "$(dirname "${managed}")"
cat >"${managed}" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>pipeline</key>
	<dict>
		<key>heartbeat_secs</key>
		<integer>7</integer>
	</dict>
</dict>
</plist>
PLIST
plutil -lint "${managed}" >/dev/null || fail "the managed preferences plist does not parse"
explained=$("${command_link}" validate --config "${config}" --explain 2>&1)
echo "${explained}" | grep -qF 'config: pipeline.heartbeat_secs from managed preferences (io.hyperi.agent)' ||
	fail "validate --explain does not name managed preferences as the source: ${explained}"
echo "${explained}" | grep -qF 'plus a heartbeat every 7s' || fail "the managed preference does not override the file: ${explained}"
echo "ok: validate --explain names managed preferences, and their value beats the file"
pid=$(agent_pid)
kill -HUP "${pid}"
sleep 3
[ "$(agent_pid)" = "${pid}" ] || fail "a reload under managed preferences replaced the agent"
echo "under managed preferences" >>"${log}"
wait_for "grep -q 'under managed preferences' ${out}" "the agent keeps reading after a reload under managed preferences"
rm -f "${managed}"
explained=$("${command_link}" validate --config "${config}" --explain 2>&1)
echo "${explained}" | grep -qF 'plus a heartbeat every 1s' || fail "removing the profile did not return the file's value: ${explained}"
echo "${explained}" | grep -q 'managed preferences' && fail "a removed profile is still named: ${explained}"
echo "ok: removing the managed preferences returns the file's value"

# bootout can return 36 while the daemon is still stopping, and the removal must wait for it.
slow="${work}/slow"
mkdir -p "${slow}"
# shellcheck disable=SC2016 # The stub evaluates it.
printf '%s\n' '#!/bin/sh' \
	'if [ "$1" = bootout ]; then' \
	'	(sleep 5 && /bin/launchctl "$@") >/dev/null 2>&1 &' \
	'	exit 36' \
	'fi' \
	'exec /bin/launchctl "$@"' >"${slow}/launchctl"
chmod +x "${slow}/launchctl"
mkdir -p "${support}/state/spool"
echo "not sent" >"${support}/state/spool/0.q"
: >"${support}/state/spool/1.q"
echo "not sent" >"${support}/state/rejects.ndjson.1"
# A name like the agent's own log's.
sunk=/Library/Logs/HyperI/agent.log.ndjson
echo "not sent" >"${sunk}"
env PATH="${slow}:${PATH}" sh "${installer}" --uninstall >"${work}/removal" 2>&1 || fail "the removal failed: $(cat "${work}/removal")"
for file in rejects.ndjson.1 spool/0.q; do
	grep -qxF "${support}/state/${file}" "${work}/removal" || fail "the removal doesn't name ${file}: $(cat "${work}/removal")"
done
[ "$(stat -f '%u %Lp' "${support}")" = "0 700" ] || fail "what the removal kept isn't root's alone"
launchctl print "system/${label}" >/dev/null 2>&1 && fail "the removal left the daemon loaded"
no_agent || fail "the removal left the binary"
[ ! -e "${plist}" ] || fail "the removal left the plist"
[ "$(find "${support}" -type f | sort | tr '\n' '|')" = "${support}/state/rejects.ndjson.1|${support}/state/spool/0.q|" ] || fail "the removal kept other than the unsent records: $(find "${support}")"
grep -qxF "${sunk}" "${work}/removal" || fail "the removal doesn't name ${sunk}: $(cat "${work}/removal")"
[ "$(ls /Library/Logs/HyperI)" = agent.log.ndjson ] || fail "the removal left more than a sink's output: $(ls /Library/Logs/HyperI)"
rm "${sunk}"
pgrep -x hyperi-agent >/dev/null && fail "the removal left the agent running"
sh "${installer}" --uninstall --purge || fail "the purge failed"
[ ! -e "${support}" ] || fail "the purge left $(find "${support}")"
[ ! -e /Library/Logs/HyperI ] || fail "the purge left $(find /Library/Logs/HyperI)"
sh "${installer}" --uninstall --purge || fail "a second purge failed"
echo "ok: the removal stopped the agent and left the unsent records alone, and a purge took those"

rm -rf "${work}" "${log}" "$(dirname "${out}")"
