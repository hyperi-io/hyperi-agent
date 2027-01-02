#!/bin/sh
# Project:   hyperi-agent
# File:      ansible/roles/hyperi_agent/files/unix.sh
# Purpose:   Reads, configures, stops and restarts the agent on Linux and macOS for the Ansible role
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as a new Mac has no Python. A minimal SLES or Azure Linux has no awk either. One run on the
# host puts the old config back itself when the connection drops, which separate Ansible tasks can't.
set -eu
exec 2>&1

# `diff` and `configure` need these set above this script: the config in base64, and its SHA-1.
hyperi_config="${hyperi_config:-}"
hyperi_sha1="${hyperi_sha1:-}"
# And what the config says of these, or the agent's own defaults.
hyperi_log_level="${hyperi_log_level:-info}"
hyperi_failing_secs="${hyperi_failing_secs:-300}"
hyperi_max_wait_secs="${hyperi_max_wait_secs:-5}"

service=hyperi-agent
label=io.hyperi.agent
if [ "$(uname)" = Darwin ]; then
	init=launchd
	folder="/Library/Application Support/HyperI/Agent"
	program="${folder}/bin/hyperi-agent"
	state="${folder}/state"
	log=/Library/Logs/HyperI/agent.log
else
	folder=/etc/hyperi-agent
	program=/usr/bin/hyperi-agent
	state=/var/lib/hyperi-agent
	# Where Alpine's syslog puts what OpenRC's logger sends it.
	log=/var/log/messages
	if [ -d /run/systemd/system ]; then
		init=systemd
	elif [ -d /run/openrc ]; then
		init=openrc
	else
		init=none
	fi
fi
plist="/Library/LaunchDaemons/${label}.plist"
config="${folder}/agent.yaml"
new="${folder}/.agent.yaml.new"
old="${folder}/.agent.yaml.old"
# There from the first change of a run to its end, so one cut short shows. `begin` says what is in it.
marker="${folder}/.deploying"
last_good="${state}/last-good-config.yaml"

die() {
	echo "$1"
	exit 1
}

is() {
	if "$@"; then echo true; else echo false; fi
}

there() {
	[ -e "$1" ] || [ -L "$1" ]
}

# Empty when there is no such file.
sha1() {
	if [ "${init}" = launchd ]; then shasum "$1" 2>/dev/null; else sha1sum "$1" 2>/dev/null; fi | cut -d' ' -f1
}

# Empty for a config that isn't root's alone, so it is written again.
config_sha1() {
	[ -z "$(find "${config}" -type f -user 0 -perm 0600 2>/dev/null)" ] || sha1 "${config}"
}

# Empty for a program that doesn't run.
version() {
	"${program}" --version 2>/dev/null | sed -n 's/^hyperi-agent \([0-9][^ ]*\).*/\1/p'
}

loaded() {
	launchctl print "system/${label}" >/dev/null 2>&1
}

running() {
	case "${init}" in
	launchd) launchctl print "system/${label}" 2>/dev/null | awk '$1 == "pid" { found = 1 } END { exit !found }' ;;
	systemd) systemctl is-active --quiet "${service}" ;;
	# The supervisor counts as started while the agent it starts again and again is down.
	openrc) rc-service "${service}" status >/dev/null 2>&1 && pidof hyperi-agent >/dev/null ;;
	*) false ;;
	esac
}

# Whether the site keeps the service from starting at all.
blocked() {
	case "${init}" in
	# Older macOS says true where a newer one says disabled.
	launchd) launchctl print-disabled system | grep -Eq "\"${label}\" => (true|disabled)" ;;
	systemd) [ "$(systemctl is-enabled "${service}" 2>/dev/null)" = masked ] ;;
	*) false ;;
	esac
}

# Whether someone stopped the service. One that failed isn't stopped.
stopped() {
	case "${init}" in
	launchd) ! loaded ;;
	systemd) [ "$(systemctl is-active "${service}")" = inactive ] ;;
	openrc) rc-service "${service}" status 2>&1 | grep -q 'status: stopped' ;;
	*) false ;;
	esac
}

stopped_by_site() { there "${config}" && stopped; }

# Whether the service starts at boot.
boots() {
	case "${init}" in
	launchd) ! blocked ;;
	systemd) [ "$(systemctl is-enabled "${service}" 2>/dev/null)" = enabled ] ;;
	openrc) rc-update show | grep -q "^ *${service} |.*[a-z]" ;;
	*) false ;;
	esac
}

# The files install.sh keeps without a purge, as they may hold the only copy of a record. The agent's
# account could name one with a newline, whose second line would be read as another path.
unsent() {
	for in in "${folder}" "${state}"; do
		[ ! -d "${in}" ] || find "${in}" ! -path "${newline}" -type f -size +0c \( -name '*.q' -o -name '*.ndjson*' \)
	done | sort -u
	# The agent's own log is elsewhere on Linux, so all that is here is a file sink's.
	if [ "${init}" != launchd ] && [ -d /var/log/hyperi-agent ]; then
		find /var/log/hyperi-agent ! -path "${newline}" -type f -size +0c
	fi
}
newline='*
*'

unsent_bytes() {
	unsent | {
		sum=0
		while IFS= read -r one; do
			bytes=$(wc -c 2>/dev/null <"${one}") || continue
			sum=$((sum + bytes))
		done
		echo "${sum}"
	}
}

# Whether another repo entry still needs HyperI's packaging key.
key_is_shared() {
	# BusyBox's grep has no --exclude.
	find -L /etc/apt/sources.list /etc/apt/sources.list.d /etc/yum.repos.d /etc/zypp/repos.d -type f \
		! -name 'hyperi-agent.*' -exec grep -qs -e hyperi-packages.asc -e downloads.hyperi.io {} \; -print 2>/dev/null |
		grep -q .
}

# True when an uninstall that keeps unsent records would remove something.
removable() {
	if [ "${init}" = launchd ]; then
		! loaded || return 0
		set -- "${plist}" /usr/local/bin/hyperi-agent /Library/Logs/HyperI/agent.log /Library/Logs/HyperI/agent-launchd.log
	else
		# The account has this comment when the agent's install made it.
		[ "$(getent passwd hyperi-agent | cut -d: -f5)" != "HyperI Agent" ] || return 0
		set -- "${program}" /usr/lib/systemd/system/hyperi-agent.service /etc/init.d/hyperi-agent \
			/etc/apt/sources.list.d/hyperi-agent.list /etc/yum.repos.d/hyperi-agent.repo /etc/zypp/repos.d/hyperi-agent.repo
		grep -rqs RPM-GPG-KEY-hyperi-agent /etc/yum.repos.d /etc/zypp/repos.d || set -- "$@" /etc/pki/rpm-gpg/RPM-GPG-KEY-hyperi-agent
		key_is_shared || set -- "$@" /etc/apt/keyrings/hyperi-packages.asc
		! grep -qs '/hyperi-agent/apk/release$' /etc/apk/repositories || return 0
		grep -qs '/apk/release$' /etc/apk/repositories || set -- "$@" /etc/apk/keys/hyperi-agent.rsa.pub
	fi
	for one in "$@"; do
		! there "${one}" || return 0
	done
	for in in "${folder}" "${state}"; do
		[ ! -d "${in}" ] || [ -z "$(find "${in}" ! -type d ! \( -type f -size +0c \( -name '*.q' -o -name '*.ndjson*' \) \))" ] || return 0
	done
	return 1
}

# The package manager that has the agent, whole or not. None has one that came as a tarball.
manager() {
	if [ "${init}" = launchd ]; then
		return 0
	# The second letter of ii, iU or iF is how far the install got.
	elif dpkg-query -W -f='${db:Status-Abbrev}' "${service}" 2>/dev/null | grep -q '^.[^cn]'; then
		echo dpkg
	elif apk info -e "${service}" >/dev/null 2>&1; then
		echo apk
	elif rpm -q "${service}" >/dev/null 2>&1; then
		echo rpm
	fi
}

# Whether an install that was cut short left a package with empty files, scripts it hasn't run, or two
# versions on record. A package manager takes it for a whole one.
broken() {
	unit=/usr/lib/systemd/system/hyperi-agent.service
	case "$(manager)" in
	'') return 1 ;;
	dpkg) dpkg-query -W -f='${db:Status-Abbrev}' "${service}" | grep -q '^.i[^R]*$' || return 0 ;;
	rpm) [ "$(rpm -q "${service}" | wc -l)" -eq 1 ] || return 0 ;;
	apk) unit=/etc/init.d/hyperi-agent ;;
	esac
	[ -z "$(version)" ] || [ ! -s "${unit}" ]
}

# Finishes a broken package's install, or takes the package off, which keeps the config and the state,
# so the install after this is a whole one.
mend() {
	case "$(manager)" in
	dpkg) dpkg --configure "${service}" || true ;;
	# An upgrade takes the older version off last, and the newest is on the first line.
	rpm) rpm -q --last "${service}" | sed -n '2,$s/ .*//p' | while read -r older; do rpm -e "${older}" || true; done ;;
	esac
	broken || return 0
	case "$(manager)" in
	dpkg) dpkg --force-remove-reinstreq --remove "${service}" ;;
	apk) apk del "${service}" ;;
	rpm) rpm -e --allmatches "${service}" ;;
	esac
}

# What the run that made the marker noted as $1.
noted() {
	sed -n "s/^$1=//p" "${marker}" 2>/dev/null || true
}

# Whether the service was $1, `stopped` or `blocked`, before a run that was cut short, or else is now.
before_a_cut() {
	if there "${marker}"; then [ "$(noted "$1")" = true ]; else "$1"; fi
}

# Waits for the script of a run whose connection was cut, which goes on until its config works or is undone.
wait_for_last() {
	n=0
	while pid=$(noted pid) && [ -n "${pid}" ]; do
		# busybox has no -p, and lists every process.
		case "$(ps -o args= -p "${pid}" 2>/dev/null || ps -o pid,args 2>/dev/null | sed -n "s/^ *${pid} //p")" in
		*unix.sh* | *hyperi-agent-*) ;;
		*) break ;;
		esac
		n=$((n + 1))
		[ "${n}" -le 150 ] || die "Another run has been changing this host for 5 minutes, as process ${pid}."
		sleep 2
	done
}

# Prints one key=value a line. $1 is the file that says an endpoint integration is here.
read_host() {
	command -v find >/dev/null || die "This host has no find, which the role needs. Install findutils."
	wait_for_last
	echo "init=${init}"
	echo "version=$(version)"
	echo "present=$(is there "${program}")"
	echo "running=$(is running)"
	echo "stopped=$(is before_a_cut stopped)"
	echo "blocked=$(is before_a_cut blocked)"
	echo "boots=$(is boots)"
	echo "has_config=$(is there "${config}")"
	echo "config=$(config_sha1)"
	echo "loads=$(sha1 "${last_good}")"
	echo "cut=$(is there "${marker}")"
	echo "cut_due=$(noted due)"
	echo "broken=$(is broken)"
	echo "beside=$(is there "$1")"
	echo "removable=$(is removable)"
	echo "unsent=$(unsent | wc -l | tr -d ' ')"
	echo "unsent_bytes=$(unsent_bytes)"
	echo "unsent_in=$(unsent | sed 's|/[^/]*$||' | sort -u | sed -e ':a' -e '$!N' -e 's/\n/, /' -e 'ta')"
}

# Undoes what a run that was cut short left, then notes that this one is changing the host. $1 is true
# for a service that stays stopped, and $2 for a run that is about to install.
begin() {
	# A first install makes the folder.
	[ -d "${folder}" ] || return 0
	before=""
	if there "${marker}"; then
		put_back "$1"
		# It's still there when that run took the program off and couldn't install it again.
		before=$(grep -e '^stopped=' -e '^boots=' -e '^blocked=' "${marker}" 2>/dev/null || true)
	fi
	{
		echo "had=$(is there "${config}")"
		echo "due=$2"
		echo "ran=$(is running)"
		# A host without the agent has no service to put back as it was.
		if there "${program}"; then
			# The package doesn't start the service until there is a config, so nobody stopped it then.
			echo "stopped=$(is stopped_by_site)"
			echo "boots=$(is boots)"
			echo "blocked=$(is blocked)"
		elif [ -n "${before}" ]; then
			echo "${before}"
		fi
		echo "wrote=${hyperi_sha1}"
		echo "pid=$$"
	} >"${marker}.new"
	mv -f "${marker}.new" "${marker}"
}

finish() {
	rm -f "${new}" "${old}" "${old}.new" "${marker}" "${marker}.new"
}

# Stops the service, and fails when it doesn't stop.
halt() {
	if [ "${init}" = launchd ]; then
		if loaded; then
			launchctl bootout "system/${label}" || true
			n=0
			# bootout returns before launchd lets the daemon go.
			while loaded; do
				n=$((n + 1))
				if [ "${n}" -gt 30 ]; then
					echo "launchd still holds ${label} after 30 s."
					return 1
				fi
				sleep 1
			done
			echo "changed=true"
		fi
	elif [ "${init}" != none ] && ! stopped; then
		if [ "${init}" = systemd ]; then
			systemctl stop "${service}" || return 1
			# A stop leaves one that failed as failed.
			systemctl reset-failed "${service}" 2>/dev/null || true
		else
			rc-service "${service}" stop || return 1
		fi
		echo "changed=true"
	fi
}

keep_from_boot() {
	if boots; then
		case "${init}" in
		launchd) launchctl disable "system/${label}" ;;
		systemd) systemctl disable --quiet "${service}" ;;
		openrc) rc-update -q -a del "${service}" ;;
		esac
		echo "changed=true"
	fi
}

# Has the service start at boot, whatever the site had set.
allow() {
	! boots || return 0
	case "${init}" in
	launchd) launchctl enable "system/${label}" ;;
	systemd)
		! blocked || systemctl unmask --quiet "${service}"
		systemctl enable --quiet "${service}"
		;;
	openrc) rc-update -q add "${service}" default ;;
	esac
	changed=true
}

restart() {
	case "${init}" in
	launchd) if loaded; then launchctl kickstart -k "system/${label}"; else launchctl bootstrap system "${plist}"; fi ;;
	systemd)
		# systemd turns down a service that failed too often.
		systemctl reset-failed "${service}" 2>/dev/null || true
		systemctl restart "${service}"
		;;
	openrc) rc-service "${service}" restart ;;
	esac
}

# Takes a first config away again, with the copy the agent would start on in its place.
drop_first() {
	if ! "$1"; then
		case "${init}" in
		systemd) systemctl stop "${service}" ;;
		# Agents up to 0.6.5 don't stop on OpenRC once the config is gone.
		openrc) rc-service "${service}" stop ;;
		esac || echo "The service didn't stop."
	fi
	rm -f "${config}" "${state}"/last-good-*
	# launchd starts the daemon by itself once there is a config.
	if ! "$1" && [ "${init}" = launchd ] && running; then
		launchctl kill SIGTERM "system/${label}" || echo "The service didn't stop."
	fi
}

# Undoes what the run that made the marker did, but for the version. $1 is true for a service that stays
# stopped on a host that had no agent before that run.
put_back() {
	was_stopped=$(noted stopped)
	gone=false
	if [ -n "${was_stopped}" ]; then
		set -- "${was_stopped}"
		there "${program}" || gone=true
	fi
	if "${gone}"; then
		set -- true
	elif [ "$(noted boots)" = true ] || { [ "${was_stopped}" = false ] && blocked && ! running; }; then
		# Neither systemd nor launchd starts a service that is blocked.
		allow || echo "The service doesn't start at boot."
	fi
	if there "${config}" && [ "$(sha1 "${config}")" != "$(noted wrote)" ]; then
		# That run hadn't written its config yet, or someone has changed it since.
		start_again "$1"
		echo "The config was not changed."
	elif there "${old}"; then
		if ! mv -f "${old}" "${config}"; then
			echo "The old config is in ${old}, and couldn't be put back."
			return 1
		fi
		# No run starts a service the site blocks, so one that is up has the old config.
		"$1" || blocked || restart || echo "The service didn't restart."
		echo "The config is back as it was."
	elif [ "$(noted had)" = false ] && there "${config}"; then
		if [ "$(noted ran)" = true ]; then
			# It ran on a managed profile's settings alone.
			rm -f "${config}" "${last_good}"
			restart || echo "The service didn't restart."
		else
			drop_first "$1"
		fi
		echo "The first config is gone again."
	else
		start_again "$1"
		echo "The config was not changed."
	fi
	if "${gone}"; then
		# The marker stays, as it says how the service was.
		rm -f "${new}" "${old}" "${old}.new"
		echo "The agent isn't installed now. The next run installs it."
		return 0
	fi
	if [ "${was_stopped}" = true ]; then halt >/dev/null || echo "The service didn't stop."; fi
	if [ "${init}" = systemd ] && [ "$(noted blocked)" = true ]; then
		blocked || systemctl mask --quiet "${service}" || echo "The service isn't masked."
	elif [ "$(noted boots)" = false ]; then
		keep_from_boot >/dev/null || echo "The service starts at boot."
	fi
	finish
}

# Starts a service that an install which failed took down.
start_again() {
	if "$1" || [ "${init}" = none ] || running || blocked || ! there "${config}"; then return 0; fi
	restart || echo "The service didn't start."
}

undo() {
	code=$?
	trap - EXIT
	trap '' HUP PIPE
	if put_back "${held}"; then echo "undone=true"; fi
	exit "${code}"
}

wanted() {
	if [ "${init}" = launchd ]; then printf %s "${hyperi_config}" | base64 --decode; else printf %s "${hyperi_config}" | base64 -d; fi
}

show_diff() {
	from="${config}"
	[ -f "${from}" ] || from=/dev/null
	wanted | diff -u "${from}" - || true
}

write_config() {
	# The agent rejects a config in a folder other users own, so it's checked in the folder it's for.
	(umask 077 && wanted >"${new}")
	[ "$(sha1 "${new}")" = "${hyperi_sha1}" ] || die "The new config didn't arrive whole."
	"${program}" validate --config "${new}" >/dev/null || die "The agent rejects the new config."
	if there "${config}"; then
		cp -pPR "${config}" "${old}.new"
		mv -f "${old}.new" "${old}"
	fi
	mv -f "${new}" "${config}"
	changed=true
}

size() {
	if [ -f "${log}" ]; then wc -c <"${log}" | tr -d ' '; else echo 0; fi
}

# The agent's log since its last start, or its last $1 seconds.
said() {
	if [ "${init}" = systemd ]; then
		# By process, as the journals of older releases have no id for a run of the service.
		set -- ${1:+"--since=-${1}s"} "_PID=$(systemctl show -p MainPID "${service}" | cut -d= -f2)"
		journalctl -b --output=cat --no-pager --quiet "$@" "_SYSTEMD_UNIT=${service}.service" 2>/dev/null || true
		return
	fi
	# A log rotated since is smaller than it was.
	[ "$(size)" -ge "${logged}" ] || logged=0
	since=""
	if [ -n "${1:-}" ]; then
		since=$(date -u -v-"$1"S +%Y-%m-%dT%H:%M:%S 2>/dev/null || date -u -d "@$(($(date +%s) - $1))" +%Y-%m-%dT%H:%M:%S)
	fi
	# The times in the agent's lines are UTC.
	tail -c "+$((logged + 1))" "${log}" 2>/dev/null | awk -v since="${since}" -v named="${service}" -v init="${init}" '
		init == "openrc" && !index($0, named) { next }
		since == "" { print; next }
		match($0, /20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/) && substr($0, RSTART, RLENGTH) >= since'
}

# Whether the agent has delivered since it last started: yes, no, or nothing for a log with no start in it.
delivered() {
	said | sed -n -e 's/.*agent starting.*/no/p' -e 's/.*the first records since the start are delivered.*/yes/p' | tail -n 1
}

# The last delivery the agent says failed.
reason() {
	said | grep -e 'start record not delivered' -e "refuses the agent's start record" -e 'the sink has been failing' | tail -n 1
}

# The last failed delivery of the start record, for a log that doesn't say when one worked. The agent
# tries a refused one again only after 5 minutes.
still_failing() {
	said | grep "refuses the agent's start record" | tail -n 1
	said 40 | grep 'start record not delivered' | tail -n 1
}

# What the agent says while its receiver is down, and repeats every sink_failing_secs, and nothing once that works again.
failing() {
	said "$((hyperi_failing_secs + 30))" | grep -e 'agent starting' -e 'the first records since the start are delivered' \
		-e 'the sink works again' -e 'the sink has been failing' | tail -n 1 | grep 'the sink has been failing'
}

# The arguments are the receivers, each host,port.
reach() {
	[ "$#" -gt 0 ] || return 0
	for receiver in "$@"; do
		! nc -z -G 10 "${receiver%,*}" "${receiver##*,}" >/dev/null 2>&1 || return 0
	done
	die "None of the receiver's addresses answers from this host: $(echo "$*" | tr , :)."
}

verify() {
	# At these levels the agent logs a delivery that failed and none that worked.
	case "${hyperi_log_level}" in
	warn* | error | off) terse=true ;;
	*) terse=false ;;
	esac
	# A try every 2 s.
	tries=$((30 + hyperi_max_wait_secs / 2))
	n=0
	# The agent keeps a copy of the last config it started on.
	until [ "$(sha1 "${last_good}")" = "${hyperi_sha1}" ]; do
		n=$((n + 1))
		[ "${n}" -le 15 ] || die "The agent didn't start on this config in 30 s. ${look}"
		sleep 2
	done
	n=0
	while "${started}"; do
		n=$((n + 1))
		case "$(delivered)" in
		yes) break ;;
		no) [ "${n}" -le "${tries}" ] || die "The agent delivered nothing in $((tries * 2)) s. $(reason)" ;;
		*)
			if [ "${n}" -ge "${tries}" ] || { [ "${n}" -ge 5 ] && ! "${terse}"; }; then
				why=$(still_failing)
				[ -z "${why}" ] || die "The agent delivered nothing in $((tries * 2)) s. ${why}"
				echo "note=The agent's log doesn't say whether its deliveries work, so this run doesn't know."
				break
			fi
			;;
		esac
		sleep 2
	done
	n=0
	while why=$(failing) && [ -n "${why}" ]; do
		if "${terse}"; then
			echo "note=The agent's log said that deliveries fail, and at this level it doesn't say when they work again: ${why}."
			break
		fi
		n=$((n + 1))
		[ "${n}" -le 5 ] || die "The receiver doesn't take events: ${why}"
		sleep 10
	done
	running || die "The service isn't running. ${look}"
}

# $1 is true for a service that stays stopped, $2 for an agent this run installed and so started, and
# $3 for one that has to start at boot. The rest are the receivers.
configure() {
	held=$1
	started=$2
	enable=$3
	shift 3
	changed=false
	logged=0
	look="Look in ${log}."
	[ "${init}" != systemd ] || look="Look in journalctl -u ${service}."
	[ -n "${hyperi_config}" ] && [ -n "${hyperi_sha1}" ] || die "There is no config to write."
	# The agent rejects a config in a folder that others can write.
	[ -d "${folder}" ] || (umask 022 && mkdir -p "${folder}")
	chown 0 "${folder}"
	chmod go-w "${folder}"
	trap undo EXIT
	trap 'exit 1' HUP INT TERM PIPE
	# Undoing what a run before this one left is a change too.
	was_cut=$(is there "${marker}")
	begin "${held}" false
	"${held}" || reach "$@"
	[ "$(config_sha1)" = "${hyperi_sha1}" ] || write_config
	if ! "${held}" && [ "${init}" != none ]; then
		# The agent says what it delivered only after a start, so a config written here always gets one.
		wrote="${changed}"
		! "${enable}" || allow
		if "${wrote}" || ! running || [ "$(sha1 "${last_good}")" != "${hyperi_sha1}" ]; then
			logged=$(size)
			restart
			started=true
			changed=true
		fi
		verify
	fi
	! "${was_cut}" || changed=true
	echo "changed=${changed}"
	trap - EXIT
}

action="${1:-}"
[ "$#" -eq 0 ] || shift
case "${action}" in
read) read_host "$1" ;;
begin) begin "$1" true ;;
mend) mend ;;
hold)
	halt
	keep_from_boot
	;;
enable) launchctl enable "system/${label}" ;;
diff) show_diff ;;
configure) configure "$@" ;;
putback) put_back "$1" ;;
finish) finish ;;
*) die "usage: unix.sh read <file> | begin <held> | mend | hold | enable | diff | configure <held> <installed> <enable> [<host>,<port>]... | putback <held> | finish" ;;
esac
