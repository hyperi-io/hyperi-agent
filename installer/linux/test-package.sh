#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/test-package.sh
# Purpose:   Tests the package and the tarball in a disposable container: install, service, upgrade and removal
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# POSIX sh, as Alpine has no bash. Runs as root in a privileged container with systemd as PID 1, or
# OpenRC installed, and with curl, gpg, gpgv, openssl and sha384sum for the tarball. $1 is the folder holding install.sh
# and the packages, and $2 one holding the same binary packed as the next version.
set -eu
# A host's usual umask. Some runners hand containers 000, and the agent refuses a world-writable config.
umask 022

pkgs="${1:?the package folder}"
next="${2:?the folder of the next version}"
arch=$(uname -m)
out=/var/log/hyperi-agent/out.ndjson

fail() {
	echo "FAIL: $1" >&2
	if [ -d /run/systemd/system ]; then
		systemctl is-system-running >&2 || true
		systemctl --no-pager status hyperi-agent >&2 || true
		systemctl --no-pager list-jobs >&2 || true
		systemctl --no-pager --failed >&2 || true
		journalctl -u hyperi-agent --no-pager | tail -n 30 >&2
	fi
	# OpenRC sends the agent's output to a syslog the container doesn't run, so ask it directly.
	if id hyperi-agent >/dev/null 2>&1 && [ -x /usr/bin/hyperi-agent ]; then
		echo "the agent, run in the foreground as its user for 5 s:" >&2
		su -s /bin/sh -c 'timeout 5 /usr/bin/hyperi-agent run' hyperi-agent 2>&1 | tail -n 30 >&2 || true
	fi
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
	if [ -d /run/systemd/system ]; then
		# --value needs systemd 230.
		systemctl show -p MainPID hyperi-agent | cut -d= -f2
	else
		pidof hyperi-agent || echo 0
	fi
}

# What a host has that an install could change. The folders left out hold what the distro's own tools write.
snapshot() {
	{
		find /etc /opt /usr /var/lib /var/log \( ! -type d -o -name '*hyperi*' \) ! -path '/var/lib/dpkg/*' ! -path '/var/lib/rpm/*' \
			! -path '/usr/lib/sysimage/*' ! -path '/usr/lib/apk/*' ! -path '/var/lib/systemd/*' ! -path '/var/lib/apt/*' ! -path '/var/log/journal/*' \
			! -name '*-' ! -name '*.log' ! -name 'ld.so.cache' ! -name '*.cache' ! -path '/etc/apk/world' ! -path '/etc/apk/scripts*'
		cut -d: -f1,5 /etc/passwd
		cut -d: -f1,4 /etc/group
		if command -v dpkg >/dev/null; then dpkg -l | sed -n '6,$p' | cut -c1-60; fi
		if command -v rpm >/dev/null; then rpm -qa; fi
		if command -v apk >/dev/null; then apk info; fi
	} 2>/dev/null | sort
}
before=$(mktemp)
snapshot >"${before}"

# Fails, naming them, where the host differs from how it was before the first install.
as_before() {
	after=$(mktemp)
	snapshot >"${after}"
	left=$(diff "${before}" "${after}") || fail "$1 left the host changed: ${left}"
	id hyperi-agent >/dev/null 2>&1 && fail "$1 left the user"
	pidof hyperi-agent >/dev/null && fail "$1 left the agent running"
	rm -f "${after}"
	echo "ok: $1 leaves the host as it was"
}

# The site's config, placed before the install as a deployment tool would.
mkdir -p /etc/hyperi-agent
# A log only root can read, which the agent reads through CAP_DAC_READ_SEARCH.
log=/var/log/hyperi-agent-test.log
echo "only root reads this" >"${log}"
chmod 0600 "${log}"
printf 'sources:\n  - type: file\n    name: test\n    paths: [%s]\n    start: oldest\nsink:\n  type: file\n  path: %s\npipeline:\n  heartbeat_secs: 1\nprofiles: [tls-check]\n' "${log}" "${out}" >/etc/hyperi-agent/agent.yaml
# As a tool running under umask 000 leaves them, which the install tightens.
chmod 0777 /etc/hyperi-agent
chmod 0666 /etc/hyperi-agent/agent.yaml
if [ -d /run/systemd/system ]; then
	# A short watchdog, so the test outlasts it. Pings go at half of it, so a busy host has 5 s to spare.
	mkdir -p /run/systemd/system/hyperi-agent.service.d
	printf '[Service]\nWatchdogSec=10\n' >/run/systemd/system/hyperi-agent.service.d/test.conf
fi

# A state folder on 64 MB refuses a first install and leaves nothing behind. The tmpfs is the whole
# state folder's filesystem, as a small /var would be. apk unpacks before it runs pre-install, so
# its package has no such script and an Alpine install is not checked.
if command -v dpkg >/dev/null || command -v rpm >/dev/null; then
	mkdir -p /var/lib/hyperi-agent
	mount -t tmpfs -o size=64m tmpfs /var/lib/hyperi-agent
	refusal=$(mktemp)
	if HYPERI_AGENT_URL="${pkgs}" sh "${pkgs}/install.sh" >"${refusal}" 2>&1; then
		fail "the install went ahead with 64 MB free for its state"
	fi
	grep -q 'agent needs 200 MB for its state' "${refusal}" || fail "the refusal does not say what it needs: $(cat "${refusal}")"
	[ ! -e /usr/bin/hyperi-agent ] || fail "the refused install left the binary"
	sh "$(dirname "$0")/preinstall.sh" upgrade || fail "an upgrade was refused for space"
	umount /var/lib/hyperi-agent
	rmdir /var/lib/hyperi-agent
	rm -f "${refusal}"
	echo "ok: a first install is refused with 64 MB free for its state, and an upgrade is not"
else
	echo "skip: apk runs pre-install after it unpacks, so the space check is not tested on Alpine"
fi

# The group can be there with no user.
if command -v groupadd >/dev/null; then groupadd --system hyperi-agent; else addgroup -S hyperi-agent; fi
HYPERI_AGENT_URL="${pkgs}" sh "${pkgs}/install.sh" || fail "the install failed"
[ "$(id -gn hyperi-agent)" = hyperi-agent ] || fail "the agent's user is not in the group that was there"
# systemd holds a Type=notify unit at activating until the agent sends READY=1.
# shellcheck disable=SC2016 # wait_for evaluates it.
wait_for '[ "$(agent_pid)" -gt 0 ] && { [ ! -d /run/systemd/system ] || systemctl is-active --quiet hyperi-agent; }' \
	"the service runs after the install"
if [ -d /run/systemd/system ]; then
	[ "$(systemctl is-enabled hyperi-agent)" = enabled ] || fail "the install left the service disabled"
	# An empty /run is what an image being built has.
	systemctl disable hyperi-agent
	# shellcheck disable=SC2016 # the inner shell expands it.
	unshare -m sh -c 'mount -t tmpfs tmpfs /run && sh "$1" install' - "$(dirname "$0")/postinstall.sh" || fail "the install failed with no systemd running"
	# That wrote the drop-in of an old systemd again, and nothing reloaded it.
	systemctl daemon-reload
	[ "$(systemctl is-enabled hyperi-agent)" = enabled ] || fail "an install with no systemd running left the service disabled"
else
	rc-update show default | grep -q hyperi-agent || fail "the install left the service disabled"
fi
echo "ok: the install enables the service"
modes="$(stat -c %a /etc/hyperi-agent) $(stat -c %a /etc/hyperi-agent/agent.yaml)"
[ "${modes}" = "755 644" ] || fail "the install left the config's folder and file at ${modes}, not 755 644"
echo "ok: the install took group and world write off the site's config"
pid=$(agent_pid)
grep -q '^Uid:.*[[:space:]]0[[:space:]]' "/proc/${pid}/status" && fail "the agent runs as root"
# systemd before 235 can't pass it on, so there the program has it.
capability=CapAmb
! grep -qs '^NoNewPrivileges=no$' /usr/lib/systemd/system/hyperi-agent.service.d/old-systemd.conf || capability=CapEff
grep -q "^${capability}:[[:space:]]*0000000000000004\$" "/proc/${pid}/status" || fail "the agent lacks CAP_DAC_READ_SEARCH alone"
echo "ok: the agent runs as $(stat -c %U "/proc/${pid}") with CAP_DAC_READ_SEARCH alone"
if [ -d /run/systemd/system ]; then
	limits=/usr/lib/systemd/system/hyperi-agent.service.d/old-systemd.conf
	systemd=$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
	if [ "${systemd}" -ge 239 ]; then
		[ ! -e "${limits}" ] || fail "systemd ${systemd} has the limits of an older one"
	elif [ "${systemd}" -ge 231 ]; then
		grep -q '^SystemCallFilter=~.*@mount' "${limits}" || fail "systemd ${systemd} denies no system calls"
	fi
	if [ "${systemd}" -lt 235 ]; then
		# Anyone who can run it can read every file.
		[ "$(stat -c '%a %U %G' /usr/bin/hyperi-agent)" = "750 root hyperi-agent" ] || fail "other users can run the program that holds the capability"
	fi
	echo "ok: the unit has the limits systemd ${systemd} knows"
fi
wait_for "grep -q 'only root reads this' ${out}" "the agent reads a root-only log"
wait_for "grep -q '\"tls.summary\"' ${out}" "the TLS checks report"
grep '"tls.summary"' "${out}" | grep -E '"status_code":"(untrusted|error|profile_error)"|"checks":0[,}]' >&2 && fail "the TLS checks of a package install judged nothing"
echo "ok: the TLS checks judge the host's settings"

if [ -d /run/systemd/system ]; then
	sleep 12
	[ "$(agent_pid)" = "${pid}" ] || fail "the watchdog restarted the agent"
	echo "ok: the watchdog kept the agent through 12 s"
fi

# A stand-in for a collector, which writes down what it is sent and never answers.
collector="$(mktemp -d)/collector"
printf '[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=collector\n[ext]\nsubjectAltName=IP:127.0.0.1\n' >"${collector}.cnf"
openssl ecparam -name secp384r1 -genkey -noout -out "${collector}.key"
openssl req -x509 -new -sha384 -days 2 -key "${collector}.key" -config "${collector}.cnf" -out "${collector}.pem"
install -m 0644 "${collector}.pem" /etc/hyperi-agent/collector.pem
# s_server ends when its input does, and a pipe opened to be written as well never does.
mkfifo "${collector}.in"
openssl s_server -quiet -accept 4318 -cert "${collector}.pem" -key "${collector}.key" <>"${collector}.in" >"${collector}.out" 2>&1 &
collector_pid=$!
trap 'kill "${collector_pid}" 2>/dev/null || true' EXIT
printf 'metrics:\n  interval_secs: 10\n  otlp:\n    endpoint: https://127.0.0.1:4318\n    protocol: http\n    timeout_ms: 1000\n    tls: { profile: public-web, extra_ca: [/etc/hyperi-agent/collector.pem] }\n' >>/etc/hyperi-agent/agent.yaml

# A reload re-reads the config in the running agent, which keeps its PID.
if [ -d /run/systemd/system ]; then
	systemctl reload hyperi-agent || fail "the reload failed"
else
	rc-service hyperi-agent reload || fail "the reload failed"
fi
sleep 3
[ "$(agent_pid)" = "${pid}" ] || fail "the reload replaced the agent"
echo "ok: a reload keeps the agent running"
kill -0 "${collector_pid}" || {
	cat "${collector}.out" >&2
	fail "the stand-in collector has ended"
}
metrics="system.cpu.time system.memory.usage"
# Loop and memory devices have no device behind them, and the agent leaves them out.
for device in /sys/block/*/device; do
	[ ! -e "${device}" ] || metrics="system.cpu.time system.memory.usage system.disk.io"
done
# A container with no service manager as its process 1 is no host, so the agent leaves these out.
[ ! -d /run/systemd/system ] || metrics="${metrics} system.filesystem.usage system.network.io system.process.count"
for metric in ${metrics}; do
	# One metric's name can open another's.
	wait_for "LC_ALL=C grep -aqE '${metric}([^._a-z]|\$)' ${collector}.out" "the reloaded agent measures ${metric} in its sandbox"
done
trap - EXIT
kill "${collector_pid}" || fail "the stand-in collector has ended"
rm -r "${collector%/*}"

slow=/run/systemd/system/hyperi-agent.service.d/slow.conf
if [ -d /run/systemd/system ]; then
	# The restart takes long enough for the upgrade to find the agent still starting.
	printf '[Service]\nExecStartPost=/bin/sleep 60\n' >"${slow}"
	systemctl daemon-reload
fi
kill -9 "${pid}"
wait_for "p=\$(agent_pid); [ \"\$p\" -gt 0 ] && [ \"\$p\" != ${pid} ]" "the service restarts a killed agent"

# Installs the package in folder $1 over the one there, as the package manager does an upgrade or a rollback.
replace_with() {
	if command -v dpkg >/dev/null; then
		dpkg -i "$1/hyperi-agent_$(dpkg --print-architecture).deb"
	elif command -v rpm >/dev/null; then
		rpm -U --oldpackage "$1/hyperi-agent.${arch}.rpm"
	else
		apk add --allow-untrusted "$1/hyperi-agent_${arch}.apk"
	fi
}

service() {
	if [ -d /run/systemd/system ]; then
		systemctl "$1" hyperi-agent
	else
		rc-service hyperi-agent "$1"
	fi
}

# shellcheck disable=SC2016 # wait_for evaluates it.
running='[ "$(agent_pid)" -gt 0 ] && { [ ! -d /run/systemd/system ] || systemctl is-active --quiet hyperi-agent; }'

pid=$(agent_pid)
if [ -d /run/systemd/system ]; then
	[ "$(systemctl show -p ActiveState hyperi-agent)" = ActiveState=activating ] || fail "the agent was up before the upgrade"
	rm "${slow}"
fi
replace_with "${next}" || fail "the upgrade failed"
wait_for "${running}" "the service runs after an upgrade"
[ "$(agent_pid)" != "${pid}" ] || fail "the upgrade left the old agent running"
echo "ok: an upgrade restarts a service that is still starting"

service stop
if [ -d /run/systemd/system ]; then systemctl disable hyperi-agent; else rc-update del hyperi-agent default; fi
replace_with "${pkgs}" || fail "the upgrade of a disabled service failed"
sleep 3
[ "$(agent_pid)" = 0 ] || fail "the upgrade started a service the site had stopped"
if [ -d /run/systemd/system ]; then
	[ "$(systemctl is-enabled hyperi-agent)" = disabled ] || fail "the upgrade enabled a service the site had disabled"
	systemctl enable hyperi-agent
	systemctl mask hyperi-agent
	replace_with "${next}" || fail "the upgrade of a masked service failed"
	[ "$(systemctl is-enabled hyperi-agent)" = masked ] || fail "the upgrade unmasked the service"
	systemctl unmask hyperi-agent
	replace_with "${pkgs}" || fail "the upgrade of an unmasked service failed"
else
	rc-update show default | grep -q hyperi-agent && fail "the upgrade enabled a service the site had disabled"
	rc-update add hyperi-agent default
fi
echo "ok: an upgrade leaves a stopped, disabled or masked service as it is"

service start
wait_for "${running}" "the service starts again"
if [ -d /run/systemd/system ]; then
	broken=/run/systemd/system/hyperi-agent.service.d/broken.conf
	printf '[Service]\nExecStartPre=/bin/false\n' >"${broken}"
else
	broken=/etc/conf.d/hyperi-agent
	echo 'rc_need="no-such-service"' >"${broken}"
	# OpenRC passes over a file changed in the second its dependency cache was made.
	rc-update -u
fi
upgrade=$(mktemp)
if ! replace_with "${next}" >"${upgrade}" 2>&1; then
	cat "${upgrade}" >&2
	fail "a service that will not start failed the upgrade"
fi
grep -q 'the service did not restart' "${upgrade}" || fail "the upgrade does not say the service did not restart: $(cat "${upgrade}")"
if command -v dpkg >/dev/null && [ -n "$(dpkg --audit)" ]; then fail "the upgrade left the package half installed: $(dpkg --audit)"; fi
rm -f "${broken}" "${upgrade}"
if [ -d /run/systemd/system ]; then systemctl daemon-reload; else rc-update -u; fi
service restart
wait_for "${running}" "an upgrade whose service will not start succeeds with a warning"

if command -v dpkg >/dev/null; then
	dpkg -L hyperi-agent
elif command -v rpm >/dev/null; then
	rpm -ql hyperi-agent
else
	apk info -L hyperi-agent
fi >"${out}.files"
for file in LICENSE THIRD-PARTY-NOTICES; do
	grep -q "/hyperi-agent/${file}\$" "${out}.files" || fail "the package has no ${file}"
done
rm -f "${out}.files"
echo "ok: the package has the agent's licence and its crates' notices"

if command -v dpkg >/dev/null; then
	dpkg -r hyperi-agent
elif command -v rpm >/dev/null; then
	rpm -e hyperi-agent
else
	apk del hyperi-agent
fi
[ ! -e /usr/bin/hyperi-agent ] || fail "the removal left the binary"
pidof hyperi-agent >/dev/null && fail "the removal left the agent running"
[ -f /etc/hyperi-agent/agent.yaml ] || fail "the removal took the site config"
echo "ok: the removal stopped the agent and kept the config"

# install.sh takes off what the package manager keeps, and names what may not have been sent.
HYPERI_AGENT_URL="${pkgs}" sh "${pkgs}/install.sh" || fail "the install over the kept config failed"
wait_for "${running}" "the service runs after a reinstall"
cp /etc/hyperi-agent/agent.yaml /etc/hyperi-agent/collector.pem /root/
rm /etc/hyperi-agent/agent.yaml
service stop
[ "$(agent_pid)" = 0 ] || fail "the service didn't stop once its config was gone"
cp /root/agent.yaml /etc/hyperi-agent/
mkdir -p /var/lib/hyperi-agent/spool
echo "not sent" >/var/lib/hyperi-agent/spool/0.q
: >/var/lib/hyperi-agent/spool/1.q
# A site can put its state_dir inside the agent's own folders.
mkdir -p /var/lib/hyperi-agent/site/spool /etc/hyperi-agent/spool
echo "not sent" >/var/lib/hyperi-agent/site/spool/0.q
echo "not sent" >/etc/hyperi-agent/spool/0.q
removal=$(mktemp)

# A package manager that fails, as one another run has locked does, stops the removal before anything goes.
stubs=$(mktemp -d)
for tool in dpkg rpm apk; do
	real=$(command -v "${tool}") || continue
	# shellcheck disable=SC2016 # the stub expands it.
	printf '#!/bin/sh\ncase "$1" in -e | del | --remove | --purge) exit 2 ;; esac\nexec %s "$@"\n' "${real}" >"${stubs}/${tool}"
	chmod +x "${stubs}/${tool}"
done
if PATH="${stubs}:${PATH}" sh "${pkgs}/install.sh" --uninstall >"${removal}" 2>&1; then
	fail "the removal went on without the package manager: $(cat "${removal}")"
fi
grep -q "couldn't remove hyperi-agent" "${removal}" || fail "the removal doesn't say the package manager failed: $(cat "${removal}")"
for file in /usr/bin/hyperi-agent /etc/hyperi-agent/agent.yaml; do
	[ -f "${file}" ] || fail "a failed package removal took ${file}"
done
id hyperi-agent >/dev/null || fail "a failed package removal took the user"
rm -r "${stubs}"
echo "ok: --uninstall stops with everything in place when the package manager fails"

# A folder that can't be searched may hold records, so dpkg's purge, which takes it whole, isn't run.
if command -v dpkg >/dev/null; then
	stubs=$(mktemp -d)
	# shellcheck disable=SC2016 # the stub expands it.
	printf '#!/bin/sh\n[ "$1" != /etc/hyperi-agent ] || exit 1\nexec %s "$@"\n' "$(command -v find)" >"${stubs}/find"
	chmod +x "${stubs}/find"
	if PATH="${stubs}:${PATH}" sh "${pkgs}/install.sh" --uninstall >"${removal}" 2>&1; then
		fail "the removal went on past a folder it couldn't search: $(cat "${removal}")"
	fi
	[ -s /var/lib/hyperi-agent/spool/0.q ] || fail "a failed search took what wasn't sent"
	rm -r "${stubs}"
	echo "ok: --uninstall keeps everything in a folder it can't search"
fi

# A repo entry of the site's own that uses our key.
site="" own=""
if [ -d /etc/apt/sources.list.d ]; then
	site=/etc/apt/sources.list.d/site.list own=/etc/apt/sources.list.d/hyperi-agent.list key=/etc/apt/keyrings/hyperi-packages.asc
	entry="deb [signed-by=${key}] https://mirror.example/apt stable main"
elif [ -d /etc/zypp/repos.d ] || [ -d /etc/yum.repos.d ]; then
	folder=/etc/yum.repos.d
	[ ! -d /etc/zypp/repos.d ] || folder=/etc/zypp/repos.d
	site=${folder}/site.repo own=${folder}/hyperi-agent.repo key=/etc/pki/rpm-gpg/RPM-GPG-KEY-hyperi-agent
	entry="[site]
baseurl=https://mirror.example/rpm
enabled=0
gpgkey=file://${key}"
fi
if [ -n "${site}" ]; then
	mkdir -p "$(dirname "${key}")"
	for file in "${site}" "${own}"; do echo "${entry}" >"${file}"; done
	echo "a key" >"${key}"
fi

mirror=https://mirror.example/agent
if [ -f /etc/apk/repositories ]; then
	cp /etc/apk/repositories /root/repositories
	echo "${mirror}/apk/release" >>/etc/apk/repositories
fi
HYPERI_AGENT_REPO="${mirror}//" sh "${pkgs}/install.sh" --uninstall >"${removal}" 2>&1 || fail "the clean removal failed: $(cat "${removal}")"
if [ -f /etc/apk/repositories ]; then
	cmp /root/repositories /etc/apk/repositories || fail "the removal left the entry of a mirror, or took another"
	rm /root/repositories
fi
kept="/etc/hyperi-agent/spool/0.q /var/lib/hyperi-agent/site/spool/0.q /var/lib/hyperi-agent/spool/0.q ${out}"
for file in ${kept}; do
	grep -qxF "${file}" "${removal}" || fail "the removal doesn't name ${file}: $(cat "${removal}")"
done
found=$(find /etc/hyperi-agent /var/lib/hyperi-agent /var/log/hyperi-agent -type f | sort | tr '\n' ' ')
[ "${found}" = "${kept} " ] || fail "the removal kept other than what may hold records: ${found}"
for folder in /etc/hyperi-agent /var/lib/hyperi-agent /var/log/hyperi-agent; do
	[ "$(stat -c '%a %u' "${folder}")" = "700 0" ] || fail "what stays in ${folder} isn't root's alone"
done
echo "ok: --uninstall keeps the files that may hold records and names them"
if [ -n "${site}" ]; then
	[ ! -e "${own}" ] || fail "the removal left our repo entry"
	[ -f "${site}" ] && [ -f "${key}" ] || fail "the removal took the site's repo entry or the key it uses"
	rm "${site}"
fi

mkdir -p /etc/hyperi-agent
cp /root/agent.yaml /root/collector.pem /etc/hyperi-agent/
HYPERI_AGENT_URL="${pkgs}" sh "${pkgs}/install.sh" || fail "the install over kept records failed"
wait_for "${running}" "the service runs over the records an uninstall kept"
owners=$(find /var/lib/hyperi-agent /var/log/hyperi-agent -exec stat -c %U {} + | sort -u)
[ "${owners}" = hyperi-agent ] || fail "the reinstalled agent can't write all of its state and output, which is owned by ${owners}"
service stop
sh "${pkgs}/install.sh" --uninstall --purge || fail "the purge failed"
rm -f "${removal}" "${log}" /root/agent.yaml.new
as_before "a purge after a package install"
[ -z "${site}" ] || [ ! -e "${key}" ] || fail "the purge left a key no repo entry uses"
sh "${pkgs}/install.sh" --uninstall --purge || fail "a second purge failed"
as_before "a second purge"
# `apt purge` has postremove.sh alone.
if command -v dpkg >/dev/null; then
	mkdir -p /etc/hyperi-agent
	cp /root/agent.yaml /root/collector.pem /etc/hyperi-agent/
	replace_with "${pkgs}" || fail "the install before dpkg's own purge failed"
	wait_for "${running}" "the service runs before dpkg's own purge"
	# The site's mask doesn't keep the agent running.
	[ ! -d /run/systemd/system ] || systemctl mask hyperi-agent
	dpkg --purge hyperi-agent || fail "dpkg's own purge failed"
	[ ! -d /run/systemd/system ] || systemctl unmask hyperi-agent
	as_before "dpkg's own purge"
fi
mkdir -p /etc/hyperi-agent
mv /root/agent.yaml /etc/hyperi-agent/agent.yaml
mv /root/collector.pem /etc/hyperi-agent/collector.pem
echo "only root reads this" >"${log}"
chmod 0600 "${log}"

# The tarball, which a distro without a package takes. install.sh carries a throwaway key here, and
# fetches a file:// URL as it does a download, so its checks run.
rm -f /etc/os-release
echo 'ID=other' >/etc/os-release
name="hyperi-agent-linux-${arch}.tar.gz"
work=$(mktemp -d)
signed="${work}/signed"
mkdir -p "${signed}" "${work}/tree" "${work}/other"
cp "${pkgs}/${name}" "${signed}/"
(cd "${signed}" && sha384sum "${name}" >SHA384SUMS)
# GnuPG before 2.1 can't check HyperI's Ed25519 key, so there the update key's signature has to pass.
is_old=false
case "$(gpg --version | sed -n '1s/.* //p')" in 1.* | 2.0.*) is_old=true ;; esac
for who in good bad; do
	mkdir -m 0700 "${work}/${who}"
	${is_old} || gpg --homedir "${work}/${who}" --batch --quiet --passphrase '' --quick-gen-key "${who}" ed25519 sign never
	openssl genrsa -out "${work}/${who}/rsa" 2048 2>/dev/null
done
sign() {
	rm -f "${signed}/SHA384SUMS.asc"
	if ${is_old}; then
		echo "a signature this gpgv can't check" >"${signed}/SHA384SUMS.asc"
	else
		gpg --homedir "${work}/$1" --batch --quiet --armor --detach-sign -o "${signed}/SHA384SUMS.asc" "${signed}/SHA384SUMS"
	fi
	openssl dgst -sha384 -sign "${work}/$1/rsa" "${signed}/SHA384SUMS" | openssl base64 -A >"${signed}/SHA384SUMS.sig"
}
key=none
${is_old} || key=$(gpg --homedir "${work}/good" --batch --export | base64 | tr -d '\n')
# With no awk, as some hosts have none and the install has to do without.
sed -e "/^packaging_key=\"/,/\"\$/c\\
packaging_key=${key}" -e "s|^update_key=.*|update_key=$(openssl rsa -in "${work}/good/rsa" -pubout -outform DER 2>/dev/null | openssl base64 -A)|" \
	"${pkgs}/install.sh" >"${work}/install.sh"
grep -q "^packaging_key=${key}\$" "${work}/install.sh" || fail "the test key isn't in its install.sh"

# Runs install.sh on download base $2, and passes when it stops with the message $1.
refuses() {
	if HYPERI_AGENT_URL="$2" sh "${work}/install.sh" >"${work}/refusal" 2>&1; then
		fail "install.sh went ahead: $1"
	fi
	grep -q "$1" "${work}/refusal" || fail "the refusal does not say '$1': $(cat "${work}/refusal")"
	[ ! -e /usr/bin/hyperi-agent ] || fail "the refused install left the binary"
	echo "ok: install.sh stops: $1"
}

sign bad
refuses "no good signature" "file://${signed}"
sign good
printf 'x' >>"${signed}/${name}"
refuses "doesn't match its signed checksum" "file://${signed}"
cp "${pkgs}/${name}" "${signed}/${name}"

# Root runs scripts from the unpacked folder, so another user must never own it.
tar -xzf "${pkgs}/${name}" -C "${work}/tree"
[ "$(stat -c '%u %g' "${work}/tree" "${work}/tree/postinstall.sh" | sort -u)" = "0 0" ] || fail "the tarball holds files that are not root's"
[ -f "${work}/tree/LICENSE" ] && [ -f "${work}/tree/THIRD-PARTY-NOTICES" ] || fail "the tarball has no licence files"
# shellcheck disable=SC2016 # preinstall.sh evaluates it.
printf 'echo "unpacked as uid $(stat -c %%u "$(dirname "$0")") $(stat -c %%u "$0")"\nexit 1\n' >"${work}/tree/preinstall.sh"
chown -R 1001:1001 "${work}/tree"
tar -czf "${work}/other/${name}" -C "${work}/tree" .
refuses "unpacked as uid 0 0" "${work}/other"

# The caller's curl settings, which would fail each download.
mkdir "${work}/caller"
echo 'max-filesize = 1' >"${work}/caller/.curlrc"
HOME="${work}/caller" HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh" >"${work}/install.out" 2>&1 || fail "the signed tarball did not install: $(cat "${work}/install.out")"
wait_for "${running}" "the service runs after a signed tarball install"
if [ -d /run/systemd/system ]; then
	grep -q 'its first records are delivered' "${work}/install.out" || fail "install.sh does not say the agent delivered: $(cat "${work}/install.out")"
	echo "ok: install.sh waits for the first records to be delivered"
fi
service stop
HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh" || fail "an install over a service the site had stopped failed"
[ "$(agent_pid)" = 0 ] || fail "the tarball's install started a service the site had stopped"
service start
wait_for "${running}" "an install over a stopped service leaves it for the site to start"
for file in LICENSE THIRD-PARTY-NOTICES; do
	[ -s "/usr/share/doc/hyperi-agent/${file}" ] || fail "the tarball install left out ${file}"
done
pid=$(agent_pid)
chmod 0750 /etc/hyperi-agent
chgrp hyperi-agent /etc/hyperi-agent
HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh" || fail "the tarball did not install over itself"
wait_for "${running}" "the service runs after a tarball upgrade"
[ "$(agent_pid)" != "${pid}" ] || fail "the tarball's upgrade left the old agent running"
[ "$(stat -c %a /etc/hyperi-agent)" = 750 ] || fail "the tarball's upgrade opened the site's config folder to everyone"
[ ! -e /usr/bin/hyperi-agent.new ] || fail "the tarball's upgrade left its copy"
echo "ok: a tarball upgrade restarts the service and leaves the config folder's mode"
# The site's mask doesn't keep the agent running.
[ ! -d /run/systemd/system ] || systemctl mask hyperi-agent
sh "${work}/install.sh" --uninstall --purge || fail "the tarball's removal failed"
[ ! -d /run/systemd/system ] || systemctl unmask hyperi-agent
for file in /usr/bin/hyperi-agent /usr/lib/systemd/system/hyperi-agent.service /usr/lib/systemd/system/hyperi-agent.service.d /etc/init.d/hyperi-agent /usr/share/doc/hyperi-agent; do
	[ ! -e "${file}" ] || fail "the tarball's removal left ${file}"
done
pidof hyperi-agent >/dev/null && fail "the tarball's removal left the agent running"
for folder in /etc/hyperi-agent /var/lib/hyperi-agent /var/log/hyperi-agent; do
	[ ! -e "${folder}" ] || fail "the tarball's removal left ${folder}"
done
id hyperi-agent >/dev/null 2>&1 && fail "the tarball's removal left the user"
echo "ok: a purge removes a tarball install, its config, state, logs and user"

# An agent that stops as it starts isn't running, though the service manager shows it so for a moment.
mkdir -p /etc/hyperi-agent
echo 'no_such_key: 1' >/etc/hyperi-agent/agent.yaml
if HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh" >"${work}/install.out" 2>&1; then
	fail "the install succeeded with a config the agent rejects"
fi
grep -q "but the service isn't running" "${work}/install.out" || fail "install.sh does not say the agent stopped: $(cat "${work}/install.out")"
if HYPERI_AGENT_URL="file://${signed}" sh "${work}/install.sh" >"${work}/install.out" 2>&1; then
	fail "a second run succeeded with the agent still down"
fi
# A licence file that can't be removed, here a folder, doesn't end the removal early.
rm /usr/share/doc/hyperi-agent/LICENSE
mkdir /usr/share/doc/hyperi-agent/LICENSE
sh "${work}/install.sh" --uninstall >"${work}/remove.out" 2>&1 || fail "the second removal failed"
grep -q "couldn't remove the licence files" "${work}/remove.out" || fail "the removal doesn't name the licence files it left"
grep -q "hyperi-agent is removed" "${work}/remove.out" || fail "a licence file that stays ended the removal early"
rm -r /usr/share/doc/hyperi-agent
echo "ok: install.sh fails when the agent doesn't stay running"
