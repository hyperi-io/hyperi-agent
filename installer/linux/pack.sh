#!/bin/sh
# Project:   hyperi-agent
# File:      installer/linux/pack.sh
# Purpose:   Packs each built binary as a deb, rpm, apk and tarball, beside a stamped install.sh
#
# License:   Apache-2.0 - HYPERI PTY LIMITED
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Run from the repo root with nfpm on the path: pack.sh <version> <binary folder> <out folder> <channel>.
# The binaries are named hyperi-agent-x86_64 and hyperi-agent-aarch64, and either may be absent.
# Each has an SBOM beside it, hyperi-agent-<arch>.cdx.json, which is copied out with the packages.
# The folder also holds THIRD-PARTY-NOTICES, the licences of the linked crates, for every package.
set -eu

version="${1:?the version}"
bin="${2:?the binary folder}"
out="${3:?the out folder}"
channel="${4:?the release channel}"
here=installer/linux

# The download base follows the release channel, as msi.yml's feed does.
downloads=https://downloads.hyperi.io/hyperi-agent
[ "${channel}" = release ] || downloads="${downloads}/${channel}"

mkdir -p "${out}"
for arch in x86_64 aarch64; do
	binary="${bin}/hyperi-agent-${arch}"
	[ -f "${binary}" ] || continue
	mkdir -p target/package
	install -m 0755 "${binary}" target/package/hyperi-agent
	install -m 0644 LICENSE "${bin}/THIRD-PARTY-NOTICES" target/package/
	goarch=amd64
	[ "${arch}" = aarch64 ] && goarch=arm64
	for format in deb rpm apk; do
		case "${format}" in
		deb) name="hyperi-agent_${goarch}.deb" ;;
		rpm) name="hyperi-agent.${arch}.rpm" ;;
		*) name="hyperi-agent_${arch}.apk" ;;
		esac
		VERSION="${version}" ARCH="${goarch}" nfpm package --config "${here}/nfpm.yaml" --packager "${format}" --target "${out}/${name}"
	done
	tmp=$(mktemp -d)
	cp target/package/hyperi-agent target/package/LICENSE target/package/THIRD-PARTY-NOTICES "${tmp}/"
	cp "${here}/hyperi-agent.service" "${here}/hyperi-agent.openrc" "${here}/preinstall.sh" "${here}/postinstall.sh" "${tmp}/"
	tar --owner=0 --group=0 --numeric-owner -czf "${out}/hyperi-agent-linux-${arch}.tar.gz" -C "${tmp}" .
	cp "${bin}/hyperi-agent-${arch}.cdx.json" "${out}/hyperi-agent-linux-${arch}.cdx.json"
	rm -rf "${tmp}"
done
sed -e "s|@DOWNLOADS@|${downloads}|" -e "s|@CHANNEL@|${channel}|" "${here}/install.sh" >"${out}/install.sh"
# install.sh reads SHA384SUMS, and copies saved from v0.3.9 or before read SHA256SUMS.
sums=$(mktemp -d)
(cd "${out}" && sha384sum -- * >"${sums}/SHA384SUMS" && sha256sum -- * >"${sums}/SHA256SUMS")
mv "${sums}/SHA384SUMS" "${sums}/SHA256SUMS" "${out}/"
rmdir "${sums}"
