# What the TLS checks read

Where each value of [the TLS checks](checks.md) comes from, and what stands in when a host sets none.

## Sources

The host's versions, cipher suites, key exchange groups and signature algorithms are read. For a service so are the public keys of its certificates.

### OpenSSL on Linux

- `system_default` in `/etc/pki/tls/openssl.cnf` or `/etc/ssl/openssl.cnf`, and what that file includes.
- OpenSSL 1.1 beside a later one has `/etc/ssl/openssl-1_1.cnf` where that is there.

### GnuTLS on Linux

- The crypto policy's `gnutls.config`, or `/etc/gnutls/config`.
- One with settings is `error` unless the distribution ships it so, on a release and a library version that were measured, because its lines add to lists that are inside the library. Comment lines, section names and spaces around the `=` make no difference.
- A setting in Ubuntu's `/var/lib/crypto-config/profiles/current/gnutls.conf` is `error` too.

### Windows

- Schannel's registry keys, with a group policy's suites and curves first.
- A version set nowhere has the default in Microsoft's table for that build. Windows 11 build 26300 goes by a handshake test of ours. TLS 1.0 and 1.1 are `not_set` on a later build.
- Suites turned off under Schannel's `Ciphers`, `Hashes` or `KeyExchangeAlgorithms` keys still count as on.

### macOS

- The values measured on that exact version, for URLSession and for LibreSSL. LibreSSL goes by its own version.
- From macOS 26 the versions are those of a program built with that release's SDK. One built with an older SDK can still offer TLS 1.0. No check looks at a single program.

### Services on Linux

- nginx, Apache and PostgreSQL, each with the config [discovery](services.md) finds or the one in `discover.overrides`.
- An installed service with no config that discovery can find is `not_found`, running or not, until an override names its config. For one discovery doesn't see at all, the agent looks for its process outside a container, run by root (or by `postgres` for PostgreSQL). With one it uses the config in `discover.overrides`, or is `not_found`. With none no record names the service, override or not.
- Where `/proc` is mounted with `hidepid` the agent can't see such a process.
- PostgreSQL that last started with a TLS setting or another config file on its command line has an `error` in each check of its config. The agent reads that command line from `postmaster.opts` in the data folder. [The live test](checks.md#live-test) still asks the server.
- Apache directives given with `-c` or `-C` aren't read, and neither is a second copy of a service started by hand. The live test connects only where the config serves TLS, and to PostgreSQL's port with TLS off, so it shows what they change there and no more.
- An Apache config that uses a macro (`Use`) has an `error` in each check, as the agent doesn't fill macros in.

## Unset values

- What a service leaves to OpenSSL has the host's value. With two versions of OpenSSL installed it is `not_set`, as nothing says which one the service loads.
- A value set nowhere on Linux is what a stock install of that release uses, from [the measured releases](../compliance/defaults/linux.yaml). On a version nobody has measured it is `not_set`.
- It is also `not_set` where the config names no crypto policy on Red Hat's distributions, Amazon Linux or openSUSE Leap 15.6, as the list is then the policy's. On Leap 16 that goes for GnuTLS alone.
- `PROFILE=SYSTEM` stands for the host's list where `ID` or `ID_LIKE` in `/etc/os-release` has `fedora`. Elsewhere it is `not_set`, as openSUSE's OpenSSL reads the name as `DEFAULT`.
- The agent doesn't read the rpm database of EL 8. Most of what nginx leaves to its defaults is `not_set` there, and so are Apache's versions.
- OpenSSL's security level isn't applied to the lists. TLS 1.0 and 1.1 count where a config or a default has them, though OpenSSL 3 rejects both at the level the distributions set.
- A word for many suites such as `HIGH` stays that word.
- A program that sets its own TLS isn't covered by the host's settings.
