# Service settings

Each definition names a service's config files, the key for each setting, how its value splits and what the service does when nothing sets it. The reader parses the format.

## From settings to facts

- Each block of the kind `each` names is judged alone where `when` holds. It has its own setting, or the nearest one round it, or the default. Blocks with the same values give one fact, whose method is `config` when a setting gave any of them.
- The last value of a key wins, unless `repeat` says each one counts. A setting in `over` wins over them all.
- The parts of a check are one list. A part with `suites` counts when a version it is for is on, or when the versions aren't known. One version that `names.yaml` doesn't have makes them so.

### Defaults and lists

- A default is the first row that fits. A row with a `release` is for one builder's package, as Red Hat's nginx differs from nginx.org's. A config's own `version` counts ahead of a package's, as two can be installed side by side.
- With no version, a default that has a `from` anywhere is `not_set`. So is a `library` row when the library's own isn't known. The parts that are known still count beside it.
- An empty value is `error`, or the same as none where `blank` says so.
- With TLS 1.3 off, a group or a signature counts only where its `tls12` in `names.yaml` lets it: not with `never`, nor with a later OpenSSL than the host's. With TLS 1.3 alone on, one doesn't count with `tls13: never`, nor from the OpenSSL its `tls13` names. A version nobody knows leaves it in. A list left with none is `error`. The same goes for an OS library, by version for OpenSSL alone.
- A list that names nothing is `error`. One of over 512 values or 1,024 words is `too_large`, and so is one of over 512 groups or signatures before any is dropped. A TLS version is spelled as the service takes it, so `TLS1.3` is `error`.
- A name in `library` stands for the library's own list. With `library_on` it does so where `ID` or `ID_LIKE` in `/etc/os-release` has one of those words, and it is `not_set` on the rest. openSUSE's OpenSSL takes `PROFILE=SYSTEM` for `DEFAULT`.
- A value goes to the judge as it was written. A keyword such as `HIGH` comes out as not recognised and never as a pass.

## Lists of names

A reader drops or passes over what the host's version of OpenSSL does. Where that version isn't known and versions differ, the check has an `error` beside its values.

A cipher list:

- It takes OpenSSL's own names letter for letter, and IANA's from 3.2. It passes over a suite of TLS 1.3. 1.1.0 took out the suites for export, single DES, Kerberos and fixed Diffie-Hellman keys.
- A suite after `!` or `-` is taken out. One after `!` can't come back.
- A class such as `!aNULL` or `-ECDHE+SHA1` takes out each of its suites, by `cipher_aliases` in `ssl/ssl_ciph.c`. `CBC` came with 3.0. `MEDIUM` has CCM8 from 3.2, and 3DES from 1.0.2i. A version has no letter here, so on 1.0.2 the suite stays and the check has an `error` beside it.
- A class the reader doesn't know adds `error` where the list has a suite. A word with a dash in it is a suite's name and never a class.

`Ciphersuites`, for TLS 1.3:

- It takes IANA's names in upper case with a `:` between them and no operators. A suite of an earlier version adds `error`, and so does a word that isn't all upper case, digits and `_`. Any other unknown word goes to the judge.

Groups and signatures:

- A known name the library lacks, or lacks in that spelling, makes it drop the whole list. The check is then `error` with no values. So is a name there twice, before 3.3 or with no version known.
- A `?` before the name, from 3.3, passes over one the library lacks. A name it has counts as any other does, so `?p-384:MLKEM1024` gives both. `*`, `/`, `-` and `DEFAULT` came with 3.5 for groups. Any mark twice, such as `**`, is `error`.
- A name in `names.yaml` that OpenSSL has only from a provider, such as `X25519Kyber768Draft00`, stays and adds `error`. A name nobody knows goes to the judge.
- `secp384r1` and `P-384` are one group. Before 3.0 OpenSSL has no `secp256r1`, `secp192r1`, `x25519`, `x448` or `ffdhe2048` and its like. It takes `P-256` and `X25519`.
- Signatures are IANA's names or a pair such as `ECDSA+SHA384`. Before 3.5 names are taken letter for letter, and from then on in any case.

## Files

- A config, each file it includes and each folder above them belong to root or to an account in `owners`, and nobody else can write to them. A certificate is read whoever owns it.
- Where the service has `owners`, that account has to be able to read a file it includes, through its groups or as anyone can. A file root and the agent alone can read is `permission_denied`.
- A certificate file counts for its first certificate, labelled `CERTIFICATE`, `X509 CERTIFICATE` or `TRUSTED CERTIFICATE`. Where that one can't be read it is `error`, whatever follows it.

### Includes

- An include is followed where it stands, up to 2,000 files, 16 MiB and 16 deep, with blocks up to 64 deep. The text Apache's variables add counts too. A file that is being read isn't read again from inside itself. Up to 32 copies of a service are read, and one more is `too_large`.
- A service whose config isn't found gives each check `not_found` while root or one of its `owners` runs one of its `processes` outside a container. hyperi-agent looks for one on Linux alone, and gives `not_found` for an installed service that is stopped too.
- An include or a certificate whose path has `..` in it is `error`, as what it names depends on the links before it.
- A pattern passes over a plain file where it needs a folder, and `[^x]` is `[!x]`. One with a backslash or a class such as `[[:digit:]]` is `error`.
- A pattern that matches nothing is no fault. Nor is a path that isn't there and that `IncludeOptional` or `include_if_exists` names. Any other is.
- A part that wasn't read adds its reason to each check, beside the values that were set. PostgreSQL takes nothing from any of its files where one has a line it can't read, so there the reason stands by itself. No default stands in then, and nothing is `off`, as that part could say otherwise.

| Reason | When |
|---|---|
| `not_found` | The config, a file it includes or a certificate isn't there |
| `permission_denied` | The reader or the service's `owners` may not read it |
| `untrusted` | Someone else owns it or can write to it |
| `too_large` | It's past a limit on size, number or depth |
| `timeout` | The scan had read services for 45 seconds |
| `not_set` | It's a default nobody knows. Its method is `default` |
| `error` | A loop, a variable in a path, an `unread` setting, the rest |

Then read the [rules for nginx, Apache and PostgreSQL](format-rules.md).

## OpenSSL's own config

A row in `defaults/linux.yaml` gives a check its values when the host's config has the same commands for it, in any order and with the names in any case. `Curves` and `ECDHParameters` are `Groups`. OpenSSL drops what is before the first dot, so `TLS.MinProtocol` and `DTLS.MinProtocol` are both `MinProtocol`. Only a `MinProtocol` or `MaxProtocol` of `DTLSv1` or `DTLSv1.2` is left out.

| Check | Commands that count |
|---|---|
| `tls.versions` | `MinProtocol`, `MaxProtocol`, `CipherString` |
| `tls.ciphers` | those three, `Ciphersuites`, `SignatureAlgorithms` |
| `tls.groups` | `Groups`, `MaxProtocol`, `CipherString` |
| `tls.signatures` | `SignatureAlgorithms`, `MinProtocol`, `CipherString` |

The older `Protocol` counts for all four, as it turns versions on and off.

The fact's method is `default` when none of them is set. With no row that fits, the names the config gives go to the judge, and what it leaves to the library is `not_set`. For GnuTLS every line counts for every check, less comments and `[section]` lines. A GnuTLS config no row has is `error`, as its settings add to and take from lists only the library holds. One with no settings and no row is `not_set`.

## Where a service listens

`live` is for the live test alone. The words of `address` are the addresses. `word` keeps to the uses that have that word, or to all of them where `ssl on` turns TLS on. An address with no port has each one in `ports`, else `port`. With no address and no `word`, each of `ports` is one, else `port`.

`*`, `_default_`, `0.0.0.0` and `localhost` take the address of the entry in `ports` for that port, else 127.0.0.1. `::` is `::1`. Any other address counts when it is the host's own. A name is never looked up. The client asks for the first word of `name` where that is a plain host name. A service with no process running isn't asked, as another program can have its port.

A version, suite or group one address takes and the config leaves out stands, whatever another address did. A test that didn't run to its end never says a version was rejected. Versions are told with no config to read too, and with several lists where one of them isn't in any.

## In a site's own check

A site's check can name a service in place of a file and a format:

```yaml
- id: site.pg-log-connections
  title: PostgreSQL logs connections
  target: PostgreSQL
  read: { setting: { service: postgresql, key: log_connections, default: "off" } }
  want: { none_of: ["", of, "off", f, fa, fal, fals, "false", "n", "no", "0"] }
```

The check gets every value the key is given, with one space between its words. It doesn't matter which block has it, unless that is an `IfDefine` that never holds. `none_of` lists the spellings of off, as a newer PostgreSQL has other words for on. PostgreSQL doesn't start with a word it doesn't know, so the list needs no misspelt one.

A `section` keeps to the blocks of that name, such as `server`. It is `error` for a service with no blocks, such as PostgreSQL. A key can hold the first words of the value too, as in `ssl_conf_command Options`. A key that starts with `include`, such as `IncludeOptional` or `include_dir`, is `error`, as what it includes stands in its place. Several copies of a service count together. A service that isn't installed is `not_found`.
