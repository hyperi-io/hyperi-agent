# Service settings

A file in `services/` tells any reader how one service is set, for TLS or for a rule of another kind. The reader knows the file formats. The file says which key holds what, how its value splits and what the service does when nothing sets it.

## From settings to facts

- Each block of the kind `each` names is judged alone where `when` holds. It has its own setting, or the nearest one round it, or the default. Blocks with the same values give one fact, whose method is `config` when a setting gave any of them.
- The last value of a key wins, unless `repeat` says each one counts. A setting in `over` wins over them all.
- The parts of a check are one list. A part with `suites` counts when a version it is for is on, or when the versions aren't known. One version that `names.yaml` doesn't have makes them so.
- A default is the first row that fits. A row with a `release` is for one builder's package, as Red Hat's nginx differs from nginx.org's. Two versions can be installed side by side, so a config's own `version` counts ahead of a package's. With no version, one that has a `from` anywhere is `not_set`, and so is a `library` row when the library's own isn't known. The parts that are known still count beside it.
- With TLS 1.3 off, a group or a signature counts only where its `tls12` in `names.yaml` lets it: not with `never`, nor with a later OpenSSL than the host's. A list left with none is `error`. The same goes for an OS library, by version for OpenSSL alone.
- A list that names nothing is `error`, and one of over 512 values or 1,024 words is `too_large`. A TLS version is spelled as the service takes it, so `TLS1.3` is `error`.
- A name in `library` stands for the library's own list. With `library_on` it does so on those distributions alone, as openSUSE's OpenSSL takes `PROFILE=SYSTEM` for `DEFAULT`, and it is `not_set` on the rest.
- A value goes to the judge as it was written, so a keyword such as `HIGH` comes out as not recognised, and never as a pass.

## Lists of names

What OpenSSL doesn't take in a list it drops or passes over, and so does a reader, by the version of the host's OpenSSL. Where that isn't known and versions differ, the check has an `error` beside its values.

- A cipher list takes OpenSSL's own names letter for letter, and IANA's from 3.2. 1.1.0 took out the suites for export, single DES, Kerberos and fixed Diffie-Hellman keys. A suite after `!` or `-` is taken out, and one after `!` can't come back. A class, such as `!aNULL` or `-ECDHE+SHA1`, takes out each of its suites, by `cipher_aliases` in `ssl/ssl_ciph.c`. `CBC` came with 3.0, and `MEDIUM` has CCM8 from 3.2. A class the reader doesn't know adds `error` where the list has a suite. A word with a dash in it is a suite's name and never a class.
- `Ciphersuites`, for TLS 1.3, takes IANA's names in upper case with a `:` between them, and no operators. Any other word adds `error`.
- A group or a signature the library lacks makes it drop the whole list, so the check is `error`. A `?` before the name, from 3.3, passes over that one. `*`, `/` and `-` came with 3.5, and any mark twice, such as `**`, is `error`. So is a group that is there twice, before 3.3.
- Groups are `secp384r1` or `P-384`. Signatures are IANA's names or a pair such as `ECDSA+SHA384`. Before 3.5 each is taken letter for letter, and from then on in any case.

## Files

- A config, each file it includes and each folder above them belong to root or to an account in `owners`, and nobody else can write to them. A certificate is read whoever owns it.
- Where the service has `owners`, that account has to be able to read a file it includes, through its groups or as anyone can. A file root and the agent alone can read is `untrusted`.
- A certificate file counts for its first certificate, labelled `CERTIFICATE`, `X509 CERTIFICATE` or `TRUSTED CERTIFICATE`. Where that one can't be read it is `error`, whatever follows it.
- An include is followed where it stands, up to 2,000 files, 16 MiB and 16 deep, with blocks up to 64 deep. The text Apache's variables add counts too. A file that is being read isn't read again from inside itself. Up to 32 copies of a service are read, and one more is `too_large`.
- A service whose config isn't found gives each check `not_found` while root or one of its `owners` runs one of its `processes` outside a container. hyperi-agent looks for one on Linux alone.
- An include or a certificate whose path has `..` in it is `error`, as what it names depends on the links before it.
- A pattern passes over a plain file where it needs a folder, and `[^x]` is `[!x]`. One that matches nothing is no fault, nor is a path that `IncludeOptional` or `include_if_exists` names. Any other path that isn't there is.
- A part that wasn't read adds its reason to each check, beside the values that were set. PostgreSQL takes nothing from any of its files where one has a line it can't read, so there the reason stands by itself. No default stands in then, and nothing is `off`, as that part could say otherwise.

| Reason | When |
|---|---|
| `not_found` | The config, a file it includes or a certificate isn't there |
| `permission_denied` | The reader may not open it, or list its folder |
| `untrusted` | Someone else owns it or can write to it |
| `too_large` | It's past a limit on size, number or depth |
| `timeout` | The scan had read services for 45 seconds |
| `not_set` | It's a default nobody knows. Its method is `default` |
| `error` | A loop, a variable in a path, an `unread` setting, the rest |

## What each format adds

In nginx's format a relative path starts at the config's folder. A backslash stays unless a quote or another backslash follows it, a pattern with one in it is `error`, and so is text right after a closing quote.

A key of two or three words matches the start of the value, and any use of the first word replaces all those round it. `443`, `*:443` and `0.0.0.0:443` are one address for `listener`, an address alone has port 80, and `8443-8445` is three. One with a word of `datagram` is for UDP and shares no address with TCP. With `ssl on` a server turns TLS on at each address it has, for every server there. With no version, a server's settings and its default server's both count.

nginx gives a connection the groups of the listener's default server. Each server's own are judged too.

In Apache's a relative path starts at `ServerRoot`, or at the config's folder with none. An include of a folder takes every file under it, one that starts with a dot too. A line that ends in a backslash goes on in the next, a comment as well.

`IfModule` for `mod_ssl` holds, and its opposite never does. A `LoadModule` for it in the opposite, or after a block that has a TLS setting, adds `error` to each check, as Apache reads such blocks in order. Where `flags` finds the names Apache starts with, an `IfDefine` for one of them holds, and one for the opposite never does. What a block that never holds includes, defines or sets as `ServerRoot` changes nothing for a TLS check. Any other name may be on the command line, so its block counts beside the rest and `!NAME` holds. A `Define` in a block that may not apply leaves its name with no known value.

A value in any other `If` block, or in a block for a folder, a path or a file, counts beside the one it would replace. What stands outside every host is a host too where `SSLEngine` turns TLS on there. No `.htaccess` is read.

A host's first `SSLCertificateFile` replaces the first of the server round it, and so do its second and third. The server's fourth stays.

`curve_in` is for Apache: the first certificate file of a host sets its one group where it holds `EC PARAMETERS`. With no other setting for groups, the check is `error`.

In PostgreSQL's a relative include starts at the folder of the file that names it. `postgresql.auto.conf` is read last, from the data folder. A `folder` that holds none of the file `version` names isn't one. Where the data folder has neither `postgresql.auto.conf` nor `PG_VERSION`, each check says `not_found`. A `data_directory` that isn't a whole path is `error`, and so is a line PostgreSQL can't read. An empty value is `error` as well, or the same as none where `blank` says so. A switch whose last value is in neither `is` nor `is_off` stops PostgreSQL's start, so it is `error`.

## OpenSSL's own config

A row in `defaults/linux.yaml` gives a check its values when the host's config has the same commands for it, in any order and with the names in any case. `Curves` and `ECDHParameters` are `Groups`.

| Check | Commands that count |
|---|---|
| `tls.versions` | `MinProtocol`, `MaxProtocol`, `CipherString` |
| `tls.ciphers` | those three, `Ciphersuites`, `SignatureAlgorithms` |
| `tls.groups` | `Groups`, `MaxProtocol`, `CipherString` |
| `tls.signatures` | `SignatureAlgorithms`, `MinProtocol`, `CipherString` |

The older `Protocol` counts for all four, as it turns versions on and off.

The fact's method is `default` when none of them is set. With no row that fits, the names the config gives go to the judge, and what it leaves to the library is `not_set`. For GnuTLS every line counts for every check, less comments and `[section]` lines. A GnuTLS config no row has is `error`, as its settings add to and take from lists only the library holds.

## Where a service listens

`live` is for the live test alone. The words of `address` are the addresses, and `word` keeps to the uses that have that word. An address with no port has each one in `ports`, else `port`. With no address given, each of `ports` is one.

`*`, `0.0.0.0` and `localhost` are 127.0.0.1, and `::` is `::1`. Any other address counts when it is the host's own. A name is never looked up. The client asks for the first word of `name` where that is a plain host name. A service with no process running isn't asked, as another program can have its port.

A version, suite or group one address takes and the config leaves out stands, whatever another address did. A test that didn't run to its end never says a version was rejected. Versions are told with no config to read too, and with several lists where one of them isn't in any.

## In a site's own check

A site's check can name a service in place of a file and a format:

```yaml
- id: site.pg-log-connections
  title: PostgreSQL logs connections
  target: PostgreSQL
  read: { setting: { service: postgresql, key: log_connections, default: "off" } }
  want: { one_of: ["on", "true", "yes", "1"] }
```

The check gets every value the key is given, in whatever block, with one space between its words. A `section` keeps to the blocks of that name, such as `server`, and is `error` for a service with no blocks, such as PostgreSQL. A key can hold the first words of the value too, as in `ssl_conf_command Options`. Several copies of a service count together. A service that isn't installed is `not_found`.
