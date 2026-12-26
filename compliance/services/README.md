# Service settings

A file in `services/` tells any reader how one service is set, for TLS or for a rule of another kind. The reader knows the file formats. The file says which key holds what, how its value splits and what the service does when nothing sets it.

## From settings to facts

- Each block of the kind `each` names is judged alone where `when` holds. It has its own setting, or the nearest one round it, or the default. Blocks with the same values give one fact, whose method is `config` when a setting gave any of them.
- The last value of a key wins, unless `repeat` says each one counts. A setting in `over` wins over them all.
- The parts of a check are one list. A part with `suites` counts when a version it is for is on, or when the versions aren't known. One version that `names.yaml` doesn't have makes them so.
- A default is the first row that fits. A row with a `release` is for one builder's package, as Red Hat's nginx differs from nginx.org's. Two versions can be installed side by side, so a config's own `version` counts ahead of a package's. With no version, one that has a `from` anywhere is `not_set`, and so is a `library` row when the library's own isn't known. The parts that are known still count beside it.
- With TLS 1.3 off, a group or a signature counts only where its `tls12` in `names.yaml` lets it: not with `never`, nor with a later OpenSSL than the host's. A list left with none is `error`. The same goes for an OS library, by version for OpenSSL alone.
- A cipher suite named after `!` or `-` is taken out of the list, and one after `!` can't come back. A list left with none is `error`. The other words after those signs are left out.
- A name in `library` stands for the library's own list. With `library_on` it does so on those distributions alone, as openSUSE's OpenSSL takes `PROFILE=SYSTEM` for `DEFAULT`, and it is `not_set` on the rest.
- A value goes to the judge as it was written, so a keyword such as `HIGH` comes out as not recognised, and never as a pass.

## Files

- A config, each file it includes and each folder above them belong to root or to an account in `owners`, and nobody else can write to them. A certificate is read whoever owns it.
- An include is followed where it stands, up to 2,000 files, 16 MiB and 16 deep. A file that is being read isn't read again from inside itself.
- A service whose config isn't found gives each check `not_found` while root or one of its `owners` runs one of its `processes` outside a container. hyperi-agent looks for one on Linux alone.
- An include or a certificate whose path has `..` in it is `error`, as what it names depends on the links before it.
- A pattern that matches nothing is no fault, nor is a path that `IncludeOptional` or `include_if_exists` names. Any other path that isn't there is.
- A part that wasn't read adds its reason to each check, beside the values that were set. No default stands in then, and nothing is `off`, as that part could say otherwise.

| Reason | When |
|---|---|
| `not_found` | The config, a file it includes or a certificate isn't there |
| `permission_denied` | The reader may not open it, or list its folder |
| `untrusted` | Someone else owns it or can write to it |
| `too_large` | It's past a limit on size, number or depth |
| `not_set` | It's a default nobody knows. Its method is `default` |
| `error` | A loop, a variable in a path, an `unread` setting, the rest |

## What each format adds

In nginx's format a relative path starts at the config's folder. A key of two or three words matches the start of the value, and any use of the first word replaces all those round it. `443`, `*:443` and `0.0.0.0:443` are one address for `listener`. With no version, both a server's own settings and its default server's count.

In Apache's a relative path starts at `ServerRoot`, or at the config's folder with none. `IfModule` for `mod_ssl` holds, and its opposite never does. Where `flags` finds the names Apache starts with, an `IfDefine` for one of them holds, and one for the opposite never does. Any other name may be on the command line, so its block counts beside the rest and `!NAME` holds. A `Define` in a block that may not apply leaves its name with no known value.

A value in any other `If` block, or in a block for a folder, a path or a file, counts beside the one it would replace. What stands outside every host is a host too where `SSLEngine` turns TLS on there. A `.htaccess` file isn't read.

In PostgreSQL's a relative include starts at the folder of the file that names it. `postgresql.auto.conf` is read last, from the data folder. A `folder` that holds none of the file `version` names isn't one. An empty value is the same as none.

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

`*`, `0.0.0.0` and `localhost` are 127.0.0.1, and `::` is `::1`. Any other address counts when it is the host's own. A name is never looked up. The client asks for the first word of `name` where that is a plain host name.

## In a site's own check

A site's check can name a service in place of a file and a format:

```yaml
- id: site.pg-log-connections
  title: PostgreSQL logs connections
  target: PostgreSQL
  read: { setting: { service: postgresql, key: log_connections, default: "off" } }
  want: { one_of: ["on", "true", "yes", "1"] }
```

The check gets every value the key is given, in whatever block, with one space between its words. A `section` keeps to the blocks of that name, such as `server`. A key can hold the first words of the value too, as in `ssl_conf_command Options`. Several copies of a service count together. A service that isn't installed is `not_found`.
