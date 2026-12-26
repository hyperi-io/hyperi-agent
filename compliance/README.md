# Periodic checks

What hyperi-agent and the edge integrations share.

| File | Holds |
|---|---|
| `profiles/` | The built-in reporting profiles, `cnsa2` and `cnsa2-strict` |
| `names.yaml` | Each algorithm's IANA name, code point and other spellings |
| `checks.yaml` | The checks, by stable id |
| `defaults/` | What a stock OS uses, by the version measured |
| `services/` | Where a service keeps its settings |
| `compliance.json` | The five above, for a reporter with no YAML reader |
| `schema/` | JSON Schemas for the files, records and state |
| `cases/` | What a reader found, and the records it has to give |
| `config-cases/` | A service's files, and the facts a reader has to give |
| `examples/` | The product record |
| `readers.md` | What a reader may open |

In hyperi-agent, `uv run scripts/compliance.py` runs every file in `cases/` through a reference judge and checks `compliance.json`. An integration copies this folder from a release tag and never edits its copy.

## Two halves

A reporter has a reader and a judge, and only facts pass between them.

- The reader finds the settings and gives each value as the TLS stack spells it. It says why when it can't read one, and never guesses a default it has no source for.
- The judge takes facts, a profile, the time and the last state, and gives records.

A judge passes when each case gives the same records, whatever the key order and white space. They follow the first fact of each target and check, then the checks that went away in the order of `target/check`, then the summary.

## Facts

- An empty list passes only a check that wants `present: false`. A service with TLS off is `off`, a key set nowhere is `not_set`, and an uninstalled package has no values. A missing path or package database is `not_found`. In a site's check a key set to null or an empty list has one empty value.
- A setting is every value its key is given, in the file and each it includes. `default` stands in only when all were read. A line a reader can't take whole, such as one that ends in a backslash, gives what it could read and an `error`.
- A running service with a config that can't be read gives an unreadable fact, never none. A reason beside the values of a check says there may be more, so a name the profile requires is then never `missing`.
- Two facts on one target and check make one record, the worst: a failure, an unknown, a warning, a pass, then nothing to check. Of two unknowns a `not_set` is the lesser, of two warnings the one with the earlier date, and otherwise the first counts. A change in any is a change. Two OpenSSL versions on one host are two facts, and so are Windows' server and client settings.
- Live facts, one for each address asked, count as one with every value any of them has, and one that any config fact of the target and check has is no difference. One that didn't end, or is `too_large`, leaves it in part, and no version then counts as rejected.
- A default comes from `defaults/` by the version of the OS, or of the library where `by` says so. On Linux it's by both and the config it was measured with, as `services/README.md` says. Windows has no file, and its reporter holds them by build number. Those rows match number by number, so `9` fits 9.9 and not 90. A row by the OS or the library is for that exact version. No row is `not_set`.
- A package version has no epoch or distro revision, and is `unknown` where the package gives none. One that isn't plain numbers and dots is `unrecognized`, unless `none_of` lists it. `present` asks only whether the package is there.
- More than 512 values, a file over 4 MiB or a registry value over 256 KiB, is `too_large`.
- An OS target's id and name are in `checks.yaml`. A site's check has its own id as the target's, without `site.`.

## Profiles

A profile says what passes on each of `versions`, `ciphers`, `groups`, `signatures` and `certificates`:

```yaml
schema: 1
name: site-web
version: "2027.1"
extends: cnsa2
groups:
  allow: x25519
  until:
    - { name: secp256r1, date: "2027-06-30" }
```

- `allow` passes. `until` passes with a warning up to and including its date in UTC, then fails. `require` has to be there, and with `from` its absence is a warning before that date. A name in `require` passes with no need to be in `allow`. Any other name in `names.yaml` fails, and one it doesn't have is `unrecognized`.
- With `extends`, an axis adds to the base's, what it says of a name wins, and `replace: true` takes its place. An axis left out keeps the base's, or with no base sets nothing.
- A name is any spelling in `names.yaml` or a code point, with case ignored and `-`, `_`, `.` and a space the same. A profile's own `names` adds an algorithm this release doesn't know, a cipher suite with a dash or an underscore in it. `RSA-3072` takes an RSA key of 3,072 bits or more, the largest size that fits a key says what it gets, and one that meets a `require` has to pass as well. An axis that says one algorithm twice, or names a list such as `HIGH` or `DEFAULT`, is a mistake.
- A name `names.yaml` doesn't have is `unrecognized`, and ends in `?` where it was cut. Whole values are compared and hashed, and only what a record shows is cut.
- A site's profile can't take a built-in's name. The hash in each record covers its lists and its own names.
- A mistake in a profile or a site's check file stops the check, not the reporter. One summary goes out at high severity as `profile_error` or `checks_error`, and the state stays as it was. Of several mistakes it names one, in the order `schema/profile.schema.json` gives, and a built-in's name comes right after `name`.

## Results

A record has one status, `compliance.status_id`, and one `status_code`.

| Status | Means | Codes |
|---|---|---|
| 1 Pass | Within the profile | `met` |
| 2 Warning | Passes until a date | `allowed_until` |
| 3 Fail | Outside it | `not_allowed`, `missing`, `version_limit` and more |
| 0 Unknown | Couldn't be told | `not_set`, `unrecognized`, `error` and more |
| 99 Other | Nothing to check | `tls_off`, `not_in_profile`, `removed` |

The summary's code is the worst its checks gave: `fail`, `unknown`, `warn` or `met`, and `none_apply` with nothing to check.

`expired` is a failure that passed until its date, and `live_differs` one that only the live test saw. `version_limit` is a failure no setting of the installed version can fix. An unknown is never counted as a pass, and one that the last scan could still tell has the severity of a failure. A `not_set` hasn't. The summary has the highest severity of its checks. `schema/record.schema.json` lists every code.

Each finding's id starts with `device.hostname`, the name set on the host, never the network's. `schema/record.schema.json` says where each OS keeps it.

The live test asks a running service for its TLS versions, cipher suites and groups, on loopback or the host's own address in its config. `check.live` says `differs` when the service takes something the config leaves out or rejects a TLS version it lists, `only` with no config to read, `failed` where an address didn't answer and the others show nothing new, else `agrees`. It asks PostgreSQL even with `ssl` off, as a running one may not have read that yet. It doesn't prove who answered: a service with no process running isn't asked, but where one runs without its port, any local account can listen on one above 1023.

It's off by default, and hyperi-agent alone has it. A rejected version changes no result, nor does a `failed` test. It has a deadline and a read limit and drops nothing from the service's log. PostgreSQL logs a line for each connection and each version it rejects.

## When records go

- The check runs at start and every hour, or at a site's interval of 5 minutes to a day. A scan waits out the second the last one ran in, over a restart too, so no two records of one check share a `time`.
- Every check's record goes at the first scan after a boot or with no state, once a day, and when its result changes. Between them the summary goes alone. A long interval is cut short for the daily one.
- A check that goes away sends a last record, `removed`, over a restart too.
- The state moves on only once the records are handed over. One that breaks its schema or comes from the future counts as none.

### The product record

Each product says at start and once a day what it is, in `schema/product.schema.json`:

> hyperi-agent `<version>` by HyperI started, <https://hyperi.io/open-source/hyperi-agent/>

It's one record on the path the product's records take. A customer's events are never changed. hyperi-agent puts the same text and `product` in its start record, and `product` in its heartbeat. Its start on the last good config says that in place of the text.

## Security

Hijacking a check must gain nothing that didn't already take an administrator.

- A profile and a check are data. No value from one is ever run, put in a command line, used as a pattern or followed as a link. An integration's file can't use a YAML alias or nest more than 16 deep. hyperi-agent reads both from its own config, with that file's limits.
- The profile, the check file, the program, the job and every folder above them can be written by an administrator alone. The reporter checks that at each run, and otherwise sends one summary, `untrusted`, that names the first such path, with the profile's fields and `checker_hash` empty. It judges no fact, leaves the state alone, and always gives `interval`. A long path is cut, never the reason. An error it didn't expect goes out the same way, as `error`. The state can be written by an administrator and the job's own account.
- hyperi-agent checks in its own process, with no job, script or child.
- An integration's job is a oneshot of the OS's own scheduler, or on a Mac a child of the forwarder's LaunchDaemon with a time limit. It runs under a low-rights account that nothing else uses. It holds no credential, and starts only the programs on a fixed list, each by full path, with a clean environment. On Linux systemd takes its network away.
- An integration writes records where its own account and an administrator alone can write, and the forwarder knows them by that place. A file's folder is an administrator's, whose job rotates it. The account can't create, rename, delete or link there. An install follows no link above it. A receiver that can tell which host sent a record should check `device` against it.
- `checker_hash` shows drift between hosts, not tampering. The host's audit rules watch the program, the profile, the job and the state for that. A host whose summary stops is a finding.
