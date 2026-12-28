# What a fact says

A fact names a target, a check and how it was read. It has values, `off` or the reason nothing was read. A reader gives facts and [the judge](README.md#reader-and-judge) takes them.

## Values

- An empty list passes `present: false` and fails `present: true`, as `not_allowed`. Under any other check it is `not_set`.
- A service with TLS off is `off`, and so is the certificate of one that rejects every handshake.
- A TLS key set nowhere with no known default is `not_set`. A site's key set nowhere with no `default` has no values.
- An uninstalled package has no values. A missing path or package database is `not_found`.
- In a site's check a key set to null or an empty list has one empty value.
- A setting is every value its key is given, in the file and each it includes. `default` stands in only when all were read.
- A line a reader can't take whole, such as one that ends in a backslash, gives what it could read and an `error`.
- `at_least` compares versions, so 1.2 and 1.2.0 are equal. `one_of` and `none_of` compare text, so they aren't. A version is up to eight numbers of up to nine digits with dots between them. Any other is `unrecognized` under `at_least` and every check of a package but `present`, unless `none_of` lists it. One value that fails counts before one that is `unrecognized`.
- `available` lists what the installed version has. A name in a config and not in that list doesn't meet a `require`.

## Several facts in one record

- Two facts on one target and check make one record, the worst: a failure, an unknown, a warning, a pass, then nothing to check.
- Of two unknowns the one that isn't `not_set` counts. Of two warnings the one with the earlier date does. Otherwise the first counts.
- A record goes as a change when `status_id`, `status_code` or `seen` changes. `seen` covers every fact, as `schema/state.schema.json` says.
- Two OpenSSL versions on one host are two facts. So are Windows' server and client settings.
- A fact with a reason beside one with values says there may be more. An empty list isn't a reason. A name the profile requires is then never `missing` from that check, for the same target, version and role. Another check's reason has no effect on it.
- A running service with a config that can't be read gives an unreadable fact, never none.
- The live facts of a target and check count as one with every value any address took. A value any config fact has is no difference.
- A live fact that didn't end or is `too_large` leaves it in part. No version then counts as rejected.

## Defaults

- A default comes from `defaults/` by the version of the OS, or of the library where `by` says so. Outside Linux that row is for that exact version. No row is `not_set`.
- On Linux it's by both and by the config it was measured with ([OpenSSL's own config](services/README.md#openssls-own-config)). Those rows match number by number: `9` fits 9.9 and not 90.
- Windows has no file in `defaults/`. Its reporter holds the TLS versions by build number. The suites, groups and signatures come from the registry. A list that isn't there is `not_set`.

## Packages

- On Linux a package version has no epoch or distro revision. Windows and macOS give the version as registered.
- A Windows or macOS entry with no version is `unknown`. An installed Linux package with none is `error`.
- `present` asks only whether the package is there.

## Limits

- `too_large` is more than 512 values in a fact, a config or certificate file over 4 MiB or a registry value over 256 KiB. So is a site's setting with over 256 KiB in all its values.
- The files of the OS's OpenSSL can have 1 MiB between them.
- A service's list also stops at 1,024 words. A word in `drop` isn't counted. The others are, before `!` takes any name out, and values after. A list of groups or signatures counts 512 before.

## Targets

An OS target's id and name are in `checks.yaml`. A site's check has its own id as the target's, without `site.`.
