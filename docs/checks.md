# Host checks

The agent can compare a host's settings with a list and send the result as records. TLS is the first set. A site can add [its own checks](site-checks.md) of config files, registry values, packages, file properties and service states. Both are off by default.

## Turn them on

```yaml
checks:
  tls:
    enabled: true
    profile: cnsa2
```

The agent checks the TLS versions, cipher suites, key exchange groups and signature algorithms of the host's TLS libraries. For nginx, Apache and PostgreSQL on Linux it checks the same, and the public keys in their certificates. Where each value comes from is in [the reference](checks-reference.md). `profile` is what they are compared with:

- `cnsa2` is the default. The P-384 names, the `SecP384r1MLKEM1024` hybrid included, pass with a warning until the end of 2031. After that they fail. A host that doesn't offer `MLKEM1024` gets a warning until then and a failure after. On Windows Server 2025 build 26100.33438, plain `mlkem1024` in the "ECC Curve Order" policy stops TLS 1.3. Build 26100.34034 takes it, so update first or use `secp384r1_mlkem1024`.
- `cnsa2-strict` takes the post-quantum names alone, with no classical fallback.
- A profile of your own.

A profile only decides what a record says. The agent's own connections follow [`sink.tls`](delivery.md) and `metrics.otlp`.

## Live test

`checks.tls.live: true` also asks each running nginx, Apache and PostgreSQL what it accepts, and looks for anything its config doesn't say. It's off by default.

- It sends the first message of a TLS connection, reads the answer and closes. PostgreSQL gets its own request for TLS before that. The agent finishes no handshake and makes no key.
- It asks for TLS 1.0 to 1.3, the cipher suites of 1.2 and 1.3 and the key exchange groups of 1.3. A list with a word such as `HIGH` in it isn't tested. Nor are signature algorithms, certificates and a mail server's STARTTLS.
- It connects to loopback, or to an address of the host's own that the config names. It never connects to another host. The first 4 addresses are tested.
- An address gets up to 7 connections at each scan where the service does what its config says: one for each TLS version and up to 3 more for its lists. Any other gets up to 16.
- PostgreSQL logs a line for each connection that got as far as TLS (`could not accept SSL connection`) and one for each TLS version it rejects. nginx and Apache log none at their default error level.

`check.live` says what came of it:

| `check.live` | Means |
|---|---|
| `agrees` | The test found no difference from the config |
| `differs` | It takes more, or rejects a version its config lists |
| `only` | The config couldn't be read, so the test alone tells |
| `failed` | The test couldn't run to its end, and it changes no result |
| empty | No test ran, or it had nothing to compare |

Say a profile allows TLS 1.2 and 1.3, one nginx server has 1.3 alone and another has 1.2. Both versions are in the config, so an answer in either is no difference and `check.live` is empty. An answer in TLS 1.1 is one: `check.live` is `differs`, and the check fails with `live_differs`.

## Your own profile

A profile goes in the config in place of the name. It comes from the file, [Group Policy or Jamf](managed-config.md) like any other key.

```yaml
checks:
  tls:
    enabled: true
    profile:
      schema: 1
      name: site-web
      version: "2027.1"
      extends: cnsa2
      groups:
        allow: x25519
        until:
          - { name: secp256r1, date: "2027-06-30" }
```

- `allow` passes. `until` passes with a warning up to and including its date in UTC, then fails. A known name in neither fails.
- `require` has to be there. It passes with no need to be in `allow`, unless its own `until` date is past. With `{ name: MLKEM1024, from: "2032-01-01" }` its absence is a warning before that date.
- A name the agent finds on the host that is neither in `names.yaml` nor in the profile's own `names` is `unrecognized`. An unknown name in the profile is a mistake.
- With `extends`, `versions`, `ciphers`, `groups`, `signatures` and `certificates` add to the built-in's lists. What they say of a name in `allow` or `until` wins. `replace: true` in one takes the built-in's place.
- Quote `version` and each date so YAML reads them as text.
- `RSA-3072` under `certificates` takes an RSA key of 3,072 bits or more.
- An algorithm said twice in one list, or in both `allow` and `until`, by any of its spellings, is a mistake.

The names are in [`names.yaml`](../compliance/names.yaml), with the other spellings each has. Every key is in [the profile schema](../compliance/schema/profile.schema.json).

## Records

Records have `source.type: agent` and `source.name: checks`. `event` is a Compliance Finding in OCSF 1.10.0's field names. This part of one says that nginx allows x25519:

```json
{
  "message": "nginx, Key exchange groups: does not meet cnsa2 (not allowed: x25519)",
  "class_uid": 2003,
  "severity_id": 4,
  "compliance": {"control": "tls.groups", "status_id": 3, "status": "Fail", "status_code": "not_allowed"},
  "target": {"id": "nginx", "kind": "service", "path": "/etc/nginx/nginx.conf"},
  "check": {"found": "MLKEM1024, x25519", "outside": "x25519", "method": "config"},
  "report": {"reason": "change"}
}
```

- Each check sends its record at start, once a day and when its result changes. Each set that is on sends a summary after every scan. An unchanged host sends that alone between the daily ones.
- A scan runs every hour. `checks.interval_secs` sets the wait for both sets, from 300 to 86400.
- `status` is `Pass`, `Warning`, `Fail`, `Unknown` or `Other`. `Unknown` is a setting that couldn't be told, with the reason in `status_code`. It never counts as a pass. `Other` is one with nothing to check, such as a service with TLS off.
- A check whose target has gone sends one last record, `removed`, over a restart too. So does each check of a set that was turned off.

Every field is in [the record schema](../compliance/schema/record.schema.json).

## When a set isn't checked

Each set that is on sends one `Unknown` summary at high severity. Log collection carries on.

- `profile_error` or `checks_error` with a mistake: a value or a name in the profile or a site's check isn't one, which stops the whole set. `hyperi-agent validate` prints the same mistake as a warning and the config still loads. A misspelt key of `checks` itself stops the config like any other.
- `untrusted` with a path: the agent couldn't tell that an administrator alone can change the config, the program or a [service definition](services.md) of your own. It looks as it loads the config and before each scan. A path it couldn't trust as it loaded stays `untrusted` until a reload or a restart. The record has an empty profile and an empty hash of the program, as neither can be relied on.
- `error` with the reason: the scan took over 60 seconds, an earlier one hadn't ended or it stopped on a fault. The earlier results stay and the next scan tries again.

`untrusted` goes by a stricter rule than [the one the config loads by](security.md#files-that-steer-the-agent), which also trusts the agent's own account. For the checks:

- On Linux and macOS root owns the config, the program and every folder above them. Nobody else can write them. A config that root owns with mode 0600 works with the packaged service.
- On Windows only SYSTEM, Administrators and TrustedInstaller can change them, as the MSI sets them up.
- At start the agent falls back to its last good config where the one there won't load. On Linux and Windows the agent's account can write to that copy's folder, so the checks report `untrusted`. Fix the config, then reload or restart. On macOS the agent runs as root and the checks carry on.

## Limits

- The checks run no command, script or child process. They change no setting.
- No value from a profile or a check is used as a regular expression, a web address or part of a command line. A config a site's check reads is followed through links that administrators alone can change. `file` looks through any link on Linux and macOS, as [your own checks](site-checks.md) says.
- A key in a service's certificate file is never parsed or kept. A site's `file:` setting opens only a config that every local user can read, or sshd's on Linux and macOS. A `service:` setting reads that service's own config and its includes, even where only root can (for PostgreSQL, where only `postgres` can). Keep credentials out of them.
- No record has a line of a file. A setting or a registry value is shown when the check lists it, when it is a version that `at_least` compares or when it's a plain word such as `yes`. Any other is `a value not shown`.
- A package's version, a file's owner, group or mode and a service's state are shown. A check that wants `present` says `present` or `absent` alone.
- What a check wants is in the record, so keep secrets out of `want`.

An administrator on the host can still change what it reports. Watch the config and the program with the host's own audit rules.
