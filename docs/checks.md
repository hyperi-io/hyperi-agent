# Checks of the host's settings

The agent can compare a host's settings with a list and send the result as records. TLS is the first set. A site adds its own checks for any other setting. Both are off by default.

## Turning the TLS checks on

```yaml
checks:
  tls:
    enabled: true
    profile: cnsa2
```

They read the TLS versions, cipher suites, key exchange groups, signature algorithms and certificate keys that the host's TLS libraries and its detected services are set to. `profile` is what those are compared with:

- `cnsa2`, the default, takes what the agent's own connections use. The classical P-384 names pass with a warning until the end of 2031, then fail.
- `cnsa2-strict` takes the post-quantum names alone, with no classical fallback.
- A profile of your own.

A profile only decides what a record says. The agent's own connections follow [`sink.tls`](delivery.md).

## Where the settings are read

The host's own libraries are read from:

- OpenSSL on Linux: `system_default` in `/etc/pki/tls/openssl.cnf` or `/etc/ssl/openssl.cnf`, and what that file includes.
- GnuTLS on Linux: the crypto policy's `gnutls.config`, or `/etc/gnutls/config`. One that isn't as the distribution ships it is `error`, because its lines add to lists that are inside the library. So is a setting in Ubuntu's `/var/lib/crypto-config/profiles/current/gnutls.conf`.
- Windows: Schannel's registry keys, a group policy's suites and curves first. A version set nowhere follows Microsoft's table for the build, and a handshake test of Windows 11 build 26300. TLS 1.0 and 1.1 are `not_set` on a later build.
- macOS: the values measured on that exact version. LibreSSL goes by its own version.

The services are nginx, Apache and PostgreSQL on Linux, each with the config [discovery](services.md) finds or the one in `discover.overrides`. One that root or its own account runs outside a container, and that discovery can't find, is `not_found` until an override names its config. Where `/proc` is mounted with `hidepid`, the agent can't see such a service and says nothing of it. Options on a service's command line, such as PostgreSQL's `-c`, aren't read and neither is a second copy started by hand beside the package's. Turn on the live test to see what the options change.

What a service leaves to OpenSSL has the host's value. With two versions of OpenSSL installed it is `not_set`, as nothing says which one the service loads. `PROFILE=SYSTEM` is `not_set` outside Red Hat's distributions and those built from them, as openSUSE's OpenSSL reads the name as `DEFAULT`.

A value set nowhere on Linux is what a stock install of that release uses, from [the measured releases](../compliance/defaults/linux.yaml). A value set nowhere on a version nobody has measured is `not_set`. So is one where the config of Red Hat's distributions, Amazon Linux or openSUSE Leap 15.6 names no crypto policy, as the list is then the policy's. The agent doesn't read the rpm database of EL 8, so most of what nginx and Apache leave to their defaults is `not_set` there. OpenSSL's security level isn't applied to the lists. TLS 1.0 and 1.1 count where a config or a default has them, though OpenSSL 3 rejects both at the level the distributions set. A word for many suites such as `HIGH` stays that word. A program that sets its own TLS isn't covered by the host's settings.

## Asking the running services

`live: true` also asks each running nginx, Apache and PostgreSQL what it accepts, to show that it does what its config says. It's off by default.

- It sends the first message of a TLS connection, reads the answer and closes. No handshake is finished and no key is used.
- It asks for TLS 1.0 to 1.3, the cipher suites of 1.2 and 1.3 and the key exchange groups of 1.3. Signature algorithms and certificates aren't tested. Nor is a list with a word such as `HIGH` in it, a service whose server blocks have different lists or a mail server's STARTTLS.
- It connects to loopback, or to an address of the host's own that the config names. It never connects to another host.
- `check.live` says whether the service `agrees` with its config or `differs`. A test that can't run says `failed` and changes no result.
- A service that does what its config says gets up to 7 connections an address at each scan: one for each TLS version, and up to 3 more for its lists. Any other gets up to 16. The first 4 addresses are tested.
- PostgreSQL logs a line for each connection (`could not accept SSL connection`) and one for each TLS version it rejects. nginx and Apache log none at their default error level.

## Writing a profile

A profile goes in the config in place of the name, so it comes from the file, [Group Policy or Jamf](managed-config.md) like any other key.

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

- `allow` passes. `until` passes with a warning up to and including its date in UTC, then fails. A name in neither fails.
- `require` has to be there, and passes with no need to be in `allow`. With `{ name: MLKEM1024, from: "2032-01-01" }` its absence is a warning before that date.
- With `extends`, `versions`, `ciphers`, `groups`, `signatures` and `certificates` add to the built-in's lists. `replace: true` in one takes the built-in's place.
- Quote `version` and each date, so YAML reads them as text.
- `RSA-3072` under `certificates` takes an RSA key of 3,072 bits or more.
- An algorithm said twice in one list, by any of its spellings, is a mistake.

The names are in [`names.yaml`](../compliance/names.yaml), with the other spellings each has. Every key is in [the profile schema](../compliance/schema/profile.schema.json).

## Adding a check of your own

```yaml
checks:
  site:
    - id: site.ssh-root-login
      title: SSH root login
      target: SSH server
      severity: high
      read:
        setting: { file: /etc/ssh/sshd_config, format: words, key: PermitRootLogin }
      want: { one_of: ["no", prohibit-password] }
```

`read` is one of five:

| `read` | Gives |
|---|---|
| `setting` | One key of a config file |
| `registry` | One value under `HKLM\SOFTWARE` or `HKLM\SYSTEM` |
| `package` | The installed version of a package |
| `file` | A file's owner, group or mode, never its content |
| `service` | Whether a service is running or enabled |

`want` is `one_of`, `none_of`, `at_least` with a dotted version, or `present`. An id starts with `site.` and is never used twice. Quote `"no"` and `"yes"`, which YAML otherwise reads as booleans. A boolean is compared, and shown, as `true` or `false`.

What a config file has to be:

- One that root (on Windows an administrator) alone can change, and that every local user can read. `/etc/ssh/sshd_config` and its `.d` folder are read whatever their mode.
- `format` is `ini`, `key-value`, `words` (`key value`), `json` or `yaml`. Every value the key has is compared, not only the last, and the first three ignore the case of a key.
- `section` is the `[section]` of an `ini` file, or the path to the key in JSON and YAML, such as `authentication.anonymous`. The other two formats have none. Without one the key counts wherever it is.
- A line that can't be read whole is `error` beside the value it gives: a comment after an `ini` or `key-value` value, or a line that ends in a backslash. So is a key said twice in one JSON object.
- A file named by an `include` line is read too. `default` is used only when all of them were read. A folder include (`includedir`) is reported as `error`, as each program picks its own files from the folder.

A `setting` can name a service the agent finds in place of a file. The check gets every value that key has in the service's config and what it includes:

```yaml
read:
  setting: { service: nginx, section: server, key: ssl_protocols }
```

What the others give:

| `read` | Linux | Windows | macOS |
|---|---|---|---|
| `file` `owner`, `group` | Name, or number | SID of the owner | Name, or number |
| `file` `mode` | `0640` | `error` | `0640` |
| `service` name | systemd unit | Service name | launchd label |
| `service` `running` | A `.service` unit's cgroup, `error` for any other unit | Service manager | `error` |
| `service` `enabled` | Another unit wants it | Not manual or disabled | Not disabled |
| `package` name | Package | Name in Installed apps | Installer identifier |

Where a path is a link, `file` tells of the file it leads to. A service that isn't installed is `not_found`. A package that isn't has no value, so `present: false` passes.

There is no reader that runs a command. A site with a script runs it from its own scheduler and logs the result for the agent to collect. The rest is in [the checks schema](../compliance/schema/checks.schema.json).

## What arrives

Records have `source.type: agent` and `source.name: checks`. `event` is a Compliance Finding in OCSF 1.10.0's field names, and these are the parts most reports use:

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

- Each check sends its record at start, once a day and when its result changes. A summary goes after every scan, so an unchanged host sends one record an hour. `interval_secs` sets the wait, from 300 to 86400.
- `status` is `Pass`, `Warning`, `Fail`, `Unknown` or `Other`. `Unknown` is a setting that couldn't be told, with the reason in `status_code`, and never counts as a pass. `Other` is one with nothing to check, such as a service with TLS off.
- A check whose target has gone sends one last record, `removed`, over a restart too.

Every field is in [the record schema](../compliance/schema/record.schema.json).

## When nothing is checked

One summary goes out as `Unknown` at high severity, and log collection carries on.

- `profile_error` or `checks_error` with a mistake: a key, value or name that isn't one stops the whole set. `hyperi-agent validate` prints the same mistake as a warning, and the config still loads.
- `untrusted` with a path: an account that isn't an administrator can change the config, the program or a [service definition](services.md) of your own. The agent looks as it loads the config and before each scan, and a path it couldn't trust as it loaded stays `untrusted` until a reload or a restart. The record leaves out the profile and the program's hash, as neither can be relied on.

The second rule is stricter than [the one the config loads by](security.md#files-that-steer-the-agent), which also trusts the agent's own account. For the checks:

- On Linux and macOS, root owns the config, the program and every folder above them, and nobody else can write them. A config that root owns with mode 0600 works with the packaged service.
- On Windows, only SYSTEM, Administrators and TrustedInstaller can change them, as the MSI sets them up.
- After a config that wouldn't load, the agent runs on its last good one. That copy is in a folder the agent's account can write, so the checks report `untrusted` until the config is fixed.

## What the checks never do

- Run a command, a script or a child process.
- Change a setting. They read and compare.
- Use a value from a profile or a check as a pattern, a link to follow or part of a command line.
- Read a private key, a password store or the agent's own secrets.
- Send a line of a file. A value a site's check looked for is shown when the check lists it or compares it as a version, or when it's a plain word such as `yes`. Any other is `a value not shown`.

An administrator on the host can still change what it reports. Watch the config and the program with the host's own audit rules.
