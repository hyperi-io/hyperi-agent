# Adding a check of your own

Beside [the TLS checks](checks.md), a site can compare any setting of a host with a value it wants. The results are the same records, with `site.summary` as the summary.

## Writing a check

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

## Config files

What a config file has to be:

- One that root (on Windows an administrator) alone can change, and that every local user can read. `/etc/ssh/sshd_config` and its `.d` folder are read whatever their mode.
- `format` is `ini`, `key-value`, `words` (`key value`), `json` or `yaml`. Every value the key has is compared, not only the last, and the first three ignore the case of a key.
- `section` is the `[section]` of an `ini` file, or the path to the key in JSON and YAML, such as `authentication.anonymous`. The other two formats have none. Without one the key counts wherever it is.
- A line that can't be read whole is `error` beside the value it gives: a comment after an `ini` or `key-value` value, a `;` outside quotes in `key-value`, a line set in further than the key above it, or one that ends in a backslash. So is a key said twice in one JSON object.
- A file named by an `include` line is read too. `default` is used only when all of them were read. A folder include (`includedir`) is reported as `error`, as each program picks its own files from the folder.

A `setting` can name a service the agent finds in place of a file. The check gets every value that key has in the service's config and what it includes:

```yaml
read:
  setting: { service: nginx, section: server, key: ssl_protocols }
```

## What each reader gives

A value is a text in every case, spelled as each OS has it:

| `read` | Linux | Windows | macOS |
|---|---|---|---|
| `file` `owner` | Name, or number | SID | Name, or number |
| `file` `group` | Name, or number | `error` | Name, or number |
| `file` `mode` | `0640` | `error` | `0640` |
| `service` name | systemd unit | Service name | launchd label |
| `service` `running` | A `.service` unit's cgroup, `error` for any other unit | Service manager | `error` |
| `service` `enabled` | Another unit wants it | Not manual or disabled | Not disabled |
| `package` name | Package | Name in Installed apps | Installer identifier |

Where a path is a link, `file` tells of the file it leads to. On Windows that takes a link administrators alone can change, and any other is `untrusted`. A service that isn't installed is `not_found`. A package that isn't has no value, so `present: false` passes.

A version that isn't numbers and dots is `unrecognized`, unless `none_of` lists it. `present` still tells whether the package is there. On Windows `package` covers programs installed for every user. One a user installed for themselves, or a Store app, isn't seen.

There is no reader that runs a command. A site with a script runs it from its own scheduler and logs the result for the agent to collect. The rest is in [the checks schema](../compliance/schema/checks.schema.json).
