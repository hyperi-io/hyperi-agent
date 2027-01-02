# Your own checks

A site's check reads one value of the host and compares it with the one you want. The results are the same records as [the TLS checks](checks.md) send, with `site.summary` as the summary.

## A check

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

- `want` is `one_of`, `none_of`, `at_least` with a quoted version such as `"1.2"`, or `present`.
- `present: true` passes with any value at all. A service that is stopped gives `false`, so a check that one runs wants `one_of: ["true"]`.
- An id starts with `site.` and is never used twice.
- Quote `"no"` and `"yes"`, which some YAML tools turn into booleans. The agent takes them as text either way. A boolean is compared and shown as `true` or `false`.

## Config files

- `file` is a whole path to a file of at most 4 MiB on a local disk. Root (on Windows an administrator) alone can change it and the folders above it.
- Every local user can read it. `/etc/ssh/sshd_config` and its `.d` folder are read where root alone can read them too.
- `format` is `ini`, `key-value`, `words` (`key value`), `json` or `yaml`. The first three ignore the case of a key. Every value the key has is compared.
- `section` is the `[section]` of an `ini` file. In JSON and YAML it is the path to the object that has the key: `section: authentication.anonymous` with `key: enabled`. The other two formats have none. Without one the key counts wherever it is.
- In the first three formats a file named by an `include` line is read too. `default` is used only when all of them were read. A folder include (`includedir`) is `error`, as each program picks its own files from the folder.

A line that programs read in different ways is `error` beside the value it gives. A value that fails the check still fails it. These are such lines:

- one that ends in a backslash
- an `ini` or `key-value` value with a comment after it, or an `ini` value with a `;` or `#` outside quotes
- a `key-value` line with a `;`, a `&`, a `|` or a second setting of the key after the value
- in `ini` and `key-value`, one set in further than the key above it

A JSON file with a key twice in one object is `error` whole, whichever key the check names.

On Linux a `setting` can name `nginx`, `apache` or `postgresql` in place of a file. The check gets every value that key has in the service's config and what it includes, or `too_large` past 512 values. One directive is one value, so `ssl_protocols TLSv1.2 TLSv1.3;` gives `TLSv1.2 TLSv1.3` and `none_of: [TLSv1.2]` passes it. [The TLS checks](checks.md) look at each version.

`section` keeps to the blocks of that name, such as `server` or `VirtualHost`. It is `error` for PostgreSQL, which has none. A key that PostgreSQL was given on its command line is `error` too.

```yaml
read:
  setting: { service: nginx, section: server, key: ssl_protocols }
```

## Values

A value is compared as text, spelled as each OS has it:

| `read` | Linux | Windows | macOS |
|---|---|---|---|
| `file` `owner` | Name, or number | SID | Name, or number |
| `file` `group` | Name, or number | `error` | Name, or number |
| `file` `mode` | `0640` | `error` | `0640` |
| `service` name | systemd unit | Service name | launchd label |
| `service` `running` | A `.service` unit's cgroup, `error` for any other unit | Service manager | `error` |
| `service` `enabled` | A link in a `.wants`, `.requires` or `.upholds` folder | Not manual or disabled | Not disabled |
| `package` name | Package | `DisplayName` of its Uninstall key | Installer identifier |

- Where a path is a link, `file` tells of the file it leads to. On Windows that takes a link administrators alone can change. Any other is `untrusted`.
- A service that isn't installed is `not_found`, where the OS has the check at all.
- A package that isn't installed has no value, so `present: false` passes.
- On Linux a package's version has no epoch or distro revision: `1:3.5.5-1ubuntu3.8` is `3.5.5`. A check can't tell one distro's fix from the release before it. Windows and macOS give the version as registered.
- A version is up to eight numbers of up to nine digits with dots between them. Any other is `unrecognized`, unless `none_of` lists it. `present` still tells whether the package is there.
- On EL 8 every `package` check is `error`, as the agent doesn't read that release's rpm database.
- On Windows `package` reads the Uninstall keys of the whole machine. A program one user installed, a Store app or one with no such key isn't seen.

There is no reader that runs a command. A site with a script runs it from its own scheduler and logs the result for the agent to collect. The rest is in [the checks schema](../compliance/schema/checks.schema.json).
