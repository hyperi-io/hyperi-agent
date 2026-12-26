# What a reader may open

Every reader of a host's settings keeps to these rules, in hyperi-agent and in the edge integrations. They're a part of [the contract](README.md).

- A regular file on a local disk (no network mount, FUSE or `/proc`), checked after it is open. A read or the whole run has a time limit. A path has no `..`, share, stream or device name. A registry key has to be one that administrators alone can write, else it's `untrusted`.
- Stock Windows lets other accounts write some keys. These alone are accepted, and what is read there is compared or reported, never opened as a path:
  - Cryptographic Operators (`S-1-5-32-569`) on `Cryptography\Configuration\Local\SSL`, and `NT SERVICE\sppsvc` on `Windows NT\CurrentVersion`.
  - Terminal Server User (`S-1-5-13`) on the Uninstall keys, while `TSUserEnabled` in `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server` is 0.
  - `S-1-5-32-577` on that `Terminal Server` key, for `TSUserEnabled` alone.
  - Anyone's right to make links (`0x20`) in a program's own Uninstall key, as it changes no value there.
- `CREATOR OWNER` (`S-1-3-0`) on a key is ignored. A link is followed only where administrators alone can change it and the key it is in, each one of a chain, and never at a program's Uninstall key.
- For a site's own check, a file every local user can read, or one on the reporter's own list.
- A service's config can include any file, so where the service has `owners` one of those accounts, or every account, has to be able to read it. A record then shows nothing the service couldn't.
- The operating system library's config counts only where every account can read it, as a program that can't read it runs without it.
- Never a private key, a password store or the agent's secrets. From a file that holds a key and certificates it takes the `CERTIFICATE` blocks, and the key is never parsed or kept.
- A record holds a value a site's check looked for when the check lists it, it's a plain word such as `yes`, or `at_least` compares it and it is a version. `present` shows `present` or `absent` alone. Any other from a file or the registry is `a value not shown`. A package's, a service's and a file's own facts are always shown. The state holds hashes, never a value. No record holds a line of a file or a parser's own error text.
- A site's own check picks from the readers in `schema/checks.schema.json`. None runs a command.
