# What a reader may open

Before a reader takes a setting it checks who can change the source and who can read it. Where either fails it gives the reason in place of a value ([the contract](README.md)). hyperi-agent and the edge integrations keep to the same rules.

- A regular file on a local disk (no network mount, FUSE or `/proc`), checked after it is open. A read or the whole run has a time limit. A path has no `..`, share, stream or device name. A registry key has to be one that administrators alone can write, else it's `untrusted`. Where the key is missing the nearest one above it has to be.
- Stock Windows lets other accounts write some keys. These alone are accepted, and what is read there is compared or reported, never opened as a path:
  - Cryptographic Operators (`S-1-5-32-569`) on `HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local` and every key below it.
  - `NT SERVICE\sppsvc` on `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` itself, and no key below it.
  - Terminal Server User (`S-1-5-13`) on `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, the same key under `HKLM\SOFTWARE\WOW6432Node` and every key below both, while `TSUserEnabled` in `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server` is 0.
  - `S-1-5-32-577` on that `Terminal Server` key, for `TSUserEnabled` alone.
  - Anyone's right to make links (`0x20`) in a program's own Uninstall key, as it changes no value there.
- `CREATOR OWNER` (`S-1-3-0`) on a key is ignored. A link is followed only where administrators alone can change it and the key it is in, each one of a chain, and never at a program's Uninstall key.
- For a site's own `file`, one every local user can read or one on the reporter's own list. A site's `service` follows the rule for that service's config. A private key, password store or agent secret with the right mode is neither. A reader doesn't look for a secret in a file it may open, so a site keeps them out of the files its checks name.
- A service's config can include any file, so where the service has `owners` one of those accounts, or every account, has to be able to read it. A record then shows nothing the service couldn't.
- The operating system library's config counts only where every account can read it, as a program that can't read it runs without it.
- From a service's certificate file it takes the first certificate, and for Apache whether there is an `EC PARAMETERS` block. A key in the same file is never parsed or kept.
- A record shows a setting or a registry value when the check lists it, or when `at_least` compares it and it is a version. It also shows `yes`, `no`, `on`, `off`, `true`, `false`, `enabled`, `disabled` and `none`. Any other is `a value not shown`.
- A package's, a service's and a file's own facts are shown. With `present` a record says `present` or `absent` alone, whatever was read.
- The state holds hashes, never a value. No record holds a line of a file or a parser's own error text.
- A site's own check picks from the readers in `schema/checks.schema.json`. None runs a command.
