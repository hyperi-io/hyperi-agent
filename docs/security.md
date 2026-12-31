# What the agent trusts

The agent runs with read access to logs other users can't read, so it checks who controls every file that steers it. Its network trust (TLS, routes, DNS) is in [delivery.md](delivery.md).

The agent opens no listening port and only connects out. `hyperi-agent tap` connects from the same host only:

- On Unix, a socket with mode 0600 in `<state_dir>/tap`, a folder with mode 0700. It admits a connection only when the peer's credentials are root or the agent's account.
- On Windows, the named pipe `\\.\pipe\hyperi-agent-tap`. Its DACL grants SYSTEM, Administrators and the agent's account, and it rejects remote clients.

A viewer that falls behind misses records and is told how many, so the pipeline never waits on it. `tap.enabled: false` opens neither. The agent reads `tap.enabled` at start, so a change to it waits for a restart.

## Files that steer the agent

The config, CA bundles, Windows query lists, site service definitions, client key, `password_file`, `token_file`, `header_files` and `scrub.hash_key_file` go through a trust check:

- On Unix each file and every folder above it must be owned by root or the agent's user, and writable by nobody else. A group that shares the agent's user name counts as that user, when the agent is a member.
- On Windows only SYSTEM, Administrators, TrustedInstaller and the agent's own account may change the file, or delete or rename what is in a folder above it.
- On both, a client key, `password_file`, `token_file`, a file in `header_files` or `scrub.hash_key_file` must also be readable by those accounts alone.
- The MSI's first install renames anything in the state folder that another account owns to `<name>.<number>.untrusted`, and the agent never reads it.

On Unix a symbolic link in place of any of these files is rejected, so a config that Nix, stow or a mounted secret links into place needs a real file.

Service discovery holds every service config file it reads to the same check, and on Linux every include, unit file and `envvars` file too. Where the data goes stays in the agent's own config. On Linux:

- A definition's `config_owners` may own that service's files too, as stock PostgreSQL (`postgres`) and slapd (`openldap`, `ldap`) install them. That account's own group, the one with its name, may write them too, because Debian's Redis and Valkey packages ship them that way.
- When one of those accounts is trusted to read a config, the agent reads only the log files that account owns, checked as each file is opened. So a config it owns can't point the agent at `/etc/shadow` or another account's file.
- A link is followed only when the link and its folder pass the check too.
- A log folder those configs name may have any owner. It's rejected only when it, or a folder above it, is writable by anyone without the sticky bit.

`validate --explain` names each path that fails.

## Links in log paths

Unless a source sets `follow_symlinks`, these rules stop a user who can write a log folder pointing the agent at a file they can't read:

- Symbolic links in a source's paths are skipped.
- A link in the fixed part of a pattern is followed only when root or the agent's account owns it, and root alone on macOS. Its owner may point it elsewhere without a restart. On Windows, where a junction counts as a link, the owner must be SYSTEM, Administrators, TrustedInstaller or the agent's account.
- The listing doesn't descend a linked folder.
- On Linux and Windows the path the system reports for the opened file must match the listed one.
- A file with more than one hard link is skipped, because a hard link keeps its target's owner and so doesn't show who made the link.

macOS doesn't compare the opened path, so a watched folder's fixed part there should be writable by root only.

## Credentials in events

Every log the agent reads is [scrubbed](filters.md#scrubbing) for credentials and personal data by default. On Windows the default selection also masks passwords and tokens in process command lines and PowerShell script blocks before a record leaves the source. It masks both the event's fields and its rendered `message`, and [filters](filters.md#masks-on-the-windows-default) lists what it matches. On a Mac without the macOS endpoint integration it masks the arguments of a denied `sudo` for [a tool that takes a password](filters.md#masks-on-the-macos-default), such as `dscl`. The integration's spool gets the scrub alone. `collection.keep_credentials: true` turns those masks off and leaves the scrub on.

## Files in people's homes

With `secrets.scan` on, the agent reads files that their owners can change, with the agent's own rights. [Counting files that hold tokens](secret-files.md) lists them.

- Inside a home each folder and file is opened from the one above it and never through a link. It has to be on the same disk and owned by the home's owner. In `secrets.folders` and `/Users/Shared` a file can be anybody's.
- A home that is itself a link is followed when root or the agent's account made the link and nobody else can replace it.
- On Linux a file is looked at through a handle that can't act on a device before it's opened. macOS has no such handle, so a file swapped for a device in that moment is opened, seen for what it is and closed.
- Before each count the agent checks that an administrator alone can change the config and the program.
- `hyperi-agent secrets list` prints paths. Its output is a list of where the tokens are, so don't leave it in a ticket.

## Service metrics

With `metrics.services` on, the agent asks the services on its host for their own figures. A loopback port belongs to whoever took it first, so any account on the host can answer in a stopped service's place. The figures are therefore as trustworthy as the least trusted account on the host, and the agent adds no password or token to what it asks. Keep them out of a `scrape` URL too.

- Separate `hyperi-agent service-metrics` processes read them, each ended after 20 seconds. Windows loads each counter's DLL into the process that reads it, so one that crashes or hangs takes that process and not the agent.
- It connects to a loopback address alone, follows no redirect and uses no proxy. A page over 1 MiB is left out whole.
- A label can't replace the service, host or agent the agent names itself, and a point whose name or label a credential rule matches is left out.
