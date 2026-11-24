# What the agent trusts

The agent runs with read access to logs other users can't read, so it checks who controls every file that steers it. Its network trust (TLS, routes, DNS) is in [delivery.md](delivery.md).

The agent opens no listening port. It connects out. `hyperi-agent tap` connects from the same host only:

- On Unix, a socket with mode 0600 in `<state_dir>/tap`, a folder with mode 0700. It admits a connection only when the peer's credentials are root or the agent's account.
- On Windows, the named pipe `\\.\pipe\hyperi-agent-tap`. Its DACL grants SYSTEM, Administrators and the agent's account, and it rejects remote clients.

A viewer that falls behind misses records and is told how many, so the pipeline never waits on it. `tap.enabled: false` opens neither. The agent reads `tap.enabled` at start, so a change to it waits for a restart.

## Files that steer the agent

On Unix the config, its CA bundles and its client key go through a trust check. Each file and every folder above it must be owned by root or the agent's user, and writable by nobody else, except a group that shares the agent's user name, when the agent is a member. A key, `password_file` and `token_file` must also be readable by nobody else, with the same group exception. Windows reads each file's ACL instead: only SYSTEM, Administrators, TrustedInstaller and the agent's own account may change the file or a folder above it, and the readers rule is the same.

Linux service discovery holds every service config file, include, unit file and `envvars` file it reads to the same check. A definition's `config_owners` may own that service's files too, as stock PostgreSQL (`postgres`) and slapd (`openldap`, `ldap`) install them. When one of those accounts is trusted to read a config, the agent reads only the log files that account owns, checked as each file is opened, so a config it owns can't point the agent at `/etc/shadow` or another account's file. Where the data goes stays in the agent's own config. A link is followed only when the link and its folder pass the check too. A log folder those configs name may have any owner, and is refused only when it, or a folder above it, is writable by anyone without the sticky bit. `validate --explain` names each path that fails.

Symbolic links in a source's paths are skipped unless `follow_symlinks` is set. On Unix a link in the fixed part of a pattern is followed only when root or the agent's account owns it. So a user who can write a log folder can't point the agent at a file they can't read themselves: the listing never descends a linked folder, and on Linux the path the kernel reports for the opened file must match the listed one. On Unix a file with more than one hard link is skipped too, because a hard link keeps its target's owner and so doesn't show who made the link. Windows skips a link or junction below the fixed part and as the file, but follows one in the fixed part whoever owns it, reads a hard-linked file, and doesn't compare the opened path, so a watched folder's fixed part there should be writable by administrators only.
