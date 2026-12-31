# Counting tokens in files

Once a day the agent can count the files on a host that hold a token: a tool's login file, a shell history or a project's `.env`. It's off by default, and works on Linux and macOS.

## What a count means

A token in a file is normal. It's how `aws`, `gh` and `npm` stay signed in, and how most local development reaches a test database. So a count is housekeeping, and nothing in it says anybody did something wrong.

- The agent can't tell a production token from a test one. It never tries a token against its service.
- A count doesn't show that anybody read or used a token.
- Don't page anyone on it, score a person by it or have a tool revoke tokens from it. An AI agent reading your logs needs telling this too.
- Use it to see where tokens pile up, then move the ones that matter to a secrets manager when somebody next has that project open.
- `others_can_read` is the figure to act on first. It counts the files another account on that host can open, and the fix is `chmod 600`.

## Turn it on

```yaml
secrets:
  scan: true
  folders: [/projects]
```

`folders` is for a site's own project folders, beside the homes. Each is an absolute path, and never `/` or a system folder. One that is also somebody's home has its login files counted too.

This reads files in people's homes. Tell your staff first, and check the law where you are on monitoring at work.

## The record

The first count goes 2 minutes after the agent starts, then one a day. A restart keeps to that time. Each count is one record, with the dataset `hyperi.secrets`. No token, part of a token, file name or path is in it, a home's included.

```json
{
  "message": "daily count of files that hold tokens",
  "kind": "state",
  "severity": "informational",
  "status": "done",
  "counts": [
    {"owner": "ann", "place": "login", "rule": "aws-login", "files": 1, "others_can_read": 0, "unknown": 0},
    {"owner": "ann", "place": "repo", "rule": "github-pat", "files": 2, "others_can_read": 1, "unknown": 0}
  ],
  "homes": {"whole": 1, "part": 0, "none": 1},
  "homes_left": {"not_a_local_disk": 1},
  "passed_over": {"hidden": 14, "link": 3}
}
```

- `owner` is the account's name in `/etc/passwd`. An account that isn't there goes by its number, as most people on a Mac and those from a directory do.
- `place` is `login` for a tool's own login file, where that tool keeps it, and `shell` for history and start-up files. A project file is `repo` with a `.git` above it, and `folder` anywhere else.
- `rule` is the [scrubbing](filters.md#scrubbing) rule that knew the token, or the login file's own name, such as `aws-login`.
- `unknown` counts files where an access list may let another account in, or a group that `/etc/group` doesn't list.
- `homes` counts the homes and folders looked through in whole, in part and not at all, and `homes_left` says why not in whole. `sudo hyperi-agent secrets list` names them.
- `passed_over` counts the files and folders left out, by reason. Sample files and folders such as `node_modules` aren't in it. A reason such as `accounts_too_large` is about `/etc/passwd` or `/etc/group`, so homes may be missing.
- `status` is `done`, or `partial` when it stopped before the end, mostly as the time ran out. The next count starts with the homes it didn't get to. With `untrusted`, `busy` or `failed` nothing was counted, and the agent's log says why. A Windows host says `unsupported`.

It lists up to 500 rows of counts, and `counts_omitted` is how many more there were.

## See the files

On the host itself, as root:

```sh
sudo hyperi-agent secrets list
```

It looks again, twice as far down and with room for 1,000,000 names a home, so it can show files the count didn't reach. It prints each file's path, its owner, who can read it and the rule, then each home it didn't look through. Nothing is sent. In a path, a quote has a backslash before it and a character that can't be seen is shown as its code. `--root /mnt/image` reads the homes on another machine's disk, which is the way to look at one that has been broken into. Each home gets up to 5 minutes, and one on a disk that doesn't answer holds it.

## What it looks at

The homes are the folders in `/home` and `/root`, or `/Users` and `/var/root` on a Mac, and those of the accounts in `/etc/passwd` that can log in. A home on a network share or right under `/` is passed over.

These hold a login and nothing else, so one that is there and not empty counts. It isn't read:

`.aws/credentials`, `.cache/huggingface/token`, `.cargo/credentials.toml`, `.claude/.credentials.json`, `.codex/auth.json`, `.config/gcloud/application_default_credentials.json`, `.config/gcloud/credentials.db`, `.config/git/credentials`, `.databrickscfg`, `.git-credentials`, `.kube/config`, `.netrc`, `.pgpass`, `.pypirc`, `.terraform.d/credentials.tfrc.json` and `.vault-token`.

These may hold one, so the first 1 MiB is read, and one counts when a rule knows a token in it:

- Settings: `.aws/config`, `.claude.json`, `.claude/mcp.json`, `.config/gh/hosts.yml`, `.copilot/config.json`, `.cursor/mcp.json`, `.docker/config.json`, `.gemini/.env`, `.gradle/gradle.properties`, `.kiro/settings/mcp.json`, `.m2/settings.xml`, `.npmrc` and `.nuget/NuGet/NuGet.Config`
- Shells: `.bash_profile`, `.bashrc`, `.envrc`, `.profile`, `.zshenv` and `.zshrc`, and the last 1 MiB of `.bash_history` and `.zsh_history`
- Projects, up to 6 folders down: `.env`, `.env.*`, `*.tfvars`, `docker-compose*` and `compose*` as YAML, `appsettings.*json`, `local.settings.json`, `.mcp.json`, and `secrets.*` as YAML, TOML or JSON

A file right in `.ssh` counts when it's a private key with no passphrase.

Names ending `.example`, `.sample`, `.template` or `.dist` are left out. So are hidden folders, `node_modules`, `target`, `vendor`, `build` and `dist`, and on a Mac the home's Library, Desktop, Documents, Downloads, Pictures, Movies and Music.

## Limits

- Only tokens with a form of their own are known, such as GitHub's or AWS's. `DB_PASSWORD=hunter2` isn't, so no count doesn't mean no secrets.
- Google API keys and JWTs aren't counted, as public ones look the same.
- It doesn't say whether a token was committed to git. [gitleaks](https://github.com/gitleaks/gitleaks) before a commit and in CI does that.
- A home's project files get 20 seconds and 20,000 names, and the whole count 5 minutes.
- One count takes on 1,000 homes, and the next goes on from there. Past 21,000 on one host, some may never get a turn.
- In a home it never opens a link, a file with a second hard link or a file somebody else owns. A home that is itself a link is read when root or the agent's own account made the link and nobody else can replace it.
- Another disk inside a home is passed over, a btrfs subvolume included.
- Browsers' stores, keychains, password managers and AI agents' chat logs are never opened.

The reading is done by a process of its own, `hyperi-agent secret-files`, at the lowest CPU priority. It opens many login files in a row, which is also what a thief's tool does. If a rule of yours picks that up, look for that command with the agent as its parent.
