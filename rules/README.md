# Event rules

One shared set of rules for hyperi-agent and the Linux, Windows and macOS endpoint integrations: which events to collect, which known noise to drop, and which MITRE ATT&CK technique an event is relevant to. The rules are edited here. Each integration copies the files it uses and builds from its copy.

| File | Holds |
|---|---|
| `collect/windows.json`, `collect/macos.json` | Events to pick up, as Event Log queries and `log` predicates |
| `windows-audit.json` | The audit subcategory of each Security event picked |
| `noise/windows.json`, `noise/macos.json` | Events to leave out of that selection |
| `labels/windows.json`, `labels/linux.json` | Events that get a technique |
| `profiles/` | Levels, overlays, services, goals and standards |
| `samples/` | Records each drop is tested on |
| `schema.json`, `fields.json` | The form of a rule, and the fields a rule may test |
| `settings.json`, `settings.schema.json` | The settings and words all four products share |
| `triggers.schema.json` | The form of a repo's trigger files |
| `workflow/shared-files.yml` | The workflow an integration copies |
| `collect/LICENSE-MICROSOFT.txt` | The licence of Microsoft's sample subscriptions |

The labels of the macOS endpoint integration's audit keys are in its own repo. `../attack/` holds MITRE's own table and `../compliance/` the TLS profiles.

## A rule

Each file is `{"format": 1, "rules": [...]}`, a rule to a line. The schema rejects an action or a key it doesn't know.

- An `id` is for life and no two rules share one. A `query_id` is the Id of a Windows Query element, for life too. A new one takes the number after the highest.
- `collect` lists the profiles that pick a rule up: at most one level (every level above has it too), and any services, overlays of services or `developer`. A macOS rule takes one level and nothing else.
- `without` goes with a level alone. It picks the rule up only where a better source is missing: `sysmon` on Windows and `audit` (the endpoint integration's audit stream) on macOS.
- `goals` on a label lists what the event helps to show, by the ids in `profiles/goals.json`.
- `suppress` inside a `collect` is part of what it picks up, and no setting turns it off.
- A Windows query has at most 7 `and`s between its tests. Past a limit of its own Windows gives no error and returns the whole channel, so leave values out with a `suppress` whose tests are joined by `or`.
- `drop: noise` is what `noise_filter` leaves out. Its `rev` goes up when what it matches changes.
- `label` lists techniques, or none for a key that is known and has none. `literal` marks a key another tool matches whole, so no integration puts an id in front of it.
- A `match` line compares one field by `equals`, `prefix`, `suffix` or `contains`, with one value or a list. Every line has to hold. With `not`, the field has something in it and none of the values.

A label needs a match no other event of its source meets, so it starts at the front of a message, or names the provider where any program can write to the channel.

`uv run scripts/rules.py` checks the rules and lists retired techniques and drops on a labelled event. With `--base <ref>` it also checks each `rev`, and `--report <file>` writes what a host would collect or lose. `uv run scripts/profiles.py` checks `collect`, `without` and `goals`. `uv run scripts/wef_lists.py` writes the agent's Windows query lists, which are committed.

## Profiles

The levels and overlays are in `profiles/labels.json` and the services in `services.json`. Each goal in `goals.json` is something a profile is there to show. Its `on` names the levels, overlays and services that show it on each OS, and its `asks` the controls that want it. `standards.json` lists the standards those controls come from. `uv run scripts/profiles.py` checks them against each other and against MITRE's table and writes [the reference page](../docs/reference/profiles.md).

Profiles add up. A product built from these files has to prove it:

- A host's profiles are a set. The same names in another order, or twice, collect the same events.
- At one level, every event a profile collects by itself is collected beside any other, once. Of two levels the higher counts.
- Where a rule stops at its first match, as auditd's do, the narrower rule goes first and no profile's rule may hide another's. A rule that leaves events out belongs to one profile and names what it hides.
- The product's own test takes each profile alone, each pair and all together, in several orders.

## What a drop needs

The script checks these:

- 1% or more of the records or bytes of one selection, measured on a named kind of host.
- A line on something the person being watched can't choose, by exact value: a SID Windows fills in (other than for a caller who hasn't signed in) or the path of a macOS daemon.
- A line on another field that narrows it to one kind of message. An account's name or a second SID doesn't, and no field is tested twice the same way. A macOS `formatString` is the program's own fixed text and is matched whole. Message text is only ever a `prefix` of at least one whole word, ending before the first part that varies, or a `suffix` beside a `formatString`.
- No program on a Windows event, as it could be one that runs others.
- Records in `samples/`: one it drops and a close one it keeps. It takes none of the attack records there, and a platform with none gets no drop.
- `hides`: what an attacker could then do unseen, and the record kept that still shows it.

A person checks that `hides` is true, that the host measured was typical, and that no detection rule reads the dropped record. No rule drops an auditd or Sysmon event, as those are left out where they are made.

## Settings

[settings.json](settings.json) has the settings the agent and the endpoint integrations share, with one name, type and default each. It also has the names no longer used and the words the docs say.

Each repo has a `settings-own.json` at its top: the files that take settings, the settings it alone has with the reason, the shared ones it takes nowhere with the reason (`not_taken`), and the files that keep old names on purpose. `uv run scripts/settings.py [REPO/settings-own.json]` holds the repo to both lists. Here it also writes the tables of [docs/endpoint-alignment.md](../docs/endpoint-alignment.md).

## Triggers

A rule can look right and never log, such as one that names a path the way a person writes it and not the way the OS does. So each repo has a `tests/triggers.json`, or a file for each OS in `tests/triggers`: for every family of its rules one action on a live host and the key or rule that has to show.

- A row logs at its `levels` and at no other, so a row for a rule of `low` lists `medium` and `high` too. What a row logged is read between two markers or straight after the row.
- `shows` is text the event has to hold, such as an event id and `{marker}`. Without it, a row that deletes a task passes on the event of the task being made.
- `setup` and `cleanup` run once around all rows. `cleanup` also runs after a stop part way, so it has to do no harm on a host `setup` never reached.
- A family nobody can set off on a test host goes under `untested` with the reason.
- Rows run on every OS release the repo supports, because the same rule can be dead on one kernel alone.

`uv run scripts/triggers.py tests/triggers.json --families <file>` needs no host, so it runs on each pull request. The repo writes that file from its own rules, a family to a line, and a family with neither a row nor a reason fails. For rules in `rules/collect`, `--collect <file>` takes its place and checks each row's levels too. Families another test of the repo sets off go in a second file, named by `--proven`. Running the rows is each repo's own job.

## A change

The pull request check says what the change does on a host, lost collection first. A `collect` rule that is removed or picks up less needs a line in the pull request's text: `collect <id>: <reason>`. So does a service that loses an overlay, an OS, a path or an account, or has more left out, by its id. A Security event `windows-audit.json` no longer asks for on one outcome goes under `audit-success` or `audit-failure`.

## Copying to another repo

A copy is a folder, `shared/`, with the same paths inside and a pin beside them:

```json
{
  "from": "hyperi-io/hyperi-agent",
  "version": "v1.2.3",
  "commit": "<40 hex>",
  "hold": [],
  "folders": ["compliance/cases", "rules/profiles"],
  "files": { "rules/noise/windows.json": "<sha256>" }
}
```

1. Copy `scripts/rules.py`, `scripts/settings.py`, `scripts/shared_files.py`, `scripts/triggers.py` and `scripts/web.py` to `shared/scripts/`.
2. Write `shared/pin.json` with the version and commit to start from, and under `files` an empty hash for each file to copy: those five, `rules/schema.json`, `rules/fields.json`, `rules/settings.json`, `rules/settings.schema.json`, `rules/triggers.schema.json`, `rules/profiles/goals.json`, `rules/workflow/shared-files.yml`, `attack/attack.json`, `attack/LICENSE-MITRE.txt`, the `rules/` files the repo uses, `rules/windows-audit.json` and `rules/collect/LICENSE-MICROSOFT.txt` with `collect/windows.json`, `rules/samples/` with any `noise/` file, and any `compliance/` file. A folder in `folders` is copied whole, so a file added or removed there comes with an update. Its files need no line in `files`.
3. Fetch them all with `uv run shared/scripts/shared_files.py update shared/pin.json --commit <sha> --report report.md`.
4. Copy `shared/rules/workflow/shared-files.yml` to `.github/workflows/`, and again when a pull request changes it. The check fails while the two differ.
5. Keep Renovate off the copies, or it changes an action in one and the check fails: `{"matchFileNames": [".github/workflows/shared-files.yml", "shared/**"], "enabled": false}` in `packageRules`.
6. gitleaks reads a hash in the pin as a key where the file's name has `key` or `secret` in it. Allow `shared/pin.json` in the allowlist of that one gitleaks rule.
7. Write `settings-own.json` at the top of the repo, as this one's: the files a person sets the product up with, and the settings only it has. With it there, the workflow also fails a pull request on a shared setting nothing takes, on a setting under another name, and on another type or default where the file gives one.

On a pull request the workflow holds every copy to its hash, and reads the pin's commit and files in this repo to prove them: the commit has to be the one the release tag points at, or that many past it on main. A file in `shared/` that no pin lists fails, though a page may stay outside the folders copied whole. A file missing from one of those folders fails too, and so does one the pin names that isn't there at its commit.

Each week it takes the newest release and opens a pull request that says what changes on a host. A file that is gone from this repo goes from the copy, and the pull request names it. The new files have to pass the checks that come with them, or nothing changes. Run by hand it takes any commit on main since that release. `scripts/regenerate-shared.sh`, where the repo has one, writes the files made from the copy. The pull request is a `fix(rules):`, unless only the checks changed.

Never edit a copy. To leave a bad drop out, put its id in `hold`, which the repo's own build reads.
