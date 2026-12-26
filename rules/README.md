# Event rules

One shared set of rules for hyperi-agent and the Linux, Windows and macOS endpoint integrations: which events to collect, which known noise to drop, and which MITRE ATT&CK technique an event is relevant to. The rules are edited here. Each integration copies the files it uses and builds from its copy.

| File | Holds |
|---|---|
| `collect/windows.json`, `collect/macos.json` | Events to pick up, as Event Log queries and `log` predicates |
| `noise/windows.json`, `noise/macos.json` | Events to leave out of that selection |
| `labels/windows.json`, `labels/linux.json` | Events that get a technique |
| `samples/` | Records each drop is tested on |
| `schema.json`, `fields.json` | The form of a rule, and the fields a rule may test |
| `workflow/shared-files.yml` | The workflow an integration copies |

The labels of the macOS endpoint integration's audit keys are in its own repo. `../attack/` holds MITRE's own table and `../compliance/` the TLS profiles.

## A rule

Each file is `{"format": 1, "rules": [...]}`, a rule to a line. The schema refuses an action or a key it doesn't know.

- An `id` is for life and no two rules share one. A `query_id` is the Id of a Windows Query element, for life too. New ones start at 75.
- `collect` is the level a rule is picked up from (`low`, `medium`, `high`), or the role whose hosts pick it up at every level (`dc`, `webserver`, `sql`).
- `suppress` inside a `collect` is part of what it picks up, and no setting turns it off.
- `drop: noise` is what `noise_filter` leaves out. Its `rev` goes up when what it matches changes.
- `label` lists techniques, or none for a key that is known and has none. `literal` marks a key another tool matches whole, so no integration puts an id in front of it.
- A `match` line compares one field by `equals`, `prefix`, `suffix` or `contains`, with one value or a list. Every line has to hold. With `not`, the field is there and has none of the values.

`uv run scripts/rules.py` checks all of it, and lists retired techniques and drops on a labelled event. `uv run scripts/wef_lists.py` writes the agent's Windows query lists, which are committed.

## What a drop needs

The script checks these:

- 1% or more of the records or bytes of one selection, measured on a named kind of host.
- A line on something the person being watched can't choose, by exact value: a SID Windows fills in, or a program path only macOS writes.
- A second line that narrows it to one kind of message. Message text is only ever a `prefix`, ending before the first part that varies.
- No program on a Windows event, as it could be one that runs others.
- Records in `samples/`: one it drops and a close one it keeps. It takes none of the attack records there, and a platform with none gets no drop.
- `hides`: what an attacker could then do unseen, and the record kept that still shows it.

A person checks that `hides` is true, that the host measured was typical, and that no detection rule reads the dropped record. No rule drops an auditd or Sysmon event, as those are left out where they are made.

## A change

The pull request check says what the change does on a host, lost collection first. A `collect` rule that is removed or picks up less needs a line in the pull request's text: `collect <id>: <reason>`.

## Copying to another repo

A copy is a folder, `shared/`, with the same paths inside and a pin beside them:

```json
{
  "from": "hyperi-io/hyperi-agent",
  "version": "v1.2.3",
  "commit": "<40 hex>",
  "hold": [],
  "files": { "rules/noise/windows.json": "<sha256>" }
}
```

1. `shared/pin.json` lists the data: the `rules/` files the repo uses, `rules/samples/` with any `noise/` file, `attack/attack.json`, `attack/LICENSE-MITRE.txt` and any `compliance/` file.
2. `shared/checks-pin.json` lists what checks it: `rules/schema.json`, `rules/fields.json`, `rules/workflow/shared-files.yml`, `scripts/rules.py`, `scripts/shared_files.py` and `scripts/web.py`.
3. Copy `shared/rules/workflow/shared-files.yml` to `.github/workflows/`, and again when a pull request changes it.
4. Fill both with `uv run shared/scripts/shared_files.py update shared/pin.json --commit <sha> --report report.md`.

The workflow holds every copy to its hash. Each week it takes the newest release and opens a pull request that says what changes on a host, one for the data and one for the checks. Run by hand it takes any commit on main. `scripts/regenerate-shared.sh`, where the repo has one, writes the files made from the copy, and a change to any of those titles the pull request `fix(rules):`.

Never edit a copy. To leave a bad drop out, put its id in `hold`, which the repo's own build reads.
