# /// script
# requires-python = ">=3.15"
# dependencies = ["jsonschema==4.26.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/rules.py
# Purpose:   Checks the shared event rules, and says what a change to them does on a host
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/rules.py [--base REF | --before DIR] [--report FILE] [LABELS ...]
"""Check the shared event rules and report what a change to them does on a host.

It reads the rules/ and attack/ beside its own folder and exits 1 on a fault. With --base, a
collection removed or narrowed since that git ref needs a line `collect <id>: <reason>` in the
pull request's text, which it reads from PR_BODY. LABELS are labels files of the macOS endpoint
integration.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parent.parent
LEVELS = ("low", "medium", "high")
OPERATORS: dict[str, Callable[[str, str], bool]] = {
    "equals": str.__eq__,
    "prefix": str.startswith,
    "suffix": str.endswith,
    "contains": str.__contains__,
}
# A drop has to leave out this share of a selection to be worth its place.
MIN_SHARE = 0.01
# A word that ends inside the text it is in.
WORD = re.compile(r"[A-Za-z]{3,}(?=[^A-Za-z])")
# What a program fills in, such as `%@`, `%ld` and `%{public}s`, and the words around it.
HOLE = re.compile(
    r"%%|%(?:\d+\$)?(?:\{[^}]*\})?(?:\d+\$)?[-+ #'0-9.*]*(?:hh|h|ll|l|q|t|z|j)?[@a-zA-Z]"
)
WORDS = re.compile(r"[A-Za-z]{3,}")
# The Event Log takes 21 comparisons on event data, or 23 event ids, in one XPath.
MAX_COMPARISONS = 20
# From the 8th `and` between tests it can return the whole channel, with no error.
MAX_ANDS = 7
PROVIDER = re.compile(r"""Provider\[@Name=(['"])(.+?)\1""")
# The most Suppress elements one Query takes, and the most Query elements one list does.
MAX_QUERY_PARTS = 400
# The Event Log takes 1,048,576 characters in a query, and macOS as many bytes on a command line.
# A drop's length is worked out roughly, so this is half of that.
MAX_DROPS_TEXT = 500_000
# The most of a labels file the agent reads.
MAX_LABELS_BYTES = 1 << 20
# The kernel's limit on an audit rule's keys.
MAX_KEY_BYTES = 256
# As the agent finds an id in front of a key.
LEADING_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?(?![A-Za-z0-9.])")
FOLDERS = {"collect": "collect", "noise": "drop", "labels": "label"}
# The sources each platform's drops and labels may have.
SOURCES = {
    "windows": ("windows-event",),
    "macos": ("macos-log", "macos-key"),
    "linux": ("syslog", "audit-key"),
}

# The audit subcategory that writes each event of Windows' Security log.
AUDIT = "rules/windows-audit.json"
SERVICES = "rules/profiles/services.json"
# What a service has a host read or watch.
WATCHED = ("catalogue", "config", "tools", "programs", "secrets", "runs_in")
# The log's own service writes these whatever the audit policy.
ALWAYS_WRITTEN = {"Microsoft-Windows-Eventlog"}
MAX_EVENT_ID = 0xFFFF
SPAN = re.compile(r"EventID\s*>=\s*(\d+)\s+and\s+EventID\s*<=\s*(\d+)")
ONE_EVENT = re.compile(r"EventID\s*=\s*(\d+)")

# Every file something reads. A rule in any other would be checked and never run.
READ = {
    # scripts/profiles.py reads these.
    *(
        f"rules/profiles/{name}.json"
        for name in ("schema", "labels", "services", "goals", "standards")
    ),
    # scripts/settings.py reads these.
    "rules/settings.json",
    "rules/settings.schema.json",
    # scripts/triggers.py reads this.
    "rules/triggers.schema.json",
    "rules/schema.json",
    "rules/fields.json",
    AUDIT,
    *(
        f"rules/{folder}/{platform}.json"
        for folder, platforms in (
            ("collect", ("windows", "macos")),
            ("noise", ("windows", "macos")),
            ("samples", ("windows", "macos")),
            ("labels", ("windows", "linux")),
        )
        for platform in platforms
    ),
}

type Rule = dict[str, Any]
type Files = dict[str, Any]

# The agent takes 1.0 for no integer, where JSON Schema does.
Validator = jsonschema.validators.extend(
    jsonschema.Draft202012Validator,
    type_checker=jsonschema.Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _, value: type(value) is int
    ),
)


def parse(text: str) -> Any:
    """Return what a JSON text holds, or raise on what the agent's reader refuses."""

    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if again := twice(key for key, _ in pairs):
            raise ValueError(f"{again[0]!r} comes twice in one object")
        return dict(pairs)

    def refuse(name: str) -> None:
        raise ValueError(f"{name} is not JSON")

    def whole(digits: str) -> int:
        if digits == "-0":
            raise ValueError("-0 is not JSON the agent takes for an integer")
        return int(digits)

    return json.loads(
        text, object_pairs_hook=once, parse_constant=refuse, parse_int=whole
    )


def load(root: Path) -> Files:
    """Return each JSON file of rules/ and attack/ under root, by its path from there."""
    found = [*root.glob("rules/**/*.json"), root / "attack" / "attack.json"]
    return {
        path.relative_to(root).as_posix(): parse(path.read_text(encoding="utf-8"))
        for path in sorted(found)
        if path.exists()
    }


def load_at(root: Path, ref: str) -> Files:
    """Return what load does, as the files were at a git ref."""

    def git(*args: str) -> str:
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(root), *args],  # noqa: S607
            check=True,
            capture_output=True,
            encoding="utf-8",
        )
        return done.stdout

    if ref.startswith("-"):
        raise ValueError(f"{ref!r} is not a git ref")
    names = git("ls-tree", "-r", "--name-only", ref, "rules", "attack").splitlines()
    kept = [n for n in names if n.endswith(".json") and not n.endswith("/pin.json")]
    return {name: parse(git("show", f"{ref}:./{name}")) for name in kept}


def rules_of(files: Files, folder: str) -> dict[str, Rule]:
    """Return the rules of every file in a folder of rules/, by id."""
    found = (files[name] for name in files if name.startswith(f"rules/{folder}/"))
    return {rule["id"]: rule for file in found for rule in file["rules"]}


def operator(line: Rule) -> str:
    """Return the comparison a match line makes."""
    return next(op for op in OPERATORS if op in line)


def values(line: Rule) -> list[str]:
    """Return the values of a match line."""
    held = line[operator(line)]
    return [held] if isinstance(held, str) else held


def twice[T](items: Iterable[T]) -> list[T]:
    """Return each item that comes more than once."""
    return [item for item, count in Counter(items).items() if count > 1]


def is_fixed(rule: Rule, line: Rule, fields: Mapping[str, Rule]) -> bool:
    """Return True when nobody being watched can choose what a line tests."""
    if operator(line) != "equals" or line.get("not"):
        return False
    field = fields[line["field"]]
    if under := tuple(field.get("fixed_under", ())):
        writable = tuple(field["but_not_under"])
        return all(
            v.startswith(under) and not v.startswith(writable) and "/../" not in v
            for v in values(line)
        )
    channel = rule.get("channel", "").lower()
    if not any(fnmatchcase(channel, one) for one in field.get("fixed_in", ())):
        return False
    # Windows fills these in for a caller who has not signed in.
    if {v.upper() for v in values(line)} & set(field.get("of_anyone", ())):
        return False
    return set(rule["event_ids"]) <= set(field.get("fixed_on", rule["event_ids"]))


def narrows(rule: Rule, line: Rule, fields: Mapping[str, Rule]) -> bool:
    """Return True when a line picks a kind of message, not who made it."""
    if line.get("not") or is_fixed(rule, line, fields):
        return False
    return fields[line["field"]]["type"] not in ("sid", "account")


def holds(rule: Rule, record: Rule, fields: Mapping[str, Rule]) -> bool:
    """Return True when a drop takes a record. An empty field is as one that isn't there."""
    if "process" in rule and record.get("process") != rule["process"]:
        return False
    # The Event Log has no case in a channel or a provider.
    for key in ("channel", "provider"):
        if key in rule and record.get(key, "").lower() != rule[key].lower():
            return False
    if "event_ids" in rule and record.get("event_id") not in rule["event_ids"]:
        return False
    for line in rule["match"]:
        have = record.get(line["field"])
        if not have:
            return False
        fold = str.lower if fields[line["field"]]["ignore_case"] else str
        compare = OPERATORS[operator(line)]
        hit = any(compare(fold(have), fold(value)) for value in values(line))
        if hit == bool(line.get("not")):
            return False
    return True


def drop_faults(rule: Rule, fields: Mapping[str, Rule]) -> Iterator[str]:
    """Yield what a drop lacks.

    Whether `hides` is true and the host measured was typical takes a person.
    """
    lines = rule["match"]
    if unknown := [line["field"] for line in lines if line["field"] not in fields]:
        yield f"rules/fields.json has no {', '.join(unknown)}"
        return
    if max(max(one["records"], one["bytes"]) for one in rule["measured"]) < MIN_SHARE:
        yield f"it leaves out under {MIN_SHARE:.0%} of every selection measured"
    if not any(is_fixed(rule, line, fields) for line in lines):
        yield "no line tests something the person watched can't choose"
    if not any(narrows(rule, line, fields) for line in lines):
        yield "nothing narrows it to one kind of message"
    tested = twice((line["field"], bool(line.get("not"))) for line in lines)
    if tested:
        yield f"two lines test {tested[0][0]}, which narrows it no further than one"
    templated = any(
        fields[line["field"]]["type"] == "template" and not line.get("not")
        for line in lines
    )
    for line in lines:
        kind = fields[line["field"]]["type"]
        if kind == "template":
            if operator(line) != "equals":
                yield f"{line['field']} takes `equals` alone, as a program's text is fixed"
            if any(len(WORDS.findall(HOLE.sub(" ", v))) < 2 for v in values(line)):
                yield f"{line['field']}: a template with no words of its own fits any message"
        if kind != "message":
            continue
        if operator(line) != "prefix" and not (
            templated and operator(line) == "suffix"
        ):
            yield f"{line['field']} takes `prefix` alone, or `suffix` beside a template"
        if not all(WORD.search(value) for value in values(line)):
            yield f"{line['field']}: a prefix with no whole word fits too many messages"
        if any("%" in value for value in values(line)):
            yield f"{line['field']}: end the prefix before the first %, which varies"
    if rule["source"] == "windows-event":
        yield from windows_faults(rule, fields)
    elif not any(
        fields[line["field"]]["type"] in ("message", "template") and not line.get("not")
        for line in lines
    ):
        yield "no line tests the message"


def windows_faults(rule: Rule, fields: Mapping[str, Rule]) -> Iterator[str]:
    """Yield what an Event Log query can't hold, and what is unsafe to leave out of one."""
    lines = rule["match"]
    if "sysmon" in rule["channel"].lower():
        yield "Sysmon's own config is where a Sysmon event is left out"
    if any(operator(line) != "equals" for line in lines):
        yield "an event query holds `equals` alone"
    texts = [rule.get("provider", ""), *(v for line in lines for v in values(line))]
    if any('"' in text for text in texts):
        yield "an event query can't hold a double quote"
    # A `not` line has one more, for an empty field.
    comparisons = sum(len(values(line)) + bool(line.get("not")) for line in lines)
    if comparisons + len(rule["event_ids"]) > MAX_COMPARISONS:
        yield f"it has over {MAX_COMPARISONS} values and event ids"
    # As the agent writes it: one before each line, and one between a `not` line's comparisons.
    joined = [1 + (len(values(line)) if line.get("not") else 0) for line in lines]
    if sum(joined) + ("provider" in rule) > MAX_ANDS:
        yield f"its query has over {MAX_ANDS} `and`s"
    # No list here says which programs can run others, so each one is taken to.
    programs = [
        line["field"]
        for line in lines
        if fields[line["field"]]["type"] in ("program", "command")
    ]
    if programs:
        yield f"{', '.join(programs)} names a program, which could be one that runs others"
    if rule["channel"].lower() == "security" and 4688 in rule["event_ids"]:
        yield "a program's start needs its exact command line"


def label_faults(rule: Rule, attack: Rule, fields: Mapping[str, Rule]) -> Iterator[str]:
    """Yield what is wrong with a label."""
    for technique in rule["label"]:
        if technique in attack["techniques"]:
            continue
        if technique not in attack["retired"]:
            yield f"{technique} is not in ATT&CK {attack['attack_version']}"
        elif not attack["retired"][technique]["now"]:
            yield f"MITRE retired {technique} and named no replacement"
    if any(line["field"] not in fields for line in rule.get("match", ())):
        yield "a line tests a field its source doesn't have"
    if LEADING_ID.match(rule.get("key", "")):
        yield "its key starts with a technique, which `label` says"
    if rule["source"] == "macos-key" and rule["key"] == "syslog":
        yield "`syslog` is the key of a unified log record, which no audit rule made"
    if len("_".join([*rule["label"], rule.get("key", "")])) > MAX_KEY_BYTES:
        yield f"its techniques and key pass the kernel's {MAX_KEY_BYTES} bytes"


def sample_faults(files: Files, platform: str) -> Iterator[str]:
    """Yield each drop the stored records don't prove, and each attack a drop takes."""
    name = f"rules/samples/{platform}.json"
    stored = files.get(name, {"attacks": [], "tests": []})
    rules = files.get(f"rules/noise/{platform}.json", {"rules": []})["rules"]
    fields = files["rules/fields.json"]
    known = {"channel", "provider", "event_id", "process"}
    known = known.union(*(fields.get(source, ()) for source in SOURCES[platform]))
    for one in (*stored["attacks"], *stored["tests"]):
        record = one["record"]
        # A record no rule could read would prove a drop safe.
        if unknown := sorted(set(record) - known):
            yield f"{name}: rules/fields.json has no {', '.join(unknown)}"
        if not (record.get("channel") or record.get("process")):
            yield f"{name}: a record names no channel or process: {record}"
        if "channel" in record and type(record.get("event_id")) is not int:
            yield f"{name}: a record with a channel has a number as its event_id: {record}"
    if rules and not stored["attacks"]:
        yield f"{name} has no attack record, so no drop ships on {platform}"
    for rule in rules:
        fields = files["rules/fields.json"][rule["source"]]
        mine = [one for one in stored["tests"] if one["rule"] == rule["id"]]
        for one in stored["attacks"]:
            if holds(rule, one["record"], fields):
                yield f"{rule['id']}: it drops the attack record `{one['name']}`"
        kept = [one["record"] for one in mine if not one["dropped"]]
        # Close is an event the drop reads and lets by for what is in it.
        is_close = any(holds(rule | {"match": []}, one, fields) for one in kept)
        if not is_close or len(kept) == len(mine):
            yield f"{rule['id']}: it needs a test record it drops and a close one it keeps"
        for one in mine:
            if holds(rule, one["record"], fields) != one["dropped"]:
                yield f"{rule['id']}: wrong on the test record {one['record']}"
        for line in rule["match"]:
            if line.get("not") and all(record.get(line["field"]) for record in kept):
                yield f"{rule['id']}: no kept test record lacks {line['field']}"


def field_faults(fields: Mapping[str, Mapping[str, Rule]]) -> Iterator[str]:
    """Yield each Windows field whose place in an event a query can't be made from."""
    for name, field in fields["windows-event"].items():
        # A test of another field would have Windows drop what the checks here keep.
        tests = {
            "System": (f"Security[@{name}{{}}]", f"{name}{{}}"),
            "EventData": (f'Data[@Name="{name}"]{{}}',),
        }
        if field["test"] not in tests.get(field["element"], ()):
            yield f"rules/fields.json: {name} needs an element, and a test of itself with one {{}}"


def size_faults(rules: Sequence[Rule], fields: Mapping[str, Rule]) -> Iterator[str]:
    """Yield each query and predicate the drops make too long for its OS."""

    def length(rule: Rule) -> int:
        known = fields[rule["source"]]
        tests = (
            len(known.get(line["field"], {}).get("test", line["field"])) + len(v) + 12
            for line in rule["match"]
            for v in values(line)
        )
        return 200 + 20 * len(rule.get("event_ids", ())) + sum(tests)

    drops = [rule for rule in rules if "drop" in rule]
    selected = [
        {part["channel"].lower() for part in rule["select"]}
        for rule in rules
        if "query_id" in rule
    ]
    lengths = Counter[str]()
    for rule in drops:
        lengths[rule.get("channel", "the unified log").lower()] += length(rule)
    for where, total in lengths.items():
        # Each Query of a channel holds every drop on it.
        queries = sum(where in channels for channels in selected) or 1
        if total * queries > MAX_DROPS_TEXT:
            yield f"the drops on {where} make a query of over {MAX_DROPS_TEXT} characters"


def schema_faults(name: str, file: Any, schema: Rule) -> list[str]:
    """Return what a file breaks of a schema."""
    found = []
    for error in Validator(schema).iter_errors(file):
        cause = jsonschema.exceptions.best_match([error]) or error
        at = "/".join(map(str, error.absolute_path))
        found.append(f"{name}: {at}: {cause.message[:300]}")
    return found


def form_faults(name: str, file: Any, schema: Rule) -> Iterator[str]:
    """Yield what a rules file breaks of the schema, or holds that belongs elsewhere."""
    if errors := schema_faults(name, file, schema):
        yield from errors
        return
    folder, _, platform = (
        name.removeprefix("rules/").removesuffix(".json").partition("/")
    )
    if folder == "collect" and not file["rules"]:
        yield f"{name}: it collects nothing"
    for rule in file["rules"]:
        if not name.startswith("rules/"):
            in_place = rule.get("source") == "macos-key"
        elif folder == "collect":
            in_place = "collect" in rule and ("query_id" in rule) == (
                platform == "windows"
            )
        else:
            in_place = FOLDERS[folder] in rule and rule["source"] in SOURCES[platform]
        if not in_place:
            yield f"{name}: {rule['id']}: this rule belongs in another file"
        if "]]>" in json.dumps(rule):
            yield f"{name}: {rule['id']}: `]]>` ends an XML text"
        # A query list's comments hold each rule's reason.
        for part in [rule, *rule.get("suppress", ())] if "collect" in rule else ():
            for key in ("why", "hides"):
                if "--" in part.get(key, ""):
                    yield f"{name}: {rule['id']}: `--` in `{key}` ends an XML comment"
        queries = [*rule.get("select", ()), *rule.get("suppress", ())]
        if "query_id" in rule and any(
            one["xpath"].count(" and ") > MAX_ANDS for one in queries
        ):
            yield (
                f"{name}: {rule['id']}: more than {MAX_ANDS} `and`s in one query, "
                "which can make Windows return the whole channel"
            )


def event_ids(xpath: str) -> list[int]:
    """Return the event ids a Windows query asks for."""
    found = {int(id) for id in ONE_EVENT.findall(xpath)}
    for first, last in SPAN.findall(xpath):
        found.update(range(int(first), min(int(last), MAX_EVENT_ID) + 1))
    return sorted(found)


def audit_faults(rules: Iterable[Rule], table: Rule) -> Iterator[str]:
    """Yield each Security event a query selects with no subcategory, or the other way round.

    A provider's name stands for its events where the query has no event id.
    """
    paths = [
        (rule["id"], part["xpath"])
        for rule in rules
        if isinstance(rule.get("select"), list)
        for part in rule["select"]
        if part["channel"].lower() == "security"
    ]
    text = " ".join(path for _, path in paths)
    selected = set(event_ids(text))
    rows = table["subcategories"]
    kinds = ("success", "failure", "always")
    listed = {event for row in rows for kind in kinds for event in row.get(kind, ())}
    for key in ("name", "id"):
        for value in twice(row[key] for row in rows):
            yield f"{AUDIT}: {value} has two rows"
    for event in sorted(selected - listed):
        yield f"{AUDIT}: no subcategory has event {event}, which a query selects"
    for event in sorted(listed - selected):
        yield f"{AUDIT}: no query selects event {event}"
    names = {name for row in rows for name in row.get("providers", ())}
    for name in sorted(names - {name for _, name in PROVIDER.findall(text)}):
        yield f"{AUDIT}: no query selects {name}"
    for rule, path in paths:
        if "EventID" in ONE_EVENT.sub("", SPAN.sub("", path)):
            yield f"{AUDIT}: {rule} tests an event id by more than `=` and a closed range"
        named = {name for _, name in PROVIDER.findall(path)}
        if "EventID" not in path and not (named and named <= names | ALWAYS_WRITTEN):
            yield f"{AUDIT}: no subcategory has what {rule} selects without an event id"


def faults(files: Files, extra: Files | None = None) -> list[str]:
    """Return what is wrong with the rules, and with macOS labels files given by name."""
    schema, fields = files["rules/schema.json"], files["rules/fields.json"]
    mine = (n for n in files if n.startswith("rules/"))
    if unread := sorted(n for n in mine if n not in READ):
        return [f"{name}: nothing reads this file" for name in unread]
    folders = tuple(f"rules/{folder}/" for folder in FOLDERS)
    checked = {name: files[name] for name in files if name.startswith(folders)}
    checked |= extra or {}
    form = [
        f for name, file in checked.items() for f in form_faults(name, file, schema)
    ]
    if AUDIT not in files and "rules/collect/windows.json" in files:
        return [f"{AUDIT}: missing, and rules/collect/windows.json needs it"]
    if AUDIT in files:
        shape = {"$ref": "#/$defs/windowsAudit", "$defs": schema["$defs"]}
        form += schema_faults(AUDIT, files[AUDIT], shape)
    if form:
        return form
    rules = [rule for file in checked.values() for rule in file["rules"]]
    found = [f"{one}: two rules have this id" for one in twice(r["id"] for r in rules)]
    queries = [rule["query_id"] for rule in rules if "query_id" in rule]
    found += [f"query_id {one}: two rules have it" for one in twice(queries)]
    keys = [f"{rule['source']} {rule['key']}" for rule in rules if "key" in rule]
    found += [f"{one}: two rules have it" for one in twice(keys)]
    found += [*field_faults(fields), *size_faults(rules, fields)]
    if AUDIT in files:
        found += audit_faults(rules, files[AUDIT])
    suppressed = max((len(rule.get("suppress", ())) for rule in rules), default=0)
    dropped = Counter(
        r["channel"].lower() for r in rules if "drop" in r and "channel" in r
    )
    if (
        max(len(queries), suppressed + max(dropped.values(), default=0))
        > MAX_QUERY_PARTS
    ):
        found.append(
            f"a query list has over {MAX_QUERY_PARTS} queries, or one has as many drops"
        )
    for rule in rules:
        why: Iterable[str] = ()
        if "drop" in rule:
            why = drop_faults(rule, fields[rule["source"]])
        elif "label" in rule:
            here = fields.get(rule["source"], {})
            why = label_faults(rule, files["attack/attack.json"], here)
        found += [f"{rule['id']}: {one}" for one in why]
    return found or [f for platform in SOURCES for f in sample_faults(files, platform)]


def filed(rule: Rule) -> str:
    """Return what a drop or a label is filed under."""
    keys = [
        "channel",
        "event_ids",
        "provider",
        "provider_prefix",
        "programs",
        "process",
        "key",
        "literal",
    ]
    return ", ".join(f"{key} {rule[key]}" for key in keys if key in rule)


def notes(files: Files, extra: Files | None = None) -> Iterator[str]:
    """Yield what passes and a person should see."""
    attack, fields = files["attack/attack.json"], files["rules/fields.json"]
    labels = list(rules_of(files, "labels").values())
    labels += [rule for file in (extra or {}).values() for rule in file["rules"]]
    for rule in labels:
        for technique in rule["label"]:
            if now := attack["retired"].get(technique, {}).get("now"):
                yield f"{rule['id']}: {technique} is now {now}"
    for rule in rules_of(files, "noise").values():
        lines = [x for x in rule["match"] if is_fixed(rule, x, fields[rule["source"]])]
        yield (
            f"{rule['id']}: a person can set every other line, which leaves"
            f" {filed(rule)} {json.dumps(lines)}"
        )
        for label in labels:
            on = [one.get("channel", "").lower() for one in (rule, label)]
            if on[0] == on[1] != "" and set(rule["event_ids"]) & set(
                label["event_ids"]
            ):
                yield f"{rule['id']}: it drops events {label['id']} labels"


def code(text: str) -> str:
    """Return text as a Markdown code span."""
    return "`" + text.replace("`", "'") + "`"


def collected(rule: Rule | None) -> list[str]:
    """Return what a collect rule picks up, leaves out and hurries, a line each."""
    if rule is None:
        return []
    if isinstance(rule["select"], str):
        return [rule["select"]]
    parts = [("select", part) for part in rule["select"]]
    parts += [("suppress", part) for part in rule.get("suppress", ())]
    return [
        *(f"{verb} {part['channel']}: {part['xpath']}" for verb, part in parts),
        *(["urgent"] if "urgent" in rule else []),
    ]


def hosts(rule: Rule) -> set[tuple[str, str]]:
    """Return each profile that picks a rule up, and what its hosts are without."""
    found = set()
    for name in places(rule):
        at = LEVELS.index(name) if name in LEVELS else None
        found.update([name] if at is None else LEVELS[at:])
    lacks = [rule["without"]] if "without" in rule else ["", "sysmon", "audit"]
    return {(name, one) for name in found for one in lacks}


def places(rule: Rule) -> list[str]:
    """Return the level, overlays and services a rule names.

    The revision a change is compared with can hold one name in place of a list.
    """
    where = rule["collect"]
    return [where] if isinstance(where, str) else where


def placed(rule: Rule) -> str:
    """Return where a rule is picked up, in words."""
    lacks = f" without {rule['without']}" if "without" in rule else ""
    return " and ".join(places(rule)) + lacks


def is_narrowed(old: Rule, new: Rule | None) -> bool:
    """Return True when a rule may pick up less than it did, as any changed query may."""
    if new is None or hosts(old) - hosts(new):
        return True
    before, after = set(collected(old)), set(collected(new))
    less = any(not one.startswith(("suppress ", "urgent")) for one in before - after)
    return less or any(one.startswith("suppress ") for one in after - before)


def changes(before: Sequence[str], after: Sequence[str]) -> list[str]:
    """Return the lines that went and the lines that came."""
    return [
        *(f"  - before: {code(one)}" for one in before if one not in after),
        *(f"  - after: {code(one)}" for one in after if one not in before),
    ]


def drop_lines(rule: Rule | None) -> list[str]:
    """Return where a drop applies and each of its lines."""
    return [filed(rule), *map(json.dumps, rule["match"])] if rule else []


def label_lines(rule: Rule | None) -> list[str]:
    """Return which events a label is for and what they get."""
    if not rule:
        return []
    match = f" {json.dumps(rule['match'])}" if "match" in rule else ""
    return [f"{filed(rule)}{match}: {' '.join(rule['label']) or 'no technique'}"]


def drop_told(rule: Rule) -> str:
    """Return a drop's reason, what it hides and its share."""
    shares = "; ".join(
        f"{one['records']:.1%} of the records and {one['bytes']:.1%} of the bytes of"
        f" {one['of']}, on {one['on']}"
        for one in rule["measured"]
    )
    return f"{rule['why']} Hides: {rule['hides']} Share: {shares}."


def service_lines(service: Rule, oses: set[str]) -> list[str]:
    """Return what brings a service in, and what is read or watched of it."""
    found = [f"overlay {one}" for one in service["overlays"]]
    for system, held in service["on"].items():
        if system in oses:
            found.append(f"on {system}")
            found += [
                f"{system} {key} {one}" for key in WATCHED for one in held.get(key, ())
            ]
    return found


def left_out(service: Rule, oses: set[str]) -> dict[str, str]:
    """Return what is left out of a service, each with the line it is taken from."""
    found = {}
    if service.get("by_name_only"):
        found["leaves out a host that doesn't name it"] = ""
    for system, held in service["on"].items():
        if system not in oses:
            continue
        for secret, programs in held.get("readers", {}).items():
            for program in programs:
                line = f"leaves out {system} reads of {secret} by {program}"
                found[line] = f"{system} secrets {secret}"
        starts = held.get("starts_programs_if", {"files": ()})
        for file in starts["files"]:
            line = f"leaves out {system} programs it starts where {file} has {starts['line']}"
            found[line] = f"on {system}"
    return found


def audited(files: Files, outcome: str) -> dict[str, int | str]:
    """Return each event or provider a subcategory is asked for, by a line that says so."""
    rows = files.get(AUDIT, {"subcategories": []})["subcategories"]
    return {
        f"{row['name']} ({row['id']}): {one}": one
        for row in rows
        for one in (*row[outcome], *row.get("providers", ()))
    }


def reach(old: Files, new: Files) -> Iterator[tuple[str, str, bool, list[str]]]:
    """Yield each service and audit outcome that changed.

    Each has its id, what it is, whether it picks up less, and its changes.
    """
    was, now = (
        {one["id"]: one for one in files.get(SERVICES, {"services": []})["services"]}
        for files in (old, new)
    )
    # A copy has the files of its own OS alone, and services.json has every OS.
    oses = {Path(name).stem for name in new} & SOURCES.keys()
    for one in was | now:
        sides = [side[one] for side in (was, now) if one in side]
        if not any(oses & side["on"].keys() for side in sides):
            continue
        before, after = (
            service_lines(side[one], oses) if one in side else [] for side in (was, now)
        )
        gaps, holes = (
            left_out(side[one], oses) if one in side else {} for side in (was, now)
        )
        # An exclusion that came with what it is taken from leaves out nothing new.
        less = bool(set(before) - set(after)) or any(
            one in was and holes[line] in ("", *before) for line in holes.keys() - gaps
        )
        if lines := changes([*before, *gaps], [*after, *holes]):
            yield one, "a service", less, lines
    rows = new.get(AUDIT, {"subcategories": []})["subcategories"]
    kinds = ("success", "failure", "always", "providers")
    kept = {one for row in rows for kind in kinds for one in row.get(kind, ())}
    for outcome in ("success", "failure"):
        # An event in no row any more went with the rule that selected it.
        before = [line for line, of in audited(old, outcome).items() if of in kept]
        after = list(audited(new, outcome))
        if lines := changes(before, after):
            yield f"audit-{outcome}", AUDIT, not set(before) <= set(after), lines


def report(old: Files, new: Files) -> tuple[str, list[str]]:
    """Return what changes on a host as Markdown, worst first, and the collections cut."""
    cut, dropped, wider, undropped, labels, ids = [], [], [], [], [], []
    was, now = rules_of(old, "collect"), rules_of(new, "collect")
    for one, rule in was.items():
        after = now.get(one)
        if is_narrowed(rule, after):
            ids.append(one)
            where = f"{placed(rule)} to {placed(after)}" if after else "removed"
            cut.append(f"- {code(one)} ({where}): {rule['why']}")
            cut += changes(collected(rule), collected(after))
    for one, rule in now.items():
        before = was.get(one)
        same = before and (hosts(before), collected(before)) == (
            hosts(rule),
            collected(rule),
        )
        if one not in ids and not same:
            wider.append(f"- {code(one)} ({placed(rule)}): {rule['why']}")
            wider += changes(collected(before), collected(rule))
    for one, what, less, lines in reach(old, new):
        (cut if less else wider).extend([f"- {code(one)} ({what})", *lines])
        ids += [one] if less else []
    was, now = rules_of(old, "noise"), rules_of(new, "noise")
    for one, rule in now.items():
        if lines := changes(drop_lines(was.get(one)), drop_lines(rule)):
            dropped += [f"- {code(one)}: {drop_told(rule)}", *lines]
    undropped += [f"- {code(one)}: {was[one]['why']}" for one in was if one not in now]
    was, now = rules_of(old, "labels"), rules_of(new, "labels")
    for one in was | now:
        if lines := changes(label_lines(was.get(one)), label_lines(now.get(one))):
            labels += [f"- {code(one)}", *lines]
    versions = [
        side.get("attack/attack.json", {}).get("attack_version") for side in (old, new)
    ]
    if versions[0] != versions[1]:
        labels.append(f"- ATT&CK {versions[0]} to {versions[1]}")
    sections = {
        "Collection removed or narrowed": cut,
        "Noise drops added or changed": dropped,
        "Collection added or changed": wider,
        "Noise drops removed": undropped,
        "Labels": labels,
    }
    told = [
        f"## {title}\n\n" + "\n".join(rows) for title, rows in sections.items() if rows
    ]
    return "\n\n".join(told or ["No rule changes what a host does."]) + "\n", ids


def change_faults(old: Files, new: Files, cut: Iterable[str], body: str) -> list[str]:
    """Return each cut collection the text gives no reason for, and each `rev` left behind."""
    given = set(re.findall(r"^\W*collect ([a-z0-9-]+)(?::| -) *\S", body, re.MULTILINE))
    found = [
        f"{one}: it collects less, so the pull request needs `collect {one}: <reason>`"
        for one in cut
        if one not in given
    ]
    was = rules_of(old, "noise")
    for one, rule in rules_of(new, "noise").items():
        changed = one in was and drop_lines(was[one]) != drop_lines(rule)
        if changed and rule["rev"] <= was[one]["rev"]:
            found.append(f"{one}: what it drops has changed, so its `rev` goes up")
    return found


def main() -> int:
    """Check the rules, and with --base what changed since."""
    parser = argparse.ArgumentParser(description=__doc__)
    since = parser.add_mutually_exclusive_group()
    since.add_argument("--base", metavar="REF", help="a git ref to compare with")
    since.add_argument("--before", type=Path, help="a folder to compare with")
    parser.add_argument("--report", type=Path, help="write what changed to this file")
    parser.add_argument("labels", nargs="*", type=Path, help="a macOS labels file")
    args = parser.parse_args()
    files = load(ROOT)
    extra = {
        str(p.absolute()): parse(p.read_text(encoding="utf-8")) for p in args.labels
    }
    found = [
        f"{p}: it is over the {MAX_LABELS_BYTES} bytes the agent reads"
        for p in args.labels
        if p.stat().st_size > MAX_LABELS_BYTES
    ]
    found += faults(files, extra)
    if (args.base or args.before) and not found:
        old = load_at(ROOT, args.base) if args.base else load(args.before)
        text, cut = report(old, files)
        if args.base:
            found = change_faults(old, files, cut, os.environ.get("PR_BODY", ""))
        elif cut:
            text += (
                "\nThis fails its check until the text here says why each one goes, as a"
                " line `collect <id>: <reason>`.\n"
            )
        if args.report:
            args.report.write_text(text, encoding="utf-8", newline="\n")
    for one in found:
        print(one, file=sys.stderr)
    if found:
        return 1
    for one in notes(files, extra):
        print(f"note: {one}")
    print(f"{sum(len(rules_of(files, folder)) for folder in FOLDERS)} rules checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
