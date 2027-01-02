# /// script
# requires-python = ">=3.15"
# dependencies = ["pyyaml==6.0.5", "jsonschema==4.26.0", "referencing==0.37.0"]
#
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/compliance.py
# Purpose:   The reference compliance judge, and the check that compliance/ agrees with itself
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/compliance.py [--write]
# It checks every case and the JSON twin, and exits 1 on a difference. --write renders the twin
# and fills in the records of a case that has none.

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Self

import jsonschema
import yaml
from jsonschema import validators
from jsonschema.protocols import Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parent.parent / "compliance"
TWIN = ROOT / "compliance.json"
# The versions a live test asks for one by one, so one it lacks was refused.
ASKED = ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")
AXES = ("versions", "ciphers", "groups", "signatures", "certificates")

type Doc = dict[str, Any]

PASS, WARN, UNKNOWN, FAIL, OTHER = "pass", "warn", "unknown", "fail", "other"
STATUS = {
    UNKNOWN: (0, "Unknown"),
    PASS: (1, "Pass"),
    WARN: (2, "Warning"),
    FAIL: (3, "Fail"),
    OTHER: (99, "Other"),
}
# The summary takes the last of these any check has.
WORSE = (OTHER, PASS, WARN, UNKNOWN, FAIL)
COUNTED = {
    PASS: "passed",
    WARN: "warned",
    FAIL: "failed",
    UNKNOWN: "unreadable",
    OTHER: "not_in_use",
}
SEVERITY = {"low": 2, "medium": 3, "high": 4, "critical": 5}
UNREADABLE = {
    "permission_denied": "the reader has no permission",
    "not_found": "its settings were not found",
    "timeout": "reading it took too long",
    "too_large": "its settings are over the size limit",
    "not_set": "it is not set, and this version's default is not known",
    "untrusted": "an account that is not an administrator can change its settings",
    "error": "its settings could not be read",
}
SAYS = {
    PASS: "{target}, {title}: meets {against}",
    WARN: "{target}, {title}: meets {against} for now ({detail})",
    FAIL: "{target}, {title}: does not meet {against} ({detail})",
    UNKNOWN: "{target}, {title}: could not be checked ({detail})",
    OTHER: "{target}, {title}: does not apply ({detail})",
}
FULL_EVERY = timedelta(hours=24)
MAX_NAME, MAX_VALUE, MAX_DETAIL, MAX_TEXT = 64, 256, 500, 800
# A list inside a detail, which leaves room for the words around it.
MAX_PART = 150
# More values than this and a fact is too large to judge.
MAX_VALUES = 512
CODE = r"0x[0-9A-F]{4}"
VERSION = r"[0-9]{1,9}(\.[0-9]{1,9}){0,7}"
# What a config setting can say without being on the check's list and still be shown.
PLAIN_WORDS = frozenset(
    ("yes", "no", "on", "off", "true", "false", "enabled", "disabled", "none")
)
NOT_SHOWN = "a value not shown"
# What a service's own default can say that is a list of suites and not one.
KEYWORDS = frozenset(("DEFAULT", "HIGH", "MEDIUM"))
# Why a reporter would not run with something it uses.
UNTRUSTED = {
    "writable": "can be changed by an account that is not an administrator",
    "link": "is a link",
    "unread": "could not be looked at",
    "mismatch": "is not the one this version came with",
}


class ProfileError(ValueError):
    """A profile that can't be used, with the reason."""

    code = "profile_error"


class ChecksError(ValueError):
    """A site's check file that can't be used, with the reason."""

    code = "checks_error"


def norm(name: str) -> str:
    """Return the form in which two spellings of a name are equal."""
    return re.sub(r"[-. ]", "_", name.lower())


def rsa_bits(name: str) -> int | None:
    """Return the size in an RSA key's name, or None for any other name."""
    size = re.fullmatch(r"rsa_([1-9][0-9]{2,4})", norm(name))
    return int(size[1]) if size else None


def word(value: str | int | bool) -> str:
    """Return a value of a check as JSON writes it, a text without its quotes."""
    return value if isinstance(value, str) else json.dumps(value)


def folded(value: str) -> str:
    """Return a value with its ASCII letters in lower case, and no others."""
    return "".join(c.lower() if c.isascii() else c for c in value)


def width(text: str) -> int:
    """Return the length of text in JSON, where a quote or a backslash takes two."""
    return len(text) + text.count('"') + text.count("\\")


def clean(value: Any, limit: int = MAX_VALUE) -> str:
    """Return value as printable ASCII, cut to limit characters of JSON."""
    text = re.sub(r"[^\x20-\x7e]", "?", str(value)[:limit])
    while width(text) > limit:
        text = text[:-1]
    return text


def joined(items: Sequence[str], limit: int = MAX_TEXT) -> str:
    """Return items as one list, saying how many did not fit in limit."""
    text = ", ".join(items)
    kept = len(items)
    while width(text) > limit:
        kept -= 1
        text = ", ".join(items[:kept]) + f" and {len(items) - kept} more"
    return text


def labelled(value: Any, limit: int) -> str:
    """Return a profile's name or version as a record has it, nothing for any other type."""
    is_number = isinstance(value, int | float) and not isinstance(value, bool)
    text = json.dumps(value) if is_number else value
    return clean(text, limit) if isinstance(text, str) else ""


def named(names: Iterable[str]) -> list[str]:
    """Return names as a record shows them, a cut one with an end that no name can have."""
    kept = {name: clean(name, MAX_NAME) for name in names}
    cut = {name: clean(name, MAX_NAME - 1) + "?" for name in kept}
    shown = (kept[n] if len(n) == len(kept[n]) else cut[n] for n in kept)
    return list(dict.fromkeys(shown))


def as_list(value: Any) -> list[Any]:
    """Return one item, or a list of them, as a list."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


@dataclass(frozen=True, slots=True)
class Axis:
    """What one axis of a profile takes.

    Attributes:
        allow: Names that pass.
        until: Names that pass with a warning, up to and including a date.
        require: Names that must be there, each from a date or always.
    """

    allow: tuple[str, ...] = ()
    until: tuple[tuple[str, date], ...] = ()
    require: tuple[tuple[str, date | None], ...] = ()

    def wanted(self) -> str:
        """Return each accepted name, with its last day where it has one."""
        return joined([*self.allow, *(f"{n} until {day}" for n, day in self.until)])

    def whole(self) -> Self:
        """Return the axis with each name it requires accepted too."""
        allow = [*self.allow]
        for name, _ in self.require:
            # The date of a smaller RSA key is no date for the size it requires.
            if match(name, [*allow, *dict(self.until)]) not in (name, *allow):
                allow.append(name)
        return replace(self, allow=tuple(allow))

    def entry(self, name: str) -> str | None:
        """Return what says what name gets, for an RSA key the one nearest its size."""
        return match(name, [*self.allow, *dict(self.until)])

    def accepts(self, name: str, today: date) -> bool:
        """Return whether a name passes today, with a warning or without."""
        entry = self.entry(name)
        dated = dict(self.until)
        return entry is not None and (entry not in dated or today <= dated[entry])


def match(name: str, entries: Sequence[str]) -> str | None:
    """Return the entry that takes name, an RSA entry taking its size or larger."""
    if name in entries:
        return name
    bits = rsa_bits(name)
    if bits is None:
        return None
    sizes = [size for size in map(rsa_bits, entries) if size is not None]
    fits = [size for size in sizes if size <= bits]
    return f"RSA-{max(fits)}" if fits else None


@dataclass(frozen=True, slots=True)
class Names:
    """Every spelling of every known name, per axis."""

    index: dict[str, dict[str, str]]

    @classmethod
    def load(cls, *docs: Mapping[str, Any]) -> Self:
        """Return the names of docs, an earlier one winning over a later one."""
        index: dict[str, dict[str, str]] = {axis: {} for axis in AXES}
        for doc in docs:
            for axis, rows in doc.items():
                for name, row in rows.items() if axis in index else ():
                    code = [row["code"]] if "code" in row else []
                    for spelling in [name, *row.get("also", []), *code]:
                        index[axis].setdefault(norm(spelling), name)
        return cls(index)

    def find(self, axis: str, name: str) -> str | None:
        """Return the IANA name for any spelling of it."""
        if not name.isascii():
            return None
        if axis == "certificates" and (bits := rsa_bits(name)):
            return f"RSA-{bits}"
        return self.index[axis].get(norm(name))

    def canonical(self, axis: str, values: Sequence[str]) -> list[str]:
        """Return values by IANA name or as written, each once, in the order found."""
        return list(dict.fromkeys(self.find(axis, v) or v for v in values))


@dataclass(frozen=True, slots=True)
class Profile:
    """A profile with its base merged in."""

    name: str
    version: str
    axes: dict[str, Axis]
    names: Doc

    def digest(self) -> str:
        """Return the SHA-256 of the lists and names, the same in every reporter."""
        lines = [f"{self.name} {self.version}"]
        for key in AXES:
            for name, row in sorted(self.names.get(key, {}).items()):
                also = ",".join(norm(other) for other in row.get("also", []))
                lines.append(f"{key} name {norm(name)} {row.get('code', '-')} {also}")
        for key in AXES:
            if (axis := self.axes.get(key)) is None:
                continue
            if not (axis.allow or axis.until or axis.require):
                lines.append(f"{key} takes nothing")
            lines += [f"{key} allow {n}" for n in axis.allow]
            lines += [f"{key} until {n} {day}" for n, day in axis.until]
            lines += [f"{key} require {n} {day or '-'}" for n, day in axis.require]
        return hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()


def read_axis(key: str, value: Any, names: Names) -> Axis:
    """Return one axis with every name looked up."""

    def known(name: str) -> str:
        found = names.find(key, name)
        if found is None:
            raise ProfileError(f"{key}: {clean(name, MAX_NAME)} is not a known name")
        return found

    body = value if isinstance(value, dict) else {"allow": value}
    until = [
        (known(entry["name"]), date.fromisoformat(entry["date"]))
        for entry in as_list(body.get("until"))
    ]
    require: list[tuple[str, date | None]] = []
    for entry in as_list(body.get("require")):
        if isinstance(entry, dict):
            starts = date.fromisoformat(entry["from"])
            require.append((known(entry["name"]), starts))
        else:
            require.append((known(entry), None))
    allow = [known(name) for name in as_list(body.get("allow"))]
    for names_of_one in ([*(n for n, _ in until), *allow], [n for n, _ in require]):
        twice = (n for i, n in enumerate(names_of_one) if n in names_of_one[:i])
        if (name := next(twice, None)) is not None:
            raise ProfileError(f"{key}: {name} is there twice")
    return Axis(tuple(allow), tuple(until), tuple(require))


def merge(base: Axis, more: Axis) -> Axis:
    """Return base with more added, whose word on a name wins."""
    kept = [name for name in base.allow if name not in dict(more.until)]
    allow = tuple(dict.fromkeys([*kept, *more.allow]))
    until = {n: day for n, day in [*base.until, *more.until] if n not in allow}
    require = dict([*base.require, *more.require])
    return Axis(allow, tuple(until.items()), tuple(require.items()))


def own_names_hold(names: Doc) -> bool:
    """Return whether each spelling of a profile's own names is of one name.

    A word such as AES128 or ECDHE+AESGCM is a class of cipher suites in OpenSSL, and each
    suite's name has a dash or an underscore. TLSv1.2 is one too, however it's spelled.
    """
    for axis, rows in names.items():
        spelled = [
            {norm(s) for s in (name, *row.get("also", []), row.get("code", name))}
            for name, row in rows.items()
        ]
        spellings = [spelling for of_one in spelled for spelling in of_one]
        reserved = {norm(word) for word in KEYWORDS}
        if len(set(spellings)) != len(spellings) or reserved & set(spellings):
            return False
        words = [s for name, row in rows.items() for s in (name, *row.get("also", []))]
        # An RSA key's size is no other algorithm's name, as any larger one passes for it.
        if any(rsa_bits(s) is not None for s in words):
            return False
        if axis == "ciphers" and any(
            "+" in s or not re.search("[-_]", s) or norm(s).startswith("tlsv")
            for s in words
        ):
            return False
    return True


def load_profile(
    doc: Doc, builtin: Mapping[str, Doc], names_doc: Doc
) -> tuple[Profile, Names]:
    """Return the profile doc describes, and the names it can use.

    Raises:
        ProfileError: The profile breaks its schema, has a name nothing knows or takes a
            built-in's name.
    """
    known = schema("profile")["properties"]
    if odd := sorted(str(key) for key in doc if key not in known):
        raise ProfileError(f"{clean(odd[0], MAX_NAME)} is not a key of a profile")
    wrong = mistakes("profile", doc)
    if [] in wrong:
        raise ProfileError("the profile is not valid")
    tops = {path[0] for path in wrong}
    taken = isinstance(doc["name"], str) and doc["name"] in builtin
    if taken and doc != builtin[doc["name"]] and not {"schema", "name"} & tops:
        raise ProfileError(f"name: {doc['name']} is a built-in profile's")
    if "names" not in tops and not own_names_hold(doc.get("names", {})):
        tops.add("names")
    if first := next((key for key in known if key in tops), ""):
        raise ProfileError(f"{first} is not valid")
    names = Names.load(names_doc, doc.get("names", {}))
    base = doc.get("extends")
    under = builtin[base] if base else {}
    axes = {key: read_axis(key, under[key], names) for key in AXES if key in under}
    for key in (key for key in AXES if key in doc):
        axis = read_axis(key, doc[key], names)
        replaces = isinstance(doc[key], dict) and doc[key].get("replace", False)
        axes[key] = axis if replaces or key not in axes else merge(axes[key], axis)
    axes = {key: axis.whole() for key, axis in axes.items()}
    return Profile(doc["name"], doc["version"], axes, doc.get("names", {})), names


def pattern(
    _: Any, regex: str, value: Any, __: Doc
) -> Iterator[jsonschema.ValidationError]:
    """Match as ECMA-262 does, where `$` is the end and never before a last newline."""
    if isinstance(value, str) and not re.search(regex.replace("$", r"\Z"), value):
        yield jsonschema.ValidationError(f"{value!r} does not match {regex!r}")


def whole(_: Any, value: Any) -> bool:
    """Return whether value was written as a whole number, which 1.0 was not."""
    return isinstance(value, int) and not isinstance(value, bool)


def rule(name: str, registry: Registry | None = None) -> Validator:
    """Return the validator of one schema."""
    base = jsonschema.Draft202012Validator
    types = base.TYPE_CHECKER.redefine("integer", whole)
    exact = validators.extend(base, {"pattern": pattern}, type_checker=types)
    base.check_schema(doc := schema(name))
    formats = jsonschema.FormatChecker()
    return exact(doc, format_checker=formats, registry=registry or Registry())


def mistakes(name: str, doc: Any) -> list[list[Any]]:
    """Return the path to each part of doc that breaks a schema."""
    return [list(e.absolute_path) for e in rule(name).iter_errors(doc)]


def load_checks(rows: list[Doc]) -> dict[str, Doc]:
    """Return a site's checks by id.

    Raises:
        ChecksError: One breaks the schema, is not in the set site or is there twice.
    """
    if wrong := mistakes("checks", {"schema": 1, "checks": rows}):
        numbers = [path[1] + 1 for path in wrong if len(path) > 1]
        where = f"check {min(numbers)}" if len(numbers) == len(wrong) else "the file"
        raise ChecksError(f"{where} is not valid")
    checks: dict[str, Doc] = {}
    for check in rows:
        if not check["id"].startswith("site.") or "read" not in check:
            raise ChecksError(f"{check['id']} is not a site's own check")
        if "profile" in check["want"]:
            raise ChecksError(f"{check['id']} asks for a profile")
        if check["id"] in checks:
            raise ChecksError(f"{check['id']} is there twice")
        checks[check["id"]] = check
    return checks


def load_state(doc: Any, now: datetime) -> Doc | None:
    """Return the last scan's state, or None for one that can't be right."""
    if not rule("state").is_valid(doc):
        return None
    try:
        full = datetime.fromisoformat(doc["full"])
    except ValueError:
        return None
    return doc if full <= now else None


@dataclass(slots=True)
class Verdict:
    """What one check found."""

    result: str
    code: str
    detail: str = ""
    found: str = ""
    wanted: str = ""
    outside: str = ""
    until: str = ""
    live: str = ""
    lines: str = ""

    def note(self, word: str, texts: Iterable[str]) -> None:
        """Add a line of word for each text, by its length so no two lists read the same."""
        for text in texts:
            self.lines += f"{word} {len(text.encode('utf-8'))}:{text}\n"

    def told(self) -> str:
        """Return all that one fact came to, its own code first."""
        return f"code {len(self.code)}:{self.code}\n{self.lines}"

    def seen(self) -> str:
        """Return the SHA-256 of all that was found, as a list in a record can be cut."""
        return hashlib.sha256(self.lines.encode("utf-8")).hexdigest()


def why_unreadable(fact: Doc) -> str | None:
    """Return why a fact has nothing to judge, or None when it has."""
    if "unreadable" in fact:
        return fact["unreadable"]
    if len(fact.get("values", [])) > MAX_VALUES:
        return "too_large"
    return None


def unreadable(code: str, wanted: str) -> Verdict:
    """Return the verdict on a fact nothing could read."""
    verdict = Verdict(UNKNOWN, code, UNREADABLE[code], wanted=wanted)
    verdict.note("unread", [code])
    return verdict


@dataclass(slots=True)
class Grades:
    """The names of one fact by what the profile says of each."""

    refused: list[str] = field(default_factory=list)
    expired: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    dated: list[tuple[str, date]] = field(default_factory=list)


def grade(
    found: Sequence[str], key: str, axis: Axis, names: Names, today: date
) -> Grades:
    """Sort names by what the axis says of each."""
    grades = Grades()
    until = dict(axis.until)
    for name in found:
        if names.find(key, name) is None:
            grades.unknown.append(name)
        elif (entry := axis.entry(name)) is None:
            grades.refused.append(name)
        elif entry in until:
            if today > until[entry]:
                grades.expired.append(name)
            else:
                grades.dated.append((name, until[entry]))
    return grades


def version_limited(
    fact: Doc, key: str, axis: Axis, names: Names, absent: Sequence[str], today: date
) -> bool:
    """Return whether no setting of the installed version meets the profile."""
    if fact.get("fixed", False):
        return True
    if "available" not in fact:
        return False
    available = names.canonical(key, fact["available"])
    none_fits = not any(axis.accepts(name, today) for name in available)
    fits = [name for name in available if axis.accepts(name, today)]
    return none_fits or any(
        not any(match(value, [name]) for value in fits) for name in absent
    )


def judge_axis(
    fact: Doc,
    live: Doc | None,
    key: str,
    profile: Profile,
    names: Names,
    today: date,
    is_part: bool,
) -> Verdict:
    """Judge one TLS fact, with the live test of it where there was one.

    With is_part another fact says that there may be more, so no name counts as missing.
    """
    axis = profile.axes.get(key)
    if axis is None:
        return Verdict(OTHER, "not_in_profile", "the profile sets nothing for it")
    off = fact.get("off", False)
    cut = live["cut"] if live else None
    why = why_unreadable(fact)
    if why is None and not off and not fact["values"]:
        why = "not_set"
    readable = why is None
    values = names.canonical(key, fact.get("values", [])) if readable else []
    seen = names.canonical(key, live.get("values", [])) if live else []
    listed = names.canonical(key, live["listed"]) if live else []
    extra = [name for name in seen if name not in values and name not in listed]
    refused = [
        name
        for name in values
        if key == "versions" and live and "values" in live
        if name in ASKED and name not in seen and cut is None
    ]
    state = ""
    if live and "values" not in live:
        state = "failed"
    elif live:
        state = "differs" if extra or refused else "agrees"
        # What one address does says nothing of the one that didn't answer.
        if cut and not extra:
            state = "failed"
        if not readable:
            state = "only"
    if why is not None:
        verdict = unreadable(why, axis.wanted())
        verdict.found = joined(named(seen))
    elif not values and not extra:
        return Verdict(OTHER, "tls_off", "TLS is off", wanted=axis.wanted(), live=state)
    else:
        shown = [
            f"{name} (refused)" if name in refused else name for name in named(values)
        ]
        shown += [f"{name} (live)" for name in named(extra)]
        verdict = Verdict(PASS, "met", found=joined(shown), wanted=axis.wanted())
    verdict.live = state
    both = grade([*values, *extra], key, axis, names, today)
    # A service that takes TLS with it off in the config runs with an older one.
    in_use = seen if off else values
    whole = readable and not is_part and not (off and cut)
    # A name the version doesn't have does nothing in its config.
    has = names.canonical(key, fact["available"]) if "available" in fact else in_use
    missing = [
        (n, day)
        for n, day in axis.require
        if whole and not any(match(value, [n]) for value in in_use if value in has)
    ]
    absent = [name for name, day in missing if day is None or today >= day]
    outside = [*both.refused, *both.expired]
    verdict.outside = joined(outside)
    for word, texts in (
        ("value", values),
        ("live", extra),
        ("refused", refused),
        ("outside", outside),
        ("missing", absent),
    ):
        verdict.note(word, texts)
    if both.refused or both.expired or absent:
        parts = [
            f"{said}: {joined(found, MAX_PART)}"
            for said, found in (
                ("not allowed", both.refused),
                ("no longer allowed", both.expired),
                ("missing", absent),
            )
            if found
        ]
        verdict.result = FAIL
        if version_limited(fact, key, axis, names, absent, today):
            verdict.code = "version_limit"
            parts.append("this version has no setting that meets the profile")
        elif readable and (off or not (absent or set(outside) & set(values))):
            verdict.code = "live_differs"
            parts.append(
                "TLS is off in the config and on in the running service"
                if off
                else "the config does not show it, the running service does"
            )
        else:
            first = "expired" if both.expired else "missing"
            verdict.code = "not_allowed" if both.refused else first
        if not readable:
            parts.append("seen by the live test alone, as the config was not read")
        verdict.detail = joined(parts, MAX_DETAIL)
    elif off and cut:
        verdict.result, verdict.code = UNKNOWN, cut
        verdict.detail = (
            "TLS is off in the config, the running service takes it "
            "and its live test didn't end"
        )
    elif readable and both.unknown:
        verdict.result, verdict.code = UNKNOWN, "unrecognized"
        verdict.detail = f"not recognised: {joined(named(both.unknown), MAX_PART)}"
    elif readable and (both.dated or missing):
        last_days = [day for _, day in both.dated]
        last_days += [day - timedelta(days=1) for _, day in missing if day]
        verdict.until = min(last_days).isoformat()
        parts = [f"{name} until {day}" for name, day in both.dated]
        parts += [f"{name} needed from {day}" for name, day in missing]
        verdict.result, verdict.code = WARN, "allowed_until"
        verdict.detail = joined(parts, MAX_DETAIL)
    return verdict


def version_key(text: str) -> list[int]:
    """Return the numbers of a dotted version, so that 1.0 and 1.0.0 are equal."""
    parts = [int(part) for part in text.split(".")]
    while parts and parts[-1] == 0:
        parts.pop()
    return parts


def shown(value: str, check: Doc) -> str:
    """Return a value, or words in its place where it could be a secret."""
    kind, wanted = next(iter(check["want"].items()))
    if kind == "present":
        return "present"
    listed = {folded(word(entry)) for entry in as_list(wanted)}
    safe = (
        next(iter(check["read"])) in ("package", "file", "service")
        or folded(value) in listed | PLAIN_WORDS
        or (kind == "at_least" and re.fullmatch(VERSION, value))
    )
    return clean(value) if safe else NOT_SHOWN


def judge_value(fact: Doc, check: Doc) -> Verdict:
    """Judge a fact that is not about TLS against what its check wants."""
    kind, wanted = next(iter(check["want"].items()))
    if kind == "present":
        asked = "present" if wanted else "absent"
    else:
        lead = {"one_of": "", "none_of": "none of ", "at_least": "at least "}[kind]
        room = MAX_TEXT - len(lead)
        asked = lead + joined([word(entry) for entry in as_list(wanted)], room)
    why = why_unreadable(fact)
    if why is None and kind != "present" and not fact["values"]:
        why = "not_set"
    if why is not None:
        return unreadable(why, asked)
    values = [*fact["values"]]
    odd = [v for v in values if not re.fullmatch(VERSION, v)]
    if kind != "at_least" and (kind == "present" or "package" not in check["read"]):
        odd = []
    if kind == "present":
        outside: list[str] = []
        wrong = bool(values) != wanted
    elif kind == "at_least":
        floor = version_key(wanted)
        outside = [v for v in values if v not in odd and version_key(v) < floor]
        wrong = bool(outside)
    else:
        listed = {folded(word(entry)) for entry in as_list(wanted)}
        if kind == "one_of":
            outside = [v for v in values if folded(v) not in listed and v not in odd]
        else:
            outside = [v for v in values if folded(v) in listed]
        wrong = bool(outside)
    said = list(dict.fromkeys(shown(value, check) for value in values)) or ["absent"]
    verdict = Verdict(PASS, "met", found=joined(said), wanted=asked)
    verdict.note("value", values)
    verdict.note("outside", outside)
    if wrong:
        verdict.result, verdict.code = FAIL, "not_allowed"
        verdict.outside = joined(
            list(dict.fromkeys(shown(value, check) for value in outside))
        )
        found = joined(said, MAX_PART)
        verdict.detail = f"found {found}, wanted {clean(asked, MAX_PART)}"
    elif odd:
        verdict.result, verdict.code = UNKNOWN, "unrecognized"
        verdict.detail = "its value is not a plain version number"
    return verdict


@dataclass(frozen=True, slots=True)
class Scan:
    """What every record of one scan says about it."""

    case: Doc
    reference: Doc

    def uid(self, target: str, check: str) -> str:
        """Return the id of one finding, which no other host shares."""
        device = self.case["device"]
        return f"{device['hostname'].lower()}/{device['uid']}/{target}/{check}"

    def record(
        self,
        uid: str,
        title: str,
        why: tuple[str, int],
        verdict: Verdict,
        severity: int,
        said: str,
    ) -> Doc:
        """Return the fields a check record and a summary share."""
        reason, activity = why
        status_id, status = STATUS[verdict.result]
        now = datetime.fromisoformat(self.case["now"]).astimezone(UTC)
        return {
            "activity_id": activity,
            "category_uid": 2,
            "class_name": "Compliance Finding",
            "class_uid": 2003,
            "type_uid": 200300 + activity,
            "time": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "severity_id": severity,
            "message": clean(said, MAX_TEXT),
            "metadata": {
                "version": "1.10.0",
                "product": {"vendor_name": "HyperI", **self.case["product"]},
            },
            "device": self.case["device"],
            "finding_info": {"uid": uid, "title": title},
            "compliance": {
                "control": uid.rsplit("/", 1)[1],
                "standards": [self.reference["name"]],
                "status_id": status_id,
                "status": status,
                "status_code": verdict.code,
                "status_detail": verdict.detail,
            },
            "profile": self.reference,
            "report": {
                "schema": 1,
                "reason": reason,
                "scan_uid": self.case["scan_uid"],
                "checker_hash": self.case["checker_hash"],
            },
        }

    def check(
        self,
        check: Doc,
        target: Doc,
        method: str,
        why: tuple[str, int],
        verdict: Verdict,
        severity: int = 1,
    ) -> Doc:
        """Return the record of one check on one target.

        Args:
            check: The check, with its id and title.
            target: What it looked at.
            method: Where the value came from.
            why: Why the record is sent, and OCSF's activity_id: 1 the first time, 2 again,
                3 for a check that has gone.
            verdict: What the check found.
            severity: How much it matters.
        """
        uid = self.uid(target["id"], check["id"])
        says = SAYS[verdict.result]
        if verdict.code == "removed":
            says = "{target}, {title}: is no longer checked"
        said = says.format(
            target=target["name"],
            title=check["title"],
            against=self.reference["name"],
            detail=verdict.detail,
        )
        out = self.record(uid, check["title"], why, verdict, severity, said)
        out["target"] = {
            key: clean(target.get(key, ""))
            for key in ("id", "name", "kind", "version", "path", "role")
        }
        out["check"] = {
            "found": verdict.found,
            "wanted": verdict.wanted,
            "outside": verdict.outside,
            "until": verdict.until,
            "method": method,
            "live": verdict.live,
        }
        return out

    def summary(
        self,
        title: str,
        start: bool,
        verdict: Verdict,
        counts: Doc,
        said: str,
        severity: int = 4,
    ) -> Doc:
        """Return the record that closes the scan, or that says why there was none."""
        uid = self.uid("summary", f"{self.case['set']}.summary")
        why = ("start", 1) if start else ("interval", 2)
        out = self.record(uid, f"{title} summary", why, verdict, severity, said)
        out["report"] |= {"interval_secs": self.case["interval_secs"]} | counts
        return out


def matters(check: Doc, verdict: Verdict, lost: bool) -> int:
    """Return the severity of a verdict.

    An unknown the last scan could still tell matters as much as a failure. A `not_set`
    doesn't, as an OS update to a version nobody has measured gives it on every host at once.
    """
    failed = SEVERITY[check.get("severity", "high")]
    unsure = failed if lost and verdict.code != "not_set" else 2
    return {FAIL: failed, WARN: 2, UNKNOWN: unsure}.get(verdict.result, 1)


def rank(verdict: Verdict) -> tuple[int, bool, int]:
    """Return how bad a verdict is beside another on the same target and check.

    A `not_set` is the least of the unknowns, and the first date the worst of the warnings.
    """
    last = -date.fromisoformat(verdict.until).toordinal() if verdict.until else 0
    return WORSE.index(verdict.result), verdict.code != "not_set", last


def side(fact: Doc) -> tuple[str, ...]:
    """Return what a fact is about: a check on one side of one library or service."""
    target = fact["target"]
    ends = (target.get(key, "") for key in ("role", "version"))
    return (target["id"], fact["check"], *ends)


def judge_all(
    case: Doc, checks: Mapping[str, Doc], profile: Profile, names: Names, today: date
) -> list[tuple[Doc, Doc, Verdict]]:
    """Return each target and check once, with its worst fact and the verdict on it."""
    tested: dict[tuple[str, str], Doc] = {}
    for fact in (fact for fact in case["facts"] if fact["method"] == "live"):
        key = (fact["target"]["id"], fact["check"])
        # Every value any of the live tests saw, as each may have asked another address.
        held = tested.setdefault(key, {"cut": None, "listed": []})
        if (why := why_unreadable(fact)) is None:
            held["values"] = [*held.get("values", []), *fact.get("values", [])]
        else:
            # What the others saw stays, and nothing is told as refused.
            held["cut"] = held["cut"] or why
    for fact in (fact for fact in case["facts"] if fact["method"] != "live"):
        key = (fact["target"]["id"], fact["check"])
        if key in tested and why_unreadable(fact) is None:
            tested[key]["listed"] += fact.get("values", [])
    # Each side of each library or service with a part that wasn't read.
    parts = [
        side(fact)
        for fact in case["facts"]
        if fact["method"] != "live" and why_unreadable(fact)
    ]
    worst: dict[tuple[str, str], tuple[Doc, Doc, Verdict]] = {}
    lines: dict[tuple[str, str], str] = {}
    for fact in (fact for fact in case["facts"] if fact["method"] != "live"):
        if fact["check"] not in checks:
            continue
        check, key = checks[fact["check"]], (fact["target"]["id"], fact["check"])
        if axis := check["want"].get("profile"):
            verdict = judge_axis(
                fact, tested.get(key), axis, profile, names, today, side(fact) in parts
            )
        else:
            verdict = judge_value(fact, check)
        lines[key] = lines.get(key, "") + verdict.told()
        if key not in worst or rank(verdict) > rank(worst[key][2]):
            worst[key] = (fact, check, verdict)
    for key, (_, _, verdict) in worst.items():
        verdict.lines = lines[key]
    return list(worst.values())


def refused(case: Doc, title: str, counts: Doc) -> Doc:
    """Return the one record of a reporter that would not run, which repeats no list."""
    path, why = case["untrusted"]["path"], UNTRUSTED[case["untrusted"]["why"]]
    detail = f"{clean(path, MAX_DETAIL - len(why) - 1)} {why}"
    scan = Scan(case | {"checker_hash": ""}, {"name": "", "version": "", "hash": ""})
    said = f"{title}: nothing was checked, as {detail}"
    return scan.summary(
        title, False, Verdict(UNKNOWN, "untrusted", detail), counts, said
    )


def run_scan(case: Doc, shared: Doc) -> tuple[list[Doc], Doc | None]:
    """Return the records one scan sends, and the state the next scan needs."""
    title = shared["checks"]["sets"].get(case["set"], case["set"])
    counts = {"checks": 0} | dict.fromkeys(COUNTED.values(), 0)
    if "untrusted" in case:
        return [refused(case, title, counts)], case.get("state")
    now = datetime.fromisoformat(case["now"]).astimezone(UTC)
    before = load_state(case.get("state"), now)
    start = before is None or before["boot"] != case["boot"]
    doc = case.get("profile", {"schema": 1, "name": case["set"], "version": "0"})
    is_there = not isinstance(doc, str) or doc in shared["profiles"]
    if isinstance(doc, str):
        doc = shared["profiles"].get(doc, {"name": doc})
    try:
        if not is_there:
            raise ProfileError("this reporter has no profile of that name")
        profile, names = load_profile(doc, shared["profiles"], shared["names"])
        ours = {check["id"]: check for check in shared["checks"]["checks"]}
        checks = load_checks(case["checks"]) if "checks" in case else ours
    except (ProfileError, ChecksError) as e:
        label = labelled(doc.get("name"), MAX_NAME)
        version = labelled(doc.get("version"), 32)
        what = f"profile {label}"
        if isinstance(e, ChecksError):
            label, version, what = title, "", "the check file"
        scan = Scan(case, {"name": label, "version": clean(version, 32), "hash": ""})
        verdict = Verdict(UNKNOWN, e.code, clean(e, MAX_DETAIL))
        said = f"{title}: nothing was checked, as {what} can't be used ({e})"
        return [scan.summary(title, start, verdict, counts, said)], before
    reference = {
        "name": profile.name,
        "version": profile.version,
        "hash": profile.digest(),
    }
    if "checks" in case:
        reference = {"name": title, "version": "", "hash": case["checks_hash"]}
    scan = Scan(case, reference)
    old = before["results"] if before else {}
    daily = not start and now - datetime.fromisoformat(before["full"]) >= FULL_EVERY
    sent, results, worst, top = [], {}, OTHER, 1
    for fact, check, verdict in judge_all(case, checks, profile, names, now.date()):
        target = fact["target"]
        counts["checks"] += 1
        counts[COUNTED[verdict.result]] += 1
        worst = max(worst, verdict.result, key=WORSE.index)
        row = f"{target['id']}/{check['id']}"
        result = {
            "status_id": STATUS[verdict.result][0],
            "status_code": verdict.code,
            "seen": verdict.seen(),
            "name": clean(target["name"]),
            "kind": target["kind"],
        }
        results[row] = result
        was = old.get(row, {})
        severity = matters(check, verdict, was.get("status_id", 0) != 0)
        top = max(top, severity)
        reason = "start" if start else "daily" if daily else ""
        if not start and any(
            was.get(key) != result[key] for key in ("status_id", "status_code", "seen")
        ):
            reason = "change"
        if reason:
            why = (reason, 1 if start or not was else 2)
            sent.append(
                scan.check(check, target, fact["method"], why, verdict, severity)
            )
    for row, was in sorted(old.items()):
        if row not in results:
            target_id, check_id = row.split("/")
            gone = {"id": target_id, "name": was["name"], "kind": was["kind"]}
            check = checks.get(check_id, {"id": check_id, "title": check_id})
            verdict = Verdict(OTHER, "removed", "it is no longer there to check")
            why = ("start" if start else "change", 3)
            sent.append(scan.check(check, gone, "", why, verdict))
    about = f"{title}, {profile.name}" if "checks" not in case else title
    said = (
        f"{about}: {counts['checks']} checked, "
        f"{counts['passed']} passed, {counts['warned']} warned, "
        f"{counts['failed']} failed, {counts['unreadable']} could not be checked, "
        f"{counts['not_in_use']} not applicable"
    )
    closing = Verdict(worst, {PASS: "met", OTHER: "none_apply"}.get(worst, worst))
    sent.append(scan.summary(title, start, closing, counts, said, top))
    full = sent[-1]["time"] if start or daily else before["full"]
    state = {"schema": 1, "boot": case["boot"], "full": full, "results": results}
    return sent, state


def schema(name: str) -> Doc:
    """Return one of the schemas."""
    path = ROOT / "schema" / f"{name}.schema.json"
    return json.loads(path.read_text(encoding="utf-8"))


def read_yaml(path: Path) -> Doc:
    """Return a YAML file, which has no alias."""
    text = path.read_text(encoding="utf-8")
    if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)):
        sys.exit(f"{path.relative_to(ROOT.parent)} has a YAML alias")
    return yaml.safe_load(text)


def shared_files() -> Doc:
    """Return the shared files as one document, which is what the JSON twin holds."""
    profiles = sorted((ROOT / "profiles").glob("*.yaml"))
    defaults = sorted((ROOT / "defaults").glob("*.yaml"))
    services = sorted((ROOT / "services").glob("*.yaml"))
    return {
        "schema": 1,
        "profiles": {path.stem: read_yaml(path) for path in profiles},
        "names": read_yaml(ROOT / "names.yaml"),
        "checks": read_yaml(ROOT / "checks.yaml"),
        "defaults": {path.stem: read_yaml(path) for path in defaults},
        "services": {path.stem: read_yaml(path) for path in services},
    }


def pretty(doc: Any) -> str:
    """Return doc as the text the repo keeps."""
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def check_case(path: Path, shared: Doc, write: bool) -> list[str]:
    """Return what is wrong with one case, filling in its records if it has none."""
    case = json.loads(path.read_text(encoding="utf-8"))
    rule("case").validate(case)
    records, state = run_scan(case, shared)
    judged = rule("record")
    # A name spelled wrong would leave a check out, and the others could pass.
    told = {fact["check"] for fact in case["facts"] if fact["method"] != "live"}
    if "checks" in case:
        asked = {check.get("id", "") for check in case["checks"]}
        astray = asked ^ told if records[-1]["profile"]["hash"] else set()
    else:
        astray = told - {check["id"] for check in shared["checks"]["checks"]}
    problems = [f"{name} has no check or no fact" for name in sorted(astray)]
    for fact in case["facts"]:
        # The judge sets a live fact beside a config's, and would pass over one by itself.
        key = (fact["target"], fact["check"])
        others = [f for f in case["facts"] if (f["target"], f["check"]) == key]
        if all(other["method"] == "live" for other in others):
            problems.append(f"{fact['check']} has a live fact alone")
    for sent in records:
        size = len(json.dumps(sent, separators=(",", ":")))
        problems += [f"{e.json_path} {e.message}" for e in judged.iter_errors(sent)]
        if size > 7000:
            problems.append(f"a record is {size} bytes, over 7000")
    want = {"records": records, "state_after": state}
    if write and "records" not in case:
        path.write_text(pretty(case | want), encoding="utf-8", newline="\n")
    elif {key: case.get(key) for key in want} != want:
        problems.append("the judge gives other records")
    return [f"cases/{path.name}: {problem}" for problem in problems]


def check_examples() -> list[str]:
    """Return what is wrong with the examples of the product record."""
    record = Resource.from_contents(schema("record"))
    registry = Registry().with_resource("record.schema.json", record)
    product = rule("product", registry)
    return [
        f"examples/{path.name}: {e.json_path} {e.message}"
        for path in sorted((ROOT / "examples").glob("product-*.json"))
        for e in product.iter_errors(json.loads(path.read_text(encoding="utf-8")))
    ]


def patched(doc: Doc, patch: Doc) -> Doc:
    """Return doc with patch merged in, where null takes a field out (RFC 7396)."""
    out = doc | {key: value for key, value in patch.items() if value is not None}
    for key, value in patch.items():
        if value is None:
            out.pop(key, None)
        elif isinstance(value, dict):
            held = doc.get(key)
            out[key] = patched(held if isinstance(held, dict) else {}, value)
    return out


def check_rejected() -> list[str]:
    """Return each example the schema takes, or rejects by another rule than it names."""
    path = ROOT / "examples" / "rejected.json"
    judged, problems = rule("record"), []
    for row in json.loads(path.read_text(encoding="utf-8")):
        case = json.loads((ROOT / "cases" / row["case"]).read_text(encoding="utf-8"))
        record = case["records"][row["record"]]
        wrong = judged.iter_errors(patched(record, row["patch"]))
        broken = sorted({f"{e.json_path} {e.validator}" for e in wrong})
        if broken != row["breaks"]:
            problems.append(f"examples/{path.name}: {row['why']} breaks {broken}")
    return problems


TLS = {"tls12", "tls13"}
# What a row can say of each. TLS 1.3 names no signature that a later OpenSSL drops.
SINCE = {
    ("groups", "tls12"): f"never|{VERSION}",
    ("groups", "tls13"): VERSION,
    ("signatures", "tls12"): f"never|{VERSION}",
    ("signatures", "tls13"): "never",
}


def check_names(shared: Doc) -> list[str]:
    """Return each group and signature with a TLS version its row can't have."""
    rows = [
        (axis, name, row)
        for axis in ("groups", "signatures")
        for name, row in shared["names"][axis].items()
    ]
    return [
        f"names.yaml: {name} has {key} {row[key]}"
        for axis, name, row in rows
        for key in sorted(TLS & row.keys())
        if not isinstance(row[key], str) or not re.fullmatch(SINCE[axis, key], row[key])
    ] + [f"names.yaml: {name} has both" for _, name, row in rows if TLS <= row.keys()]


def check_defaults(shared: Doc) -> list[str]:
    """Return what is wrong with the measured defaults."""
    names, problems = Names.load(shared["names"]), []
    for system, doc in shared["defaults"].items():
        rule("defaults").validate(doc)
        for target, body in doc["targets"].items():
            if target not in shared["checks"]["targets"]:
                problems.append(f"defaults/{system}.yaml: {target} is not a target")
            rows = body["rows"]
            if isinstance(rows, list):
                keys = [
                    (*row["os"], row["version"], row["library"], *row["config"])
                    for row in rows
                ]
                if len(set(keys)) != len(keys):
                    problems.append(f"defaults/{system}.yaml: {target} has a row twice")
                rows = {f"row {i}": row for i, row in enumerate(rows, 1)}
            for version, row in rows.items():
                at = f"defaults/{system}.yaml: {target} {version}"
                for axis in (axis for axis in AXES if axis in row):
                    problems += [
                        f"{at}: {value} is not a name in names.yaml"
                        for value in row[axis]
                        if (names.find(axis, value) or value) != value
                        or not (names.find(axis, value) or re.fullmatch(CODE, value))
                    ]
    return problems


def unnamed(doc: Doc, axes: Mapping[str, str], names: Names) -> list[str]:
    """Return each value a service's defaults give that no name or keyword covers."""
    odd = []
    known = {check: parts for check, parts in doc["checks"].items() if check in axes}
    for check, parts in known.items():
        for part in (part for part in parts if part.get("kind") != "certificate"):
            holders = [part, part.get("min", {}), part.get("max", {})]
            rows = [row for held in holders for row in held.get("default", [])]
            values = [
                v for row in rows + part.get("all", []) for v in row.get("values", [])
            ]
            odd += [
                f"{check} {value}"
                for value in values
                if value not in KEYWORDS and names.find(axes[check], value) is None
            ]
    return odd


def check_services(shared: Doc) -> list[str]:
    """Return what is wrong with the services, and with the form of their config cases."""
    axes = {c["id"]: c["want"]["profile"] for c in shared["checks"]["checks"]}
    names, problems = Names.load(shared["names"]), []
    for name, doc in shared["services"].items():
        rule("service").validate(doc)
        if doc["id"] != name:
            problems.append(f"services/{name}.yaml is named {doc['id']}")
        problems += [
            f"services/{name}.yaml: {check} is not a check"
            for check in sorted(doc["checks"].keys() - axes.keys())
        ]
        named = set(doc.get("first", {}).get("checks", []))
        problems += [
            f"services/{name}.yaml: first has {check}, which is not one of its checks"
            for check in sorted(named - doc["checks"].keys())
        ]
        problems += [
            f"services/{name}.yaml: {value} is not a name in names.yaml"
            for value in unnamed(doc, axes, names)
        ]
    for path in sorted((ROOT / "config-cases").glob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        rule("config-case").validate(case)
        checks = shared["services"].get(case["service"], {}).get("checks", {})
        told = {fact["check"] for fact in case["facts"]}
        if told != checks.keys():
            problems.append(f"config-cases/{path.name}: not a fact for each check")
    return problems


def main() -> int:
    """Check the shared files, or write what is generated from them."""
    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    shared, problems = shared_files(), []
    for name, doc in shared["profiles"].items():
        others = {k: v for k, v in shared["profiles"].items() if k != name}
        load_profile(doc, others, shared["names"])
        if doc["name"] != name:
            problems.append(f"profiles/{name}.yaml is named {doc['name']}")
    rule("checks").validate(shared["checks"])
    problems += check_names(shared) + check_defaults(shared) + check_services(shared)
    if write:
        TWIN.write_text(pretty(shared), encoding="utf-8", newline="\n")
    elif not TWIN.is_file() or TWIN.read_text(encoding="utf-8") != pretty(shared):
        problems.append("compliance.json is not what --write renders")
    problems += check_examples()
    cases = sorted((ROOT / "cases").glob("*.json"))
    for path in cases:
        problems += check_case(path, shared, write)
    problems += check_rejected()
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{len(cases)} cases, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
