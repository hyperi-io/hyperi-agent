# /// script
# requires-python = ">=3.15"
# dependencies = []
# ///
# Project:   hyperi-agent
# File:      installer/admx/generate.py
# Purpose:   Writes the Group Policy ADMX and en-US ADML, and the Jamf schema, from the config schema
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run installer/admx/generate.py [--check]
# --check writes nothing and fails when the committed files differ from what the schema gives.

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SCHEMA = ROOT / "schema" / "agent-config.schema.json"
ADMX = HERE / "hyperi-agent.admx"
ADML = HERE / "en-US" / "hyperi-agent.adml"
# macOS managed preferences: Jamf Pro's custom schema for the domain, and an example profile.
DOMAIN = "io.hyperi.agent"
JAMF = ROOT / "installer" / "jamf" / f"{DOMAIN}.json"
MOBILECONFIG = ROOT / "installer" / "jamf" / f"{DOMAIN}.example.mobileconfig"

# scalo's managed layer reads HKLM\SOFTWARE\Policies\<windows_key>, a subkey per section.
POLICY_KEY = r"Software\Policies\HyperI\Agent"

# The last key segments scalo's managed layer rejects, alone or after `_`.
SECRET_NAMES = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "credentials",
)

# The most a decimal element can write, as a REG_DWORD.
DWORD_MAX = 4_294_967_295

INLINE_SYNTAX = (
    "The text is read as an environment variable's value is: a list in [ ], and a section "
    "in { } of key=value pairs. Quote a value that holds a comma or a bracket, and double "
    'each backslash inside quotes: "C:\\\\Logs\\\\*.log".'
)

SECRETS_BY_FILE = (
    "Every domain user can read Group Policy settings, so the agent rejects a setting whose "
    "name ends in password, passwd, secret, token, api_key, apikey, private_key, credential, "
    "credentials or authorization. It also rejects auth.key, any header value, and a URL "
    "with a user name or password. Give the file-path form instead, such as token_file or "
    "password_file, naming a file only the agent's service account can read."
)

CATEGORIES = {
    "Sink": "Sink",
    "SinkTls": "Sink TLS",
    "Profiles": "Profiles",
    "Discovery": "Service discovery",
    "Sources": "Sources",
    "Records": "Records",
    "Metrics": "Metrics",
    "MetricsTls": "Metrics TLS",
    "Tap": "Live view",
    "Spool": "Disk queue",
    "Scrub": "Secrets and personal data",
    "Checks": "Checks",
}


@dataclass(frozen=True)
class Choice:
    """One policy: a config key, its category, and the words the schema lacks."""

    path: str
    category: str
    title: str
    label: str = ""
    example: str = ""
    note: str = ""


# The settings an administrator sets for a fleet. Per-host tuning stays in the config file.
CHOICES = (
    Choice(
        "sink.type",
        "Sink",
        "Sink type",
        "Type",
        note="Where records go, and so which of the other Sink policies apply. The file, routes and udp types also need sink.path, sink.routes or sink.delivery, which no policy sets. udp to another host needs sink.allow_insecure_transport too.",
    ),
    Choice(
        "sink.endpoints",
        "Sink",
        "HTTPS intake endpoints",
        "Endpoints",
        example=(
            "[{url=https://intake.example.com/v1/events, auth={type=bearer, "
            "token_file=C:\\ProgramData\\HyperI\\Agent\\intake.token}}]"
        ),
        note=SECRETS_BY_FILE,
    ),
    Choice(
        "sink.proxy",
        "Sink",
        "HTTPS and OTLP proxy",
        "Proxy",
        example="http://proxy.example.com:3128",
    ),
    Choice(
        "sink.address",
        "Sink",
        "Syslog or one-way UDP address",
        "Address",
        example="siem.example.com:6514",
    ),
    Choice(
        "sink.transport",
        "Sink",
        "Syslog transport",
        "Transport",
        note="tcp to another host also needs sink.allow_insecure_transport set to true in the config file.",
    ),
    Choice(
        "sink.url", "Sink", "gRPC URL", "URL", example="https://vector.example.com:6000"
    ),
    Choice(
        "sink.endpoint",
        "Sink",
        "OTLP endpoint",
        "URL",
        example="https://collector.example.com:4317",
    ),
    Choice("sink.protocol", "Sink", "OTLP protocol", "Protocol"),
    Choice(
        "sink.tls.extra_ca",
        "SinkTls",
        "Extra trusted CA files",
        "CA files",
        example="C:\\ProgramData\\HyperI\\Agent\\intake-ca.pem",
    ),
    Choice("sink.tls.exclusive", "SinkTls", "Trust only the extra CA files"),
    Choice(
        "sink.tls.client_identity",
        "SinkTls",
        "Client certificate file",
        "PEM file",
        example="C:\\ProgramData\\HyperI\\Agent\\client.pem",
        note="The file holds a private key, so only the agent's service account may read it.",
    ),
    Choice("sink.tls.profile", "SinkTls", "TLS profile", "Profile"),
    Choice(
        "sink.tls.exception",
        "SinkTls",
        "TLS exception",
        "Exception",
        example='{name=esh-intake, reason="EdgeStream Hub intake, TLS 1.2 only", versions=tls12}',
    ),
    Choice(
        "profiles",
        "Profiles",
        "Profiles",
        "Names",
        example="web",
    ),
    Choice("leave_out", "Profiles", "Profiles to leave out", "Names"),
    Choice(
        "discover.services",
        "Discovery",
        "Services to discover",
        "Services",
        example="all, none, or [iis, mssql]",
    ),
    Choice("discover.exclude", "Discovery", "Services to leave out", "Service ids"),
    Choice(
        "discover.definitions",
        "Discovery",
        "Extra service definitions",
        "Files or globs",
    ),
    Choice(
        "sources",
        "Sources",
        "Sources",
        "Sources",
        example=(
            "[{type=file, name=app, paths=[C:\\Logs\\App\\*.log]}, "
            "{type=windows_event_log, name=security, channel=Security}]"
        ),
        note="Set here, the list replaces the config file's sources rather than adding to them.",
    ),
    Choice("agent.tags", "Records", "Record tags", "Tags", example="site-syd"),
    Choice("pipeline.heartbeat_secs", "Records", "Heartbeat interval", "Seconds"),
    Choice(
        "metrics.enabled",
        "Metrics",
        "Send metrics",
    ),
    Choice("metrics.host.enabled", "Metrics", "Measure the host"),
    Choice("metrics.interval_secs", "Metrics", "Metrics interval", "Seconds"),
    Choice(
        "metrics.otlp.endpoint",
        "Metrics",
        "Metrics collector URL",
        "URL",
        example="https://collector.example.com:4317",
        note="Sends host and agent metrics to this OTLP collector, whatever the sink is. Headers are not set here: managed policy rejects them, so set them in the config file.",
    ),
    Choice(
        "metrics.otlp.protocol", "Metrics", "Metrics collector protocol", "Protocol"
    ),
    Choice(
        "metrics.otlp.tls.extra_ca",
        "MetricsTls",
        "Extra trusted CA files for metrics",
        "CA files",
        example="C:\\ProgramData\\HyperI\\Agent\\collector-ca.pem",
    ),
    Choice(
        "metrics.otlp.tls.exclusive", "MetricsTls", "Trust only the metrics CA files"
    ),
    Choice(
        "metrics.otlp.tls.client_identity",
        "MetricsTls",
        "Metrics client certificate file",
        "PEM file",
        example="C:\\ProgramData\\HyperI\\Agent\\metrics-client.pem",
        note="The file holds a private key, so only the agent's service account may read it.",
    ),
    Choice("metrics.otlp.tls.profile", "MetricsTls", "Metrics TLS profile", "Profile"),
    Choice(
        "metrics.otlp.tls.exception",
        "MetricsTls",
        "Metrics TLS exception",
        "Exception",
        example='{name=collector, reason="collector on P-256 keys", groups=secp256r1}',
    ),
    Choice("noise_filter", "Records", "Leave known noise out"),
    Choice(
        "noise_filter_except",
        "Records",
        "Known noise to collect",
        "Rule ids",
        example="example-rule-id",
        note="The ids are in rules/noise/ in the hyperi-agent repo.",
    ),
    Choice("attack_labels", "Records", "Label records with MITRE ATT&CK techniques"),
    Choice("tap.enabled", "Tap", "Let administrators watch records live"),
    Choice("spool.enabled", "Spool", "Queue records on disk while the sink fails"),
    Choice("spool.max_mb", "Spool", "Disk queue size", "MiB"),
    Choice("scrub.mode", "Scrub", "Scrub mode", "Mode"),
    Choice("scrub.redaction", "Scrub", "Scrub redaction", "Redaction"),
    Choice(
        "scrub.hash_key_file",
        "Scrub",
        "Scrub hash key file",
        "Key file",
        example="C:\\ProgramData\\HyperI\\Agent\\scrub.key",
        note="The file holds the key, so only the agent's service account may read it.",
    ),
    Choice(
        "checks.tls.profile",
        "Checks",
        "TLS reporting profile",
        "Profile",
        example='{schema=1, name=site-web, version="2027.1", extends=cnsa2, groups=x25519}',
    ),
    Choice(
        "checks.site",
        "Checks",
        "Site checks",
        "Checks",
        example='[{id="site.openssl", title="OpenSSL", read={package={name=openssl}}, want={at_least="3.0.13"}}]',
        note="Set here, the list replaces the config file's checks rather than adding to them.",
    ),
    Choice("checks.interval_secs", "Checks", "Checks interval", "Seconds"),
)

# The `type` of each source the agent has on another OS alone.
NOT_ON_MACOS = {"windows_event_log", "journald"}

# How many entries the agent takes in a list, where the schema doesn't say.
ENTRIES = {
    "sources": {"minItems": 1},
}

# Text read as a list or section, so its explanation says how to write one.
INLINE_PATHS = {
    "sink.endpoints",
    "sources",
    "discover.services",
    "sink.tls.exception",
    "metrics.otlp.tls.exception",
    "checks.tls.profile",
    "checks.site",
}


@dataclass(frozen=True)
class Setting:
    """A chosen key as the schema describes it."""

    choice: Choice
    kind: str  # boolean, decimal, enum, multitext or text
    description: str
    default: object
    items: tuple[tuple[str, str], ...] = ()
    minimum: int = 0
    maximum: int = DWORD_MAX
    variants: tuple[str, ...] = ()

    @property
    def value_name(self) -> str:
        return self.choice.path.rpartition(".")[2]

    @property
    def key(self) -> str:
        section = self.choice.path.rpartition(".")[0]
        return "\\".join([POLICY_KEY, *section.split(".")]) if section else POLICY_KEY

    @property
    def name(self) -> str:
        return "".join(p.title() for p in re.split(r"[._]", self.choice.path))


def is_secret(name: str) -> bool:
    leaf = name.lower()
    return any(leaf == s or leaf.endswith("_" + s) for s in SECRET_NAMES)


def prose(text: str) -> str:
    """Schema text without code marks, its wrapped lines joined into paragraphs."""
    paragraphs = re.split(r"\n\s*\n", text.replace("`", ""))
    return "\n\n".join(" ".join(p.split()) for p in paragraphs)


def ident(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", value)


class Schema:
    def __init__(self, doc: dict) -> None:
        self.doc = doc

    def resolve(self, node: dict) -> dict:
        while "$ref" in node:
            name = node["$ref"].removeprefix("#/$defs/")
            rest = {k: v for k, v in node.items() if k != "$ref"}
            node = {**self.doc["$defs"][name], **rest}
        return node

    def variants(self, node: dict) -> list[dict]:
        node = self.resolve(node)
        for key in ("oneOf", "anyOf"):
            if key in node:
                return [v for item in node[key] for v in self.variants(item)]
        return [node]

    def lookup(self, path: str) -> tuple[list[dict], list[str]]:
        """The schemas at `path`, one per object variant that has the key, and the type of each variant or of the nearest one above it."""
        nodes: list[tuple[dict, str]] = [(self.doc, "")]
        for segment in path.split("."):
            found = []
            for node, above in nodes:
                for variant in self.variants(node):
                    props = variant.get("properties", {})
                    if segment in props:
                        tag = props.get("type", {}).get("const", above)
                        found.append((props[segment], tag))
            if not found:
                raise SystemExit(f"{path}: no such key in {SCHEMA.name}")
            nodes = found
        return [node for node, _ in nodes], [tag for _, tag in nodes if tag]

    def tagged(self, path: str) -> dict[str, dict]:
        """The variants of the section at `path` by their `type`."""
        return {
            v["properties"]["type"]["const"]: v
            for n in self.lookup(path)[0]
            for v in self.variants(n)
            if "const" in v.get("properties", {}).get("type", {})
        }

    def consts(self, nodes: list[dict]) -> list[tuple[str, str]]:
        """Each const string with its description, or [] when any variant is something else."""
        out = []
        for node in nodes:
            for variant in self.variants(node):
                if variant.get("type") != "string" or "const" not in variant:
                    return []
                out.append((variant["const"], prose(variant.get("description", ""))))
        return list(dict.fromkeys(out))

    def setting(self, choice: Choice) -> Setting:
        segments = choice.path.split(".")
        if any(is_secret(segment) for segment in segments) or "headers" in segments:
            raise SystemExit(f"{choice.path}: managed policy can't hold a secret")
        nodes, tags = self.lookup(choice.path)
        node = self.resolve(nodes[0])
        section = choice.path.rpartition(".")[0]
        variants = ()
        if tags and set(tags) < set(self.tagged(segments[0])):
            variants = tuple(dict.fromkeys(tags))
        common = {
            "choice": choice,
            "description": prose(node.get("description", "")),
            "default": node.get("default"),
            "variants": variants,
        }
        if choice.path.endswith(".type") and tags:
            kinds = self.tagged(section)
            items = tuple((t, prose(kinds[t].get("description", ""))) for t in kinds)
            return Setting(kind="enum", items=items, **common)
        if items := self.consts(nodes):
            return Setting(kind="enum", items=tuple(items), **common)
        types = node.get("type")
        types = [
            t
            for t in ([types] if isinstance(types, str) else types or [])
            if t != "null"
        ]
        if types == ["boolean"]:
            return Setting(kind="boolean", **common)
        if types == ["integer"]:
            return Setting(
                kind="decimal",
                minimum=int(node.get("minimum", 0)),
                maximum=min(int(node.get("maximum", DWORD_MAX)), DWORD_MAX),
                **common,
            )
        if (
            types == ["array"]
            and self.resolve(node.get("items", {})).get("type") == "string"
        ):
            return Setting(kind="multitext", **common)
        return Setting(kind="text", **common)


def explain(s: Setting) -> str:
    parts = [s.description] if s.description else []
    if s.variants:
        parts.append(f"Applies when the sink type is {' or '.join(s.variants)}.")
    if s.choice.note:
        parts.append(s.choice.note)
    if s.kind == "enum":
        parts.append("\n".join(f"{v}: {d}" for v, d in s.items))
    if s.choice.path in INLINE_PATHS:
        parts.append(INLINE_SYNTAX)
    if s.kind == "multitext":
        parts.append("One per line.")
    if s.choice.example:
        parts.append(f"Example: {s.choice.example}")
    if s.default not in (None, [], {}):
        shown = s.default if isinstance(s.default, str) else json.dumps(s.default)
        parts.append(f"Default: {shown}")
    if s.kind == "boolean":
        parts.append(
            "Enabled sets it true and Disabled sets it false. Not configured leaves the config file's value."
        )
    else:
        parts.append("Not configured or Disabled leaves the config file's value.")
    kind = {"decimal": "REG_DWORD", "multitext": "REG_MULTI_SZ"}.get(s.kind, "REG_SZ")
    parts.append(
        f"Registry: HKLM\\{s.key}, value {s.value_name} ({kind}). Config key: {s.choice.path}."
    )
    return "\n\n".join(parts)


HEADER = (
    'xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
    'revision="1.0" schemaVersion="1.0" xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"'
)
NOTICE = "<!-- Generated by installer/admx/generate.py from schema/agent-config.schema.json. -->"


def admx(settings: list[Setting]) -> str:
    out = [
        '<?xml version="1.0" encoding="utf-8"?>',
        NOTICE,
        f"<policyDefinitions {HEADER}>",
        "  <policyNamespaces>",
        '    <target prefix="hyperiagent" namespace="HyperI.Policies.Agent" />',
        "  </policyNamespaces>",
        '  <resources minRequiredRevision="1.0" />',
        "  <supportedOn>",
        "    <definitions>",
        '      <definition name="SUPPORTED_HyperIAgent" displayName="$(string.SUPPORTED_HyperIAgent)" />',
        "    </definitions>",
        "  </supportedOn>",
        "  <categories>",
        '    <category name="HyperIAgent" displayName="$(string.HyperIAgent)" />',
    ]
    for name in CATEGORIES:
        out += [
            f'    <category name="{name}" displayName="$(string.Category_{name})">',
            '      <parentCategory ref="HyperIAgent" />',
            "    </category>",
        ]
    out += ["  </categories>", "  <policies>"]
    for s in settings:
        attrs = (
            f'name="{s.name}" class="Machine" displayName="$(string.{s.name})" '
            f'explainText="$(string.{s.name}_Help)" key={quoteattr(s.key)}'
        )
        head = [
            f'      <parentCategory ref="{s.choice.category}" />',
            '      <supportedOn ref="SUPPORTED_HyperIAgent" />',
        ]
        if s.kind == "boolean":
            out += [
                f'    <policy {attrs} valueName="{s.value_name}">',
                *head,
                "      <enabledValue><string>true</string></enabledValue>",
                "      <disabledValue><string>false</string></disabledValue>",
                "    </policy>",
            ]
            continue
        out += [
            f'    <policy {attrs} presentation="$(presentation.{s.name})">',
            *head,
            "      <elements>",
        ]
        common = f'id="{s.name}" valueName="{s.value_name}" required="true"'
        match s.kind:
            case "enum":
                out.append(f"        <enum {common}>")
                for value, _ in s.items:
                    out += [
                        f'          <item displayName="$(string.{s.name}_{ident(value)})">',
                        f"            <value><string>{escape(value)}</string></value>",
                        "          </item>",
                    ]
                out.append("        </enum>")
            case "decimal":
                out.append(
                    f'        <decimal {common} minValue="{s.minimum}" maxValue="{s.maximum}" />'
                )
            case "multitext":
                out.append(f"        <multiText {common} />")
            case _:
                out.append(f'        <text {common} maxLength="4096" />')
        out += ["      </elements>", "    </policy>"]
    out += ["  </policies>", "</policyDefinitions>", ""]
    return "\n".join(out)


def presentation(s: Setting) -> str:
    label = escape(s.choice.label)
    match s.kind:
        case "enum":
            default = next((i for i, (v, _) in enumerate(s.items) if v == s.default), 0)
            return f'<dropdownList refId="{s.name}" noSort="true" defaultItem="{default}">{label}</dropdownList>'
        case "decimal":
            shown = f' defaultValue="{s.default}"' if isinstance(s.default, int) else ""
            return f'<decimalTextBox refId="{s.name}"{shown}>{label}</decimalTextBox>'
        case "multitext":
            return f'<multiTextBox refId="{s.name}">{label}</multiTextBox>'
        case _:
            shown = (
                f"<defaultValue>{escape(s.default)}</defaultValue>"
                if isinstance(s.default, str)
                else ""
            )
            return f'<textBox refId="{s.name}"><label>{label}</label>{shown}</textBox>'


def adml(settings: list[Setting]) -> str:
    strings = [
        ("HyperIAgent", "HyperI Agent"),
        (
            "SUPPORTED_HyperIAgent",
            "hyperi-agent on Windows Server 2016, Windows 10 or later",
        ),
        *((f"Category_{k}", v) for k, v in CATEGORIES.items()),
    ]
    presentations = []
    for s in settings:
        strings += [(s.name, s.choice.title), (f"{s.name}_Help", explain(s))]
        strings += [(f"{s.name}_{ident(v)}", v) for v, _ in s.items]
        if s.kind != "boolean":
            presentations += [
                f'      <presentation id="{s.name}">',
                f"        {presentation(s)}",
                "      </presentation>",
            ]
    out = [
        '<?xml version="1.0" encoding="utf-8"?>',
        NOTICE,
        f"<policyDefinitionResources {HEADER}>",
        "  <displayName>HyperI Agent</displayName>",
        "  <description>Settings hyperi-agent reads at each config load.</description>",
        "  <resources>",
        "    <stringTable>",
        *(f'      <string id="{i}">{escape(t)}</string>' for i, t in strings),
        "    </stringTable>",
        "    <presentationTable>",
        *presentations,
        "    </presentationTable>",
        "  </resources>",
        "</policyDefinitionResources>",
        "",
    ]
    return "\n".join(out)


def plain(schema: Schema, node: dict, whole: bool = False) -> dict:
    """`node` as Jamf's form editor reads it: references resolved, secret keys left out.

    `whole` is for an entry of a list, which replaces the file's list. A section merges over the
    file's own, so its required keys can come from there.
    """
    node = schema.resolve(node)
    out: dict = {}
    if "description" in node:
        out["description"] = prose(node["description"])
    types = node.get("type")
    types = [
        t for t in ([types] if isinstance(types, str) else types or []) if t != "null"
    ]
    if types:
        out["type"] = types[0] if len(types) == 1 else types
    if "const" in node:
        out["enum"] = [node["const"]]
    for key in ("enum", "default", "minimum", "maximum", "minItems", "maxItems"):
        # A property list has no null, so a default of null is no default.
        if node.get(key) is not None:
            out[key] = node[key]
    if "properties" in node:
        out["properties"] = {
            k: plain(schema, v, whole)
            for k, v in node["properties"].items()
            if not is_secret(k)
        }
        required = [k for k in node.get("required", []) if not is_secret(k)]
        if whole and required:
            out["required"] = required
    if "items" in node:
        out["items"] = plain(schema, node["items"], whole=True)
    for key in ("oneOf", "anyOf"):
        if key in node:
            branches = [
                plain(schema, v, whole) for v in node[key] if on_macos(schema, v)
            ]
            if len(branches) == 1:
                out = {**branches[0], **out}
            else:
                out["anyOf"] = branches
    return out


def on_macos(schema: Schema, node: dict) -> bool:
    """Whether a branch is a value the agent takes on macOS, which null is not."""
    node = schema.resolve(node)
    if node.get("type") == "null":
        return False
    props = node.get("properties", {})
    # A format with options is a section under its own name.
    kinds = {*props, props.get("type", node).get("const")}
    return not kinds & NOT_ON_MACOS


def jamf_explain(s: Setting) -> str:
    parts = [s.description] if s.description else []
    if s.variants:
        parts.append(f"Applies when the sink type is {' or '.join(s.variants)}.")
    if s.choice.note and s.choice.note is not SECRETS_BY_FILE:
        parts.append(s.choice.note)
    if s.kind == "enum":
        parts.append(" ".join(f"{v}: {d}" for v, d in s.items))
    if s.default not in (None, [], {}):
        shown = s.default if isinstance(s.default, str) else json.dumps(s.default)
        parts.append(f"Default: {shown}")
    return " ".join(parts)


def jamf(schema: Schema, settings: list[Setting]) -> str:
    root: dict = {
        "title": f"HyperI Agent ({DOMAIN})",
        "description": "Settings hyperi-agent reads at each config load. They override the config file, and the environment overrides them.",
        "properties": {},
    }
    for order, s in enumerate(settings, start=1):
        match s.kind:
            case "enum":
                values = [v for v, _ in s.items]
                prop: dict = {"type": "string", "enum": values}
            case "boolean":
                prop = {"type": "boolean"}
            case "decimal":
                prop = {"type": "integer", "minimum": s.minimum, "maximum": s.maximum}
            case "multitext":
                prop = {"type": "array", "items": {"type": "string"}}
            case _ if s.choice.path in INLINE_PATHS:
                prop = plain(schema, schema.lookup(s.choice.path)[0][0])
            case _:
                prop = {"type": "string"}
        prop = {
            "title": s.choice.title,
            "description": jamf_explain(s),
            "property_order": order,
            **{k: v for k, v in prop.items() if k != "description"},
            **ENTRIES.get(s.choice.path, {}),
            "options": {"infoText": f"Config key: {s.choice.path}"},
        }
        if s.kind == "enum":
            prop["options"]["enum_titles"] = [v for v, _ in s.items]
        *sections, leaf = s.choice.path.split(".")
        node = root
        for section in sections:
            node = node["properties"].setdefault(
                section,
                {
                    "title": section.replace("_", " ").capitalize(),
                    "type": "object",
                    "properties": {},
                },
            )
        node["properties"][leaf] = prop
    return json.dumps(root, indent=2) + "\n"


def plist_value(value: object, indent: str) -> list[str]:
    if isinstance(value, bool):
        return [f"{indent}<{'true' if value else 'false'}/>"]
    if isinstance(value, int):
        return [f"{indent}<integer>{value}</integer>"]
    if isinstance(value, str):
        return [f"{indent}<string>{escape(value)}</string>"]
    if isinstance(value, list):
        return [
            f"{indent}<array>",
            *(l for v in value for l in plist_value(v, indent + "  ")),
            f"{indent}</array>",
        ]
    out = [f"{indent}<dict>"]
    for k, v in value.items():
        out.append(f"{indent}  <key>{escape(k)}</key>")
        out += plist_value(v, indent + "  ")
    return out + [f"{indent}</dict>"]


# What the example profile sets: an HTTPS intake and a heartbeat every 5 minutes.
EXAMPLE = {
    "sink": {
        "type": "http",
        "endpoints": [
            {
                "url": "https://intake.example.com/v1/events",
                "auth": {
                    "type": "bearer",
                    "token_file": "/Library/Application Support/HyperI/Agent/intake.token",
                },
            }
        ],
    },
    "pipeline": {"heartbeat_secs": 300},
    "tap": {"enabled": False},
}


def mobileconfig() -> str:
    payload = {
        "PayloadType": DOMAIN,
        "PayloadIdentifier": f"{DOMAIN}.example.settings",
        "PayloadUUID": "6A0C1E4B-4C2D-4F7B-9A43-2D7F8E1B5C60",
        "PayloadVersion": 1,
        "PayloadDisplayName": "HyperI Agent settings",
        **EXAMPLE,
    }
    # https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.servicemanagement.yaml
    login_items = {
        "PayloadType": "com.apple.servicemanagement",
        "PayloadIdentifier": f"{DOMAIN}.example.login-items",
        "PayloadUUID": "C4E07B92-1D5A-4E36-8F7B-60A2D93B5E18",
        "PayloadVersion": 1,
        "PayloadDisplayName": "HyperI Agent in Login Items",
        "Rules": [
            {
                "RuleType": "Label",
                "RuleValue": DOMAIN,
                "Comment": "Keeps a user from switching the agent off",
            }
        ],
    }
    profile = {
        "PayloadContent": [payload, login_items],
        "PayloadDisplayName": "HyperI Agent (example)",
        "PayloadIdentifier": f"{DOMAIN}.example",
        "PayloadScope": "System",
        "PayloadType": "Configuration",
        "PayloadUUID": "2F5B9D7E-8C14-4A63-B0E2-51D9A7C3F684",
        "PayloadVersion": 1,
    }
    return "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            "<!-- Generated by installer/admx/generate.py: an example. Replace the intake and the token file. -->",
            '<plist version="1.0">',
            *plist_value(profile, ""),
            "</plist>",
            "",
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Write the ADMX, the ADML and the Jamf schema from the config schema."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="write nothing, fail if the files are stale",
    )
    args = parser.parse_args()
    schema = Schema(json.loads(SCHEMA.read_text(encoding="utf-8")))
    settings = [schema.setting(c) for c in CHOICES]
    stale = []
    outputs = (
        (ADMX, admx(settings)),
        (ADML, adml(settings)),
        (JAMF, jamf(schema, settings)),
        (MOBILECONFIG, mobileconfig()),
    )
    for path, text in outputs:
        current = (
            path.read_text(encoding="utf-8").replace("\r\n", "\n")
            if path.exists()
            else None
        )
        if current == text:
            continue
        stale.append(str(path.relative_to(ROOT)))
        if not args.check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
    if args.check and stale:
        print(
            f"{', '.join(stale)} stale: run uv run installer/admx/generate.py",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
