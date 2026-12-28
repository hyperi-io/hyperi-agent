// Project:   hyperi-agent
// File:      crates/agent-windows/src/event.rs
// Purpose:   Turns a rendered Event Log event into the agent's record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Turns a rendered Event Log event into the agent's record.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use agent_core::record::{self, AgentInfo, Host, Interned, Record, SourceInfo, Stamp, derive_id};
use agent_core::tags;
use roxmltree::Node;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The source type every Event Log record carries.
pub const KIND: &str = "windows_event_log";

/// The channel a Windows Event Collector writes forwarded events to.
pub const FORWARDED: &str = "ForwardedEvents";

/// The most stamps kept for forwarding hosts, above the 10,000 or so one collector serves. A stamp
/// lasts as long as the process, so every reader counts towards it, and a forwarded event names its
/// own host.
const MAX_HOSTS: usize = 16_384;
/// The longest DNS name, so a host name kept with a stamp has a bounded size.
const MAX_HOST_NAME: usize = 255;
/// The host name of a forwarded event that names no host, or whose host has no stamp.
const UNKNOWN_FORWARDER: &str = "unknown-forwarder";
/// The elements of an event the schema names.
const NAMED: [&str; 7] = [
    "System",
    "EventData",
    "UserData",
    "RenderingInfo",
    "DebugData",
    "BinaryEventData",
    "ProcessingErrorData",
];
/// How deep an event's own elements are read as JSON. Deeper ones are kept as their XML, so a
/// forwarded event can't exhaust the stack.
const MAX_DEPTH: usize = 32;

/// One event, parsed from the XML `EvtRender` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// `EventRecordID`, which a cleared log starts again. A collector's own events have none.
    pub record_id: Option<u64>,
    /// `TimeCreated/@SystemTime` as written.
    pub time_created: String,
    /// The channel the event was first written to.
    pub channel: String,
    /// The host the event was first written on.
    pub computer: String,
    /// The event in the record's shape: `system`, `event_data`, and the rest.
    pub body: Value,
}

/// An event whose XML is not the Event Log schema.
#[derive(Debug, thiserror::Error)]
#[error("event XML: {0}")]
pub struct EventError(String);

/// Parses one rendered event.
///
/// # Errors
///
/// Returns [`EventError`] for XML that does not parse, or an event with no `System` element, an
/// `EventRecordID` that isn't a number, or neither that nor an `EventID`. A character XML forbids,
/// such as a control character a command line held, is read as U+FFFD rather than failing the event.
pub fn parse(xml: &str) -> Result<Event, EventError> {
    match parse_document(xml) {
        Err(e) => without_forbidden_chars(xml).map_or(Err(e), |safe| parse_document(&safe)),
        parsed => parsed,
    }
}

/// Whether XML 1.0 forbids the character `code`, written raw or as a reference.
const fn forbidden(code: u32) -> bool {
    matches!(code, 0..=0x8 | 0xB | 0xC | 0xE..=0x1F | 0xD800..=0xDFFF | 0xFFFE | 0xFFFF)
        || code > 0x0010_FFFF
}

/// `xml` with each forbidden character, raw or as a numeric reference, replaced by U+FFFD, or
/// `None` when it holds none.
fn without_forbidden_chars(xml: &str) -> Option<String> {
    let mut out = String::with_capacity(xml.len());
    let mut changed = false;
    let mut rest = xml;
    while let Some(c) = rest.chars().next() {
        if let Some(body) = rest.strip_prefix("&#") {
            let (digits, radix) = body.strip_prefix('x').map_or((body, 10), |hex| (hex, 16));
            if let Some(end) = digits.find(';')
                && let Ok(code) = u32::from_str_radix(&digits[..end], radix)
                && forbidden(code)
            {
                out.push('\u{FFFD}');
                changed = true;
                rest = &digits[end + 1..];
                continue;
            }
        }
        if forbidden(u32::from(c)) {
            out.push('\u{FFFD}');
            changed = true;
        } else {
            out.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    changed.then_some(out)
}

fn parse_document(xml: &str) -> Result<Event, EventError> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| EventError(e.to_string()))?;
    let root = doc.root_element();
    let system = child(root, "System").ok_or_else(|| EventError("no System element".into()))?;
    let text = |name: &str| child(system, name).and_then(|n| n.text()).map(str::trim);
    let attr = |name: &str, key: &str| child(system, name).and_then(|n| n.attribute(key));

    let record_id: Option<u64> = text("EventRecordID")
        .map(str::parse)
        .transpose()
        .map_err(|_| EventError("EventRecordID is not a number".into()))?;
    if record_id.is_none() && text("EventID").is_none() {
        return Err(EventError("no EventRecordID and no EventID".into()));
    }
    let channel = text("Channel").unwrap_or_default().to_owned();
    let computer = text("Computer").unwrap_or_default().to_owned();
    let time_created = attr("TimeCreated", "SystemTime")
        .unwrap_or_default()
        .to_owned();

    let mut fields = Map::new();
    let mut put = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            fields.insert(key.to_owned(), value);
        }
    };
    put("provider", attr("Provider", "Name").map(Value::from));
    put("provider_guid", attr("Provider", "Guid").map(Value::from));
    put(
        "event_source_name",
        attr("Provider", "EventSourceName").map(Value::from),
    );
    put("event_id", text("EventID").map(number));
    put("qualifiers", attr("EventID", "Qualifiers").map(number));
    for (key, name) in [
        ("version", "Version"),
        ("level", "Level"),
        ("task", "Task"),
        ("opcode", "Opcode"),
        ("keywords", "Keywords"),
    ] {
        put(key, text(name).map(number));
    }
    put("time_created", Some(Value::from(time_created.as_str())));
    put("record_id", record_id.map(Value::from));
    put(
        "activity_id",
        attr("Correlation", "ActivityID").map(Value::from),
    );
    put(
        "related_activity_id",
        attr("Correlation", "RelatedActivityID").map(Value::from),
    );
    put("process_id", attr("Execution", "ProcessID").map(number));
    put("thread_id", attr("Execution", "ThreadID").map(number));
    put("channel", Some(Value::from(channel.as_str())));
    put("computer", Some(Value::from(computer.as_str())));
    put("user_id", attr("Security", "UserID").map(Value::from));

    let rendering = child(root, "RenderingInfo");
    for (key, name) in [
        ("level_text", "Level"),
        ("task_text", "Task"),
        ("opcode_text", "Opcode"),
    ] {
        if let Some(text) = rendering
            .and_then(|r| child(r, name))
            .and_then(|n| n.text())
        {
            fields.insert(key.to_owned(), Value::from(text.trim()));
        }
    }
    let mut body = Map::new();
    body.insert("system".into(), Value::Object(fields));
    if let Some(data) = child(root, "EventData") {
        event_data(data, &mut body);
    }
    if let Some(user) = child(root, "UserData") {
        body.insert("user_data".into(), element(user, MAX_DEPTH));
    }
    // ProcessingErrorData is what the Event Log puts in place of a payload it could not decode.
    for (key, name) in [
        ("debug_data", "DebugData"),
        ("binary_event_data", "BinaryEventData"),
        ("processing_error_data", "ProcessingErrorData"),
    ] {
        if let Some(data) = child(root, name) {
            body.insert(key.into(), element(data, MAX_DEPTH));
        }
    }
    // A collector's own events hold their data under a name of their own.
    if record_id.is_none() {
        let mut other = Map::new();
        for data in root.children().filter(Node::is_element) {
            let name = data.tag_name().name();
            if !NAMED.contains(&name) {
                self::put(&mut other, name, element(data, MAX_DEPTH));
            }
        }
        if !other.is_empty() {
            body.insert("other".into(), Value::Object(other));
        }
    }
    if let Some(message) = rendering
        .and_then(|r| child(r, "Message"))
        .and_then(|m| m.text())
    {
        body.insert("message".into(), Value::from(message.trim()));
    }
    Ok(Event {
        record_id,
        time_created,
        channel,
        computer,
        body: Value::Object(body),
    })
}

/// Every forwarding host's stamps by its name, each with the address of the stamp it was made
/// from. [`MAX_HOSTS`] counts names, so a reload that changes a source's stamp takes no more room.
static FORWARDERS: Mutex<Forwarders> = Mutex::new(None);
type Forwarders = Option<HashMap<String, Vec<(usize, Interned<Stamp>)>>>;

/// The stamps one Event Log source puts on its records: its own host's, and one for each host
/// whose events were forwarded to it, kept here so a record takes no lock.
#[derive(Debug, Clone)]
pub struct Stamps {
    local: Interned<Stamp>,
    forwarded: HashMap<String, Interned<Stamp>>,
    /// The stamp of a forwarded event whose host got none of its own, made with the first one.
    unknown: Option<Interned<Stamp>>,
}

impl Stamps {
    /// The stamps of a source whose own records carry `local`.
    #[must_use]
    pub fn new(local: Interned<Stamp>) -> Self {
        Self {
            local,
            forwarded: HashMap::new(),
            unknown: None,
        }
    }

    /// The stamp of this host's own records.
    #[must_use]
    pub const fn local(&self) -> Interned<Stamp> {
        self.local
    }

    /// The stamp of an event `computer` wrote and forwarded here, which names this host as `via`.
    /// Past [`MAX_HOSTS`] a new host's events share one stamp named [`UNKNOWN_FORWARDER`], and
    /// name their own host in `system.computer`.
    fn forwarded(&mut self, computer: &str) -> Interned<Stamp> {
        if let Some(&stamp) = self.forwarded.get(computer) {
            return stamp;
        }
        if let Some(stamp) = keep_forwarder(self.local, computer) {
            self.forwarded.insert(computer.to_owned(), stamp);
            return stamp;
        }
        let local = self.local;
        *self.unknown.get_or_insert_with(|| {
            tracing::warn!(
                source = %local.source.name,
                max_hosts = MAX_HOSTS,
                "a forwarding host is past the number or name length the agent keeps, so its \
                 events carry the host name unknown-forwarder, and their own in system.computer"
            );
            forwarder(local, UNKNOWN_FORWARDER)
        })
    }
}

/// The stamp of `computer`'s events forwarded to the host of `local`.
fn forwarder(local: Interned<Stamp>, computer: &str) -> Interned<Stamp> {
    local.with(|stamp| {
        stamp.host.id = None;
        stamp.host.via = Some(std::mem::replace(&mut stamp.host.name, computer.to_owned()));
    })
}

/// [`forwarder`]'s stamp, kept for the life of the process. `None` for a name too long, or a new
/// one with no room left.
fn keep_forwarder(local: Interned<Stamp>, computer: &str) -> Option<Interned<Stamp>> {
    if computer.len() > MAX_HOST_NAME {
        return None;
    }
    let from = std::ptr::from_ref(&*local).addr();
    let mut table = FORWARDERS.lock().unwrap_or_else(PoisonError::into_inner);
    let kept = table.get_or_insert_default();
    if let Some(stamps) = kept.get_mut(computer) {
        if let Some((_, stamp)) = stamps.iter().find(|(made_from, _)| *made_from == from) {
            return Some(*stamp);
        }
        let stamp = forwarder(local, computer);
        stamps.push((from, stamp));
        return Some(stamp);
    }
    if kept.len() >= MAX_HOSTS {
        return None;
    }
    let stamp = forwarder(local, computer);
    kept.insert(computer.to_owned(), vec![(from, stamp)]);
    drop(table);
    Some(stamp)
}

/// The record for `event`, read from `subscribed`.
///
/// An event read from [`FORWARDED`] belongs to the host that wrote it, and `via` names this
/// one. Its id comes from where it was first written, so it matches the same event read on
/// that host.
#[must_use]
pub fn to_record(event: Event, subscribed: &str, stamps: &mut Stamps) -> Record {
    let stamp = if !subscribed.eq_ignore_ascii_case(FORWARDED) {
        stamps.local
    } else if event.computer.is_empty() {
        stamps.forwarded(UNKNOWN_FORWARDER)
    } else {
        stamps.forwarded(&event.computer)
    };
    let origin: &str = if event.computer.is_empty() {
        &stamps.local.host.name
    } else {
        &event.computer
    };
    let channel = if event.channel.is_empty() {
        subscribed
    } else {
        &event.channel
    };
    // With no number the content tells two events of one moment apart.
    let (number, content);
    let own: &[u8] = if let Some(id) = event.record_id {
        number = id.to_le_bytes();
        &number
    } else {
        content = event.body.to_string();
        content.as_bytes()
    };
    Record {
        id: derive_id(&[
            origin.as_bytes(),
            channel.as_bytes(),
            own,
            event.time_created.as_bytes(),
        ]),
        time: OffsetDateTime::parse(&event.time_created, &Rfc3339).ok(),
        collected: OffsetDateTime::now_utc(),
        stamp,
        labels: Interned::default(),
        threat: None,
        tags: tags::channel(channel).into(),
        sequence: None,
        event: event.body,
    }
}

/// A record for an event whose XML did not parse, so it is shipped as written.
#[must_use]
pub fn unparsed_record(xml: &str, error: &str, subscribed: &str, local: Interned<Stamp>) -> Record {
    let now = OffsetDateTime::now_utc();
    Record {
        id: derive_id(&[
            record::id_scope(&local.host).as_bytes(),
            subscribed.as_bytes(),
            xml.as_bytes(),
        ]),
        time: None,
        collected: now,
        stamp: local,
        labels: Interned::default(),
        threat: None,
        tags: tags::channel(subscribed).into(),
        sequence: None,
        event: json!({ "xml": xml, "parse_error": error, "channel": subscribed }),
    }
}

/// A record saying events may be lost from `channel` after the bookmark `lost`, before the
/// oldest event still held. Its id comes from the lost position, so a replay keeps it.
#[must_use]
pub fn gap_record(channel: &str, reason: &str, lost: &str, local: Interned<Stamp>) -> Record {
    record::gap_record(
        derive_id(&[
            record::id_scope(&local.host).as_bytes(),
            channel.as_bytes(),
            b"gap",
            lost.as_bytes(),
            reason.as_bytes(),
        ]),
        local,
        &format!("possible gap in {channel}: {reason}"),
        reason,
        json!({ "channel": channel, "lost_bookmark": lost }),
    )
    .tagged(tags::channel(channel))
}

/// A record for an event the Event Log would not render, named by its bookmark.
#[must_use]
pub fn unrendered_record(
    bookmark: &str,
    error: &str,
    channel: &str,
    local: Interned<Stamp>,
) -> Record {
    let now = OffsetDateTime::now_utc();
    Record {
        id: derive_id(&[
            record::id_scope(&local.host).as_bytes(),
            channel.as_bytes(),
            bookmark.as_bytes(),
        ]),
        time: None,
        collected: now,
        stamp: local,
        labels: Interned::default(),
        threat: None,
        tags: tags::channel(channel).into(),
        sequence: None,
        event: json!({
            "message": format!("an event in {channel} could not be rendered: {error}"),
            "render_error": error,
            "channel": channel,
            "bookmark": bookmark,
        }),
    }
}

/// The stamp every record of the source `name` on `host` carries, a forwarded event's aside.
#[must_use]
pub fn stamp(name: &str, host: &Host, agent: &AgentInfo) -> Interned<Stamp> {
    Interned::new(Stamp {
        host: host.clone(),
        agent: agent.clone(),
        source: SourceInfo {
            kind: KIND.into(),
            name: name.into(),
        },
    })
}

fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

/// A decimal number as a JSON number, anything else (a hex mask) as written.
fn number(text: &str) -> Value {
    text.parse::<u64>()
        .map_or_else(|_| Value::from(text), Value::from)
}

/// Adds `value` under `name`, a repeated name's values as an array.
fn put(map: &mut Map<String, Value>, name: &str, value: Value) {
    match map.get_mut(name) {
        Some(Value::Array(items)) => items.push(value),
        Some(existing) => {
            let first = existing.take();
            *existing = Value::Array(vec![first, value]);
        }
        None => {
            map.insert(name.to_owned(), value);
        }
    }
}

/// Named `Data` go in `event_data` by name, unnamed ones in `data` in order, `Binary` as hex. Any
/// other element, such as `ComplexData`, goes in `event_data` as JSON.
fn event_data(node: Node<'_, '_>, body: &mut Map<String, Value>) {
    let mut named = Map::new();
    let mut unnamed = Vec::new();
    for item in node.children().filter(Node::is_element) {
        let text = || Value::from(item.text().unwrap_or_default());
        match (item.tag_name().name(), item.attribute("Name")) {
            ("Data", Some(name)) => put(&mut named, name, text()),
            ("Data", None) => unnamed.push(text()),
            ("Binary", _) => {
                body.insert("binary".into(), text());
            }
            (tag, name) => put(&mut named, name.unwrap_or(tag), element(item, MAX_DEPTH)),
        }
    }
    if let Some(name) = node.attribute("Name") {
        body.insert("event_data_name".into(), Value::from(name));
    }
    if !named.is_empty() {
        body.insert("event_data".into(), Value::Object(named));
    }
    if !unnamed.is_empty() {
        body.insert("data".into(), Value::Array(unnamed));
    }
}

/// An element as JSON: text when it has no children, else its attributes (`@` first) and
/// children by name, a repeated name as an array. An element `depth` levels down is its XML.
fn element(node: Node<'_, '_>, depth: usize) -> Value {
    let Some(below) = depth.checked_sub(1) else {
        return Value::from(&node.document().input_text()[node.range()]);
    };
    let children: Vec<Node<'_, '_>> = node.children().filter(Node::is_element).collect();
    if children.is_empty() && node.attributes().next().is_none() {
        return Value::from(node.text().map_or_default(str::trim));
    }
    let mut map = Map::new();
    for a in node.attributes() {
        map.insert(format!("@{}", a.name()), Value::from(a.value()));
    }
    for c in children {
        put(&mut map, c.tag_name().name(), element(c, below));
    }
    if map.keys().all(|k| k.starts_with('@'))
        && let Some(text) = node.text().map(str::trim).filter(|t| !t.is_empty())
    {
        map.insert("#text".into(), Value::from(text));
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use agent_core::record::{AgentInfo, Host, Interned, Stamp};
    use agent_core::tags;
    use serde_json::json;

    use super::{FORWARDED, Stamps, gap_record, parse, stamp, to_record, unrendered_record};

    const LOGON: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
        <System><Provider Name='Microsoft-Windows-Security-Auditing' \
        Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4624</EventID><Version>2</Version>\
        <Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>\
        <TimeCreated SystemTime='2026-11-20T23:41:46.1234567Z'/><EventRecordID>123456</EventRecordID>\
        <Correlation ActivityID='{AAAA}'/><Execution ProcessID='812' ThreadID='4980'/>\
        <Channel>Security</Channel><Computer>dc1.corp.example</Computer><Security/></System>\
        <EventData><Data Name='SubjectUserSid'>S-1-5-18</Data><Data Name='LogonType'>3</Data>\
        <Data Name='Empty'/></EventData>\
        <RenderingInfo Culture='en-US'><Message>An account was successfully logged on.</Message>\
        <Level>Information</Level><Task>Logon</Task><Opcode>Info</Opcode></RenderingInfo></Event>";

    fn host() -> Host {
        Host {
            id: Some("guid".into()),
            name: "wec1".into(),
            os: "windows".into(),
            via: None,
        }
    }

    fn agent() -> AgentInfo {
        AgentInfo {
            version: "0.1.0".into(),
            id: "a1".into(),
        }
    }

    fn local() -> Interned<Stamp> {
        stamp("default", &host(), &agent())
    }

    #[test]
    fn system_fields_and_event_data_come_out_by_name() {
        let event = parse(LOGON).unwrap();
        assert_eq!(event.record_id, Some(123_456));
        assert_eq!(event.channel, "Security");
        assert_eq!(
            event.body,
            json!({
                "system": {
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "provider_guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
                    "event_id": 4624, "version": 2, "level": 0, "task": 12544, "opcode": 0,
                    "keywords": "0x8020000000000000",
                    "time_created": "2026-11-20T23:41:46.1234567Z", "record_id": 123_456,
                    "activity_id": "{AAAA}", "process_id": 812, "thread_id": 4980,
                    "channel": "Security", "computer": "dc1.corp.example",
                    "level_text": "Information", "task_text": "Logon", "opcode_text": "Info",
                },
                "event_data": { "SubjectUserSid": "S-1-5-18", "LogonType": "3", "Empty": "" },
                "message": "An account was successfully logged on.",
            })
        );
    }

    #[test]
    fn classic_data_and_user_data_keep_their_values() {
        let xml = "<Event><System><Provider Name='Service Control Manager'/>\
            <EventID Qualifiers='16384'>7036</EventID><EventRecordID>9</EventRecordID>\
            <Channel>System</Channel></System><EventData><Data>Windows Update</Data>\
            <Data>running</Data><Binary>0A0B</Binary></EventData></Event>";
        let event = parse(xml).unwrap();
        assert_eq!(event.body["system"]["qualifiers"], 16384);
        assert_eq!(event.body["data"], json!(["Windows Update", "running"]));
        assert_eq!(event.body["binary"], "0A0B");

        let xml = "<Event><System><EventRecordID>1</EventRecordID></System><UserData>\
            <LogFileCleared xmlns='x'><SubjectUserName>admin</SubjectUserName>\
            <Item k='a'>1</Item><Item k='b'>2</Item></LogFileCleared></UserData></Event>";
        let event = parse(xml).unwrap();
        assert_eq!(
            event.body["user_data"],
            json!({ "LogFileCleared": { "SubjectUserName": "admin",
                "Item": [ { "@k": "a", "#text": "1" }, { "@k": "b", "#text": "2" } ] } })
        );
    }

    #[test]
    fn a_repeated_name_and_a_payload_windows_could_not_decode_are_kept() {
        let xml = "<Event><System><EventRecordID>1</EventRecordID></System><EventData>\
            <Data Name='Path'>a</Data><Data Name='Path'>b</Data><Data Name='Path'>c</Data>\
            <Data Name='User'>u</Data></EventData></Event>";
        assert_eq!(
            parse(xml).unwrap().body["event_data"],
            json!({ "Path": ["a", "b", "c"], "User": "u" })
        );

        let xml = "<Event><System><EventRecordID>1</EventRecordID></System><ProcessingErrorData>\
            <ErrorCode>15003</ErrorCode><DataItemName>Path</DataItemName>\
            <EventPayload>0A0B</EventPayload></ProcessingErrorData></Event>";
        assert_eq!(
            parse(xml).unwrap().body["processing_error_data"],
            json!({ "ErrorCode": "15003", "DataItemName": "Path", "EventPayload": "0A0B" })
        );
    }

    #[test]
    fn every_other_payload_element_is_kept_as_json() {
        let system = "<System><EventRecordID>1</EventRecordID></System>";
        for (xml, wanted) in [
            (
                "<EventData Name='Started'><Data Name='User'>u</Data><ComplexData Name='Peer'>\
                 <Address>192.0.2.1</Address></ComplexData><Other>x</Other></EventData>",
                json!({
                    "event_data_name": "Started",
                    "event_data": {
                        "User": "u",
                        "Peer": { "@Name": "Peer", "Address": "192.0.2.1" },
                        "Other": "x",
                    },
                }),
            ),
            (
                "<DebugData><SequenceNumber>7</SequenceNumber><Message>m</Message></DebugData>",
                json!({ "debug_data": { "SequenceNumber": "7", "Message": "m" } }),
            ),
            (
                "<BinaryEventData>0A0B</BinaryEventData>",
                json!({ "binary_event_data": "0A0B" }),
            ),
        ] {
            let mut body = parse(&format!("<Event>{system}{xml}</Event>"))
                .unwrap()
                .body;
            body.as_object_mut().unwrap().remove("system");
            assert_eq!(body, wanted, "{xml}");
        }
    }

    #[test]
    fn deeply_nested_user_data_is_cut_to_text_and_not_read_down_the_stack() {
        let nested = |depth: usize| {
            let xml = format!(
                "<Event><System><EventRecordID>1</EventRecordID></System><UserData>{}x{}\
                 </UserData></Event>",
                "<a>".repeat(depth),
                "</a>".repeat(depth)
            );
            let mut value = parse(&xml).unwrap().body["user_data"].take();
            while let Some(inner) = value.get_mut("a") {
                value = inner.take();
            }
            value
        };
        assert_eq!(nested(20), "x");
        let cut = nested(100_000);
        let text = cut.as_str().unwrap();
        assert!(text.starts_with("<a><a>") && text.ends_with("</a></a>"));
    }

    #[test]
    fn control_characters_in_event_data_read_as_replacement_characters() {
        let data = "<Data Name='SubjectUserSid'>";
        for (raw, wanted) in [
            ("a&#x1;b", "a\u{fffd}b"),
            ("a&#27;b", "a\u{fffd}b"),
            ("a\u{1b}b", "a\u{fffd}b"),
            ("a\u{fffe}&#xFFFF;b", "a\u{fffd}\u{fffd}b"),
            ("a&#x9;&amp;b", "a\t&b"),
        ] {
            let xml = LOGON.replacen(data, &format!("{data}{raw}"), 1);
            let event = parse(&xml).unwrap_or_else(|e| panic!("{raw:?}: {e}"));
            assert_eq!(event.body["system"]["event_id"], 4624, "{raw:?}");
            let sid = event.body["event_data"]["SubjectUserSid"].as_str().unwrap();
            assert!(sid.starts_with(wanted), "{raw:?}: {sid}");
        }
    }

    #[test]
    fn xml_that_is_not_an_event_is_refused() {
        for (xml, wanted) in [
            ("<Event", "event XML"),
            ("<Event/>", "no System element"),
            (
                "<Event><System/></Event>",
                "no EventRecordID and no EventID",
            ),
            (
                "<Event><System><EventID>1</EventID><EventRecordID>x</EventRecordID></System></Event>",
                "EventRecordID is not a number",
            ),
        ] {
            let error = parse(xml).unwrap_err().to_string();
            assert!(error.contains(wanted), "{xml}: {error}");
        }
    }

    #[test]
    fn a_collectors_own_event_has_no_number_and_is_read_as_any_other() {
        let bookmark = |subscription: &str| {
            let xml = format!(
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
                 <Provider Name='Microsoft-Windows-EventForwarder'/><EventID>111</EventID>\
                 <TimeCreated SystemTime='2026-12-25T02:11:01.271Z'/>\
                 <Computer>ws1.corp.example</Computer></System><SubscriptionBookmarkEvent>\
                 <SubscriptionId>{subscription}</SubscriptionId></SubscriptionBookmarkEvent></Event>"
            );
            to_record(parse(&xml).unwrap(), FORWARDED, &mut Stamps::new(local()))
        };
        let one = bookmark("logons");
        assert_eq!(
            one.event,
            json!({
                "system": {
                    "provider": "Microsoft-Windows-EventForwarder", "event_id": 111,
                    "time_created": "2026-12-25T02:11:01.271Z", "channel": "",
                    "computer": "ws1.corp.example",
                },
                "other": { "SubscriptionBookmarkEvent": { "SubscriptionId": "logons" } },
            })
        );
        assert_eq!(one.stamp.host.name, "ws1.corp.example");
        assert_eq!(one.id, bookmark("logons").id);
        assert_ne!(one.id, bookmark("other").id);

        let nameless = parse("<Event><System><EventID>1</EventID></System></Event>").unwrap();
        let record = to_record(nameless, FORWARDED, &mut Stamps::new(local()));
        assert_eq!(record.stamp.host.name, super::UNKNOWN_FORWARDER);
        assert_eq!(record.stamp.host.via, Some(host().name));
    }

    #[test]
    fn a_forwarded_event_belongs_to_its_own_host_and_keeps_its_id() {
        let mut stamps = Stamps::new(local());
        let local = to_record(parse(LOGON).unwrap(), "Security", &mut stamps);
        assert_eq!(local.stamp.host, host());
        assert_eq!(local.stamp.source.kind, "windows_event_log");
        assert!(local.time.is_some());

        let forwarded = to_record(parse(LOGON).unwrap(), FORWARDED, &mut stamps);
        assert_eq!(forwarded.stamp.host.name, "dc1.corp.example");
        assert_eq!(forwarded.stamp.host.via.as_deref(), Some("wec1"));
        assert_eq!(forwarded.stamp.host.id, None);
        for record in [&local, &forwarded] {
            let dataset = record.tags.dataset.unwrap();
            assert_eq!(dataset.as_str(), "windows.security", "its own channel's");
        }
        let again = to_record(parse(LOGON).unwrap(), FORWARDED, &mut stamps);
        assert_eq!(again.stamp, forwarded.stamp, "a host's stamp is built once");
        assert_eq!(
            forwarded.id, local.id,
            "the same event read two ways has one id"
        );
    }

    #[test]
    fn a_gap_record_names_the_channel_the_lost_bookmark_and_why_and_keeps_its_id() {
        let lost = "<BookmarkList><Bookmark Channel='Security' RecordId='7'/></BookmarkList>";
        let gap = gap_record("Security", "log cleared", lost, local());
        assert_eq!(gap.event["gap"], true);
        assert_eq!(gap.event["channel"], "Security");
        assert_eq!(gap.tags, tags::channel("Security").into());
        assert_eq!(gap.event["lost_bookmark"], lost);
        assert_eq!(
            gap.event["message"],
            "possible gap in Security: log cleared"
        );
        let again = gap_record("Security", "log cleared", lost, local());
        assert_eq!(again.id, gap.id, "a replayed gap keeps its id");
        let other = gap_record("Security", "log cleared", "", local());
        assert_ne!(other.id, gap.id);
    }

    #[test]
    fn an_unrendered_event_is_a_record_named_by_its_bookmark() {
        let bookmark = "<BookmarkList><Bookmark Channel='System' RecordId='9'/></BookmarkList>";
        let record = unrendered_record(bookmark, "error 15027", "System", local());
        assert_eq!(record.event["bookmark"], bookmark);
        assert_eq!(record.tags, tags::channel("System").into());
        assert_eq!(record.event["render_error"], "error 15027");
        let again = unrendered_record(bookmark, "error 15027", "System", local());
        assert_eq!(again.id, record.id);
    }
}
