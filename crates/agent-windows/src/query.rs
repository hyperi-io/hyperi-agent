// Project:   hyperi-agent
// File:      crates/agent-windows/src/query.rs
// Purpose:   Splits a config's queries into one structured query per channel
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Splits a config's queries into one structured query per channel.
//!
//! Each channel gets its own subscription, so one channel a host lacks never stops the rest.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::LazyLock;

use agent_core::rules::{Filed, Line, Noise, NoiseFilter, Op};
use serde_json::Value;

use crate::event::FORWARDED;

/// The most UTF-16 units of query the Event Log takes, `MAX_RPC_QUERY_LENGTH` in MS-EVEN6.
const MAX_QUERY: usize = 1_048_576;

/// Where each field a rule may name sits in an event.
const FIELDS_JSON: &str = include_str!("../../../rules/fields.json");

/// Each field's `element` of the event, and the `test` inside it with `{}` for the comparison.
static FIELDS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(FIELDS_JSON).unwrap_or_else(|e| {
        tracing::error!(error = %e, "rules/fields.json can't be read, so no noise drop runs");
        Value::Null
    })
});

/// The structured query for one channel, built from every `Select` and `Suppress` that names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelQuery {
    /// The channel path, such as `Security`.
    pub channel: String,
    /// The `Query` ids in the source `QueryList` that contributed, for error messages.
    pub query_ids: Vec<String>,
    /// A `QueryList` holding only this channel's selects and suppresses.
    pub xml: String,
    /// The ids of the noise drops in `xml`.
    pub drops: Vec<String>,
    /// `xml` without them, when it has any.
    plain: Option<String>,
}

impl ChannelQuery {
    /// This query without its noise drops, when it has any.
    #[must_use]
    pub fn plain(&self) -> Option<Self> {
        let mut plain = self.clone();
        plain.without_noise().then_some(plain)
    }

    /// Takes the noise drops out. False when there are none.
    pub fn without_noise(&mut self) -> bool {
        let Some(plain) = self.plain.take() else {
            return false;
        };
        self.xml = plain;
        self.drops.clear();
        true
    }
}

/// A `QueryList` the agent cannot use.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct QueryError(String);

#[derive(Debug)]
enum Kind {
    Select,
    Suppress,
}

#[derive(Debug)]
struct Part {
    kind: Kind,
    xpath: String,
}

/// One `Query` element's parts for one channel. Keyed by position, as ids can repeat.
#[derive(Debug)]
struct Group {
    position: usize,
    query_id: String,
    parts: Vec<Part>,
}

/// `channel` as its stored position names it, however the config spells it.
const fn spelled(channel: &str) -> &str {
    if channel.eq_ignore_ascii_case(FORWARDED) {
        FORWARDED
    } else {
        channel
    }
}

/// The query for `channel` with `xpath` as its filter, `*` when there is none.
#[must_use]
pub fn from_xpath(channel: &str, xpath: Option<&str>) -> ChannelQuery {
    let channel = spelled(channel);
    let group = Group {
        position: 0,
        query_id: "0".into(),
        parts: vec![Part {
            kind: Kind::Select,
            xpath: xpath.unwrap_or("*").to_owned(),
        }],
    };
    ChannelQuery {
        channel: channel.to_owned(),
        query_ids: vec!["0".into()],
        xml: render(channel, &[group]),
        drops: Vec::new(),
        plain: None,
    }
}

/// `value` compared at `place`, a field's `test`, or `None` where `XPath` can't say it.
fn comparison(place: &str, sign: &str, value: &str) -> Option<String> {
    let (before, after) = place.split_once("{}")?;
    // `XPath` has no escape for the quote.
    (!value.contains('"')).then(|| format!("{before}{sign}\"{value}\"{after}"))
}

/// `drop` as the `XPath` of a `Suppress`, or `None` where a query can't hold it.
fn suppress(ids: &[u32], provider: Option<&str>, lines: &[Line]) -> Option<String> {
    let any = |tests: Vec<String>, joint: &str| (!tests.is_empty()).then(|| tests.join(joint));
    let ids = any(
        ids.iter().map(|id| format!("EventID={id}")).collect(),
        " or ",
    )?;
    let provider = match provider {
        Some(name) => format!("{} and ", comparison("Provider[@Name{}]", "=", name)?),
        None => String::new(),
    };
    let mut xpath = format!("*[System[{provider}({ids})]]");
    if lines.is_empty() {
        return None;
    }
    for line in lines {
        let field = &FIELDS["windows-event"][&line.field];
        let (Some(element), Some(place), Op::Equals) =
            (field["element"].as_str(), field["test"].as_str(), line.op)
        else {
            return None;
        };
        // `!=` is false for a missing field, and the empty value keeps an empty one out too.
        let (sign, joint, empty) = if line.not {
            ("!=", " and ", Some(""))
        } else {
            ("=", " or ", None)
        };
        let values = line.values.iter().map(String::as_str).chain(empty);
        let tests = values
            .map(|value| comparison(place, sign, value))
            .collect::<Option<Vec<_>>>()?;
        let _ = write!(xpath, " and *[{element}[{}]]", any(tests, joint)?);
    }
    Some(xpath)
}

/// The drops of `noise` on `channel`, by id.
fn suppresses(channel: &str, noise: &NoiseFilter) -> Vec<(String, String)> {
    let one = |drop: &Noise| {
        let Filed::WindowsEvent {
            channel: on,
            event_ids,
            provider,
        } = &drop.filed
        else {
            return None;
        };
        if !on.eq_ignore_ascii_case(channel) {
            return None;
        }
        let xpath = suppress(event_ids, provider.as_deref(), &drop.lines);
        if xpath.is_none() {
            tracing::error!(rule = %drop.id, "an Event Log query can't hold this noise drop, so it is left out");
        }
        Some((drop.id.clone(), xpath?))
    };
    noise.iter().filter_map(one).collect()
}

/// The document of `text`, a `QueryList`.
fn parse(text: &str) -> Result<roxmltree::Document<'_>, QueryError> {
    let doc = roxmltree::Document::parse(text).map_err(|e| QueryError(e.to_string()))?;
    let root = doc.root_element().tag_name().name();
    if root != "QueryList" {
        return Err(QueryError(format!(
            "the root element is {root}, not QueryList"
        )));
    }
    Ok(doc)
}

/// The elements of a `QueryList` that select and suppress nothing, such as a misspelt `Suppress`.
#[must_use]
pub fn unread_elements(text: &str) -> Vec<String> {
    let Ok(doc) = parse(text) else {
        return Vec::new();
    };
    let elements = |node: roxmltree::Node<'_, '_>, known: &[&str]| {
        let children = node.children().filter(roxmltree::Node::is_element);
        let names = children.map(|child| child.tag_name().name().to_owned());
        names
            .filter(|name| !known.contains(&name.as_str()))
            .collect::<Vec<String>>()
    };
    let root = doc.root_element();
    let queries = root.children().filter(|n| n.has_tag_name("Query"));
    let mut unread = elements(root, &["Query"]);
    unread.extend(queries.flat_map(|query| elements(query, &["Select", "Suppress"])));
    unread
}

/// [`filtered_query_list`] with no noise drops.
///
/// # Errors
///
/// As [`filtered_query_list`].
pub fn from_query_list(text: &str) -> Result<Vec<ChannelQuery>, QueryError> {
    filtered_query_list(text, &NoiseFilter::default())
}

/// The `XPath` of each select of `channel` in the `QueryList` `text`, or `None` when it can't be read.
#[must_use]
pub fn selects(text: &str, channel: &str) -> Option<Vec<String>> {
    let queries = from_query_list(text).ok()?.into_iter();
    let mut found = Vec::new();
    for query in queries.filter(|query| query.channel.eq_ignore_ascii_case(channel)) {
        let doc = parse(&query.xml).ok()?;
        let selects = doc.descendants().filter(|n| n.has_tag_name("Select"));
        found.extend(
            selects
                .filter_map(|select| select.text())
                .map(str::to_owned),
        );
    }
    Some(found)
}

/// Whether `a` and `b` select the same, whatever their comments and layout.
#[must_use]
pub fn same(a: &str, b: &str) -> bool {
    from_query_list(a).is_ok_and(|a| from_query_list(b).is_ok_and(|b| a == b))
}

/// One query per channel from a WEF-format `QueryList`, in the order channels first appear, with
/// each drop of `noise` in every `Query` of its channel, as a `Suppress` acts inside its own alone.
///
/// # Errors
///
/// Returns [`QueryError`] for XML that does not parse, a root that is not `QueryList`, a
/// select with no channel or no `XPath` (naming its query id), or a list that selects nothing.
pub fn filtered_query_list(
    text: &str,
    noise: &NoiseFilter,
) -> Result<Vec<ChannelQuery>, QueryError> {
    let doc = parse(text)?;
    let root = doc.root_element();
    let mut channels: Vec<(String, Vec<Group>)> = Vec::new();
    let queries = root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Query");
    for (n, query) in queries.enumerate() {
        let query_id = query
            .attribute("Id")
            .map_or_else(|| n.to_string(), str::to_owned);
        for part in query.children().filter(roxmltree::Node::is_element) {
            let kind = match part.tag_name().name() {
                "Select" => Kind::Select,
                "Suppress" => Kind::Suppress,
                _ => continue,
            };
            let Some(channel) = part.attribute("Path").or_else(|| query.attribute("Path")) else {
                return Err(QueryError(format!(
                    "query {query_id}: a select names no channel"
                )));
            };
            if part.children().any(|child| child.is_element()) {
                return Err(QueryError(format!(
                    "query {query_id}: the select for {channel} holds an element, not an XPath"
                )));
            }
            // A comment splits the text, and the first piece alone could suppress far more.
            let pieces = part.children().filter(roxmltree::Node::is_text);
            let xpath: String = pieces.filter_map(|piece| piece.text()).collect();
            let xpath = xpath.trim();
            if xpath.is_empty() {
                return Err(QueryError(format!(
                    "query {query_id}: the select for {channel} has no XPath"
                )));
            }
            let index = channels
                .iter()
                .position(|(c, _)| c.eq_ignore_ascii_case(channel))
                .unwrap_or_else(|| {
                    channels.push((spelled(channel).to_owned(), Vec::new()));
                    channels.len() - 1
                });
            let groups = &mut channels[index].1;
            let part = Part {
                kind,
                xpath: xpath.to_owned(),
            };
            match groups.iter_mut().find(|g| g.position == n) {
                Some(group) => group.parts.push(part),
                None => groups.push(Group {
                    position: n,
                    query_id: query_id.clone(),
                    parts: vec![part],
                }),
            }
        }
    }
    let split: Vec<ChannelQuery> = channels
        .into_iter()
        .filter_map(|(channel, groups)| {
            // A suppress only removes events its own query selects.
            let mut groups: Vec<Group> = groups
                .into_iter()
                .filter(|g| g.parts.iter().any(|p| matches!(p.kind, Kind::Select)))
                .collect();
            if groups.is_empty() {
                return None;
            }
            let plain = render(&channel, &groups);
            let (drops, xpaths): (Vec<_>, Vec<_>) = suppresses(&channel, noise).into_iter().unzip();
            for group in &mut groups {
                group.parts.extend(xpaths.iter().map(|xpath| Part {
                    kind: Kind::Suppress,
                    xpath: xpath.clone(),
                }));
            }
            let mut query = ChannelQuery {
                query_ids: groups.iter().map(|g| g.query_id.clone()).collect(),
                xml: render(&channel, &groups),
                plain: (!drops.is_empty()).then_some(plain),
                drops,
                channel,
            };
            if query.xml.encode_utf16().count() >= MAX_QUERY && query.without_noise() {
                tracing::warn!(
                    channel = %query.channel,
                    "the query with the noise drops in it is longer than the Event Log takes, so the channel is read without them"
                );
            }
            Some(query)
        })
        .collect();
    if split.is_empty() {
        return Err(QueryError("the QueryList selects nothing".into()));
    }
    Ok(split)
}

/// One `QueryList` holding every `Query` of `lists`, as written, and how many there are.
///
/// # Errors
///
/// Returns [`QueryError`] for XML that does not parse or a root that is not `QueryList`.
pub fn merge(lists: &[&str]) -> Result<(String, usize), QueryError> {
    let mut xml = String::from("<QueryList>\n");
    let mut seen = HashSet::new();
    // An editor can have changed the line ends of one list, and its queries are still the same.
    let lists: Vec<String> = (lists.iter())
        .map(|text| text.replace("\r\n", "\n"))
        .collect();
    for text in &lists {
        let doc = parse(text)?;
        for query in doc
            .root_element()
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "Query")
        {
            let query = &text[query.range()];
            if seen.insert(query) {
                xml.push_str(query);
                xml.push('\n');
            }
        }
    }
    xml.push_str("</QueryList>");
    Ok((xml, seen.len()))
}

/// Query ids are numbered again, because a WEF `QueryList` can repeat one.
fn render(channel: &str, groups: &[Group]) -> String {
    let path = escape(channel);
    let mut xml = String::from("<QueryList>");
    for (n, group) in groups.iter().enumerate() {
        let _ = write!(xml, "<Query Id=\"{n}\" Path=\"{path}\">");
        for part in &group.parts {
            let tag = match part.kind {
                Kind::Select => "Select",
                Kind::Suppress => "Suppress",
            };
            let _ = write!(
                xml,
                "<{tag} Path=\"{path}\">{}</{tag}>",
                escape(&part.xpath)
            );
        }
        xml.push_str("</Query>");
    }
    xml.push_str("</QueryList>");
    xml
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use agent_core::rules::NoiseFilter;
    use agent_core::tags;

    use super::{
        FIELDS, FORWARDED, comparison, filtered_query_list, from_query_list, from_xpath, merge,
        unread_elements,
    };

    const WEF: &str = r#"<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4624)]]</Select>
    <Select Path="System">*[System[Provider[@Name='Service Control Manager']]]</Select>
    <Suppress Path="Security">*[EventData[Data[@Name='LogonType']=5]]</Suppress>
  </Query>
  <Query Id="0" Path="Microsoft-Windows-Sysmon/Operational">
    <Select>*[System[TimeCreated[timediff(@SystemTime) &lt;= 86400000]]]</Select>
    <Suppress Path="Security">*</Suppress>
  </Query>
</QueryList>"#;

    #[test]
    fn a_comment_inside_an_xpath_leaves_the_rest_of_it() {
        let list = "<QueryList><Query Path=\"Security\"><Select><!-- all -->*</Select>\
                    <Suppress>*[System[EventID=4688]]<!-- x --> and *[EventData[Data=5]]</Suppress>\
                    </Query></QueryList>";
        let xml = &from_query_list(list).unwrap()[0].xml;
        for xpath in [
            ">*</Select>",
            ">*[System[EventID=4688]] and *[EventData[Data=5]]</Suppress>",
        ] {
            assert!(xml.contains(xpath), "{xml}");
        }
    }

    #[test]
    fn a_misspelt_element_is_named_and_the_shipped_lists_have_none() {
        let list = "<QueryList><Querry/><Query Path=\"Security\"><Select>*</Select>\
                    <Supress>*[System[EventID=4688]]</Supress><!-- Select --></Query></QueryList>";
        assert_eq!(unread_elements(list), ["Querry", "Supress"]);
        assert_eq!(from_query_list(list).unwrap().len(), 1);
        let assets = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/assets")).unwrap();
        let mut lists = 0;
        for path in assets.map(|entry| entry.unwrap().path()) {
            if path.extension().is_some_and(|e| e == "xml") {
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(unread_elements(&text).is_empty(), "{}", path.display());
                lists += 1;
            }
        }
        assert!(lists > 0, "no shipped list was read");
    }

    #[test]
    fn forwarded_events_go_by_one_name_however_a_list_spells_it() {
        for spelled in ["forwardedevents", "FORWARDEDEVENTS", FORWARDED] {
            let list = format!(
                r#"<QueryList><Query Id="0"><Select Path="{spelled}">*</Select></Query></QueryList>"#
            );
            assert_eq!(from_query_list(&list).unwrap()[0].channel, FORWARDED);
            assert_eq!(from_xpath(spelled, None).channel, FORWARDED);
        }
    }

    #[test]
    fn a_query_list_becomes_one_query_per_channel_keeping_each_suppress_with_its_select() {
        let queries = from_query_list(WEF).unwrap();
        let channels: Vec<&str> = queries.iter().map(|q| q.channel.as_str()).collect();
        assert_eq!(
            channels,
            ["Security", "System", "Microsoft-Windows-Sysmon/Operational"]
        );
        assert_eq!(
            queries[0].xml,
            "<QueryList><Query Id=\"0\" Path=\"Security\">\
             <Select Path=\"Security\">*[System[(EventID=4624)]]</Select>\
             <Suppress Path=\"Security\">*[EventData[Data[@Name=&apos;LogonType&apos;]=5]]</Suppress>\
             </Query></QueryList>"
        );
        assert_eq!(queries[0].query_ids, ["0"]);
        // The second query's suppress on Security has no select of its own there, so it is dropped.
        assert!(
            !queries[0]
                .xml
                .contains("<Suppress Path=\"Security\">*</Suppress>")
        );
        assert!(
            queries[2].xml.contains("&lt;= 86400000"),
            "{}",
            queries[2].xml
        );
        assert!(
            queries[2]
                .xml
                .contains("<Select Path=\"Microsoft-Windows-Sysmon/Operational\">")
        );
    }

    #[test]
    fn a_noise_drop_goes_in_every_query_of_its_channel_and_comes_out_of_each() {
        let list = r#"<QueryList>
  <Query Id="0"><Select Path="Security">*[System[(EventID=4624)]]</Select></Query>
  <Query Id="1"><Select Path="security">*[System[(EventID=4634)]]</Select><Select Path="System">*</Select></Query>
</QueryList>"#;
        let drop = |lines: &str, filed: &str| {
            let text = format!(
                r#"{{"format": 1, "rules": [{{"id": "test-drop", "source": "windows-event", "channel": "SECURITY", {filed}, "match": [{lines}]}}]}}"#
            );
            NoiseFilter::from_text(&text).unwrap()
        };
        let sid = r#"{"field": "SubjectUserSid", "equals": ["S-1-5-18", "S-1-5-19"]}"#;
        // Twice over the two queries, this passes the Event Log's limit.
        let long = format!(
            r#"{{"field": "ServiceName", "equals": "{}"}}"#,
            "x".repeat(super::MAX_QUERY / 2)
        );
        for (lines, filed, want) in [
            (
                sid,
                r#""event_ids": [4624, 4634]"#,
                Some(
                    r#"*[System[(EventID=4624 or EventID=4634)]] and *[EventData[Data[@Name="SubjectUserSid"]="S-1-5-18" or Data[@Name="SubjectUserSid"]="S-1-5-19"]]"#,
                ),
            ),
            (
                r#"{"field": "UserID", "equals": "S-1-5-18"}, {"field": "ServiceName", "equals": ["a", "b"], "not": true}"#,
                r#""event_ids": [7], "provider": "P""#,
                Some(
                    r#"*[System[Provider[@Name="P"] and (EventID=7)]] and *[System[Security[@UserID="S-1-5-18"]]] and *[EventData[Data[@Name="ServiceName"]!="a" and Data[@Name="ServiceName"]!="b" and Data[@Name="ServiceName"]!=""]]"#,
                ),
            ),
            // None of these fits a query, and one put in half would drop too much.
            (
                r#"{"field": "SubjectUserSid", "prefix": "S-1"}"#,
                r#""event_ids": [7]"#,
                None,
            ),
            (
                r#"{"field": "NoSuchField", "equals": "a"}"#,
                r#""event_ids": [7]"#,
                None,
            ),
            (
                r#"{"field": "ServiceName", "equals": "a\"b"}"#,
                r#""event_ids": [7]"#,
                None,
            ),
            (sid, r#""event_ids": []"#, None),
            ("", r#""event_ids": [7]"#, None),
            (&long, r#""event_ids": [7]"#, None),
        ] {
            let plain = from_query_list(list).unwrap();
            let mut queries = filtered_query_list(list, &drop(lines, filed)).unwrap();
            assert_eq!(queries[1], plain[1], "another channel");
            let doc = roxmltree::Document::parse(&queries[0].xml).unwrap();
            let suppressed: Vec<Option<&str>> = (doc.root_element().children())
                .map(|query| {
                    let mut found = query.children().filter(|n| n.has_tag_name("Suppress"));
                    found.next().and_then(|n| n.text())
                })
                .collect();
            assert_eq!(suppressed, [want, want], "{filed}");
            assert_eq!(queries[0].drops.len(), usize::from(want.is_some()));
            assert_eq!(queries[0].without_noise(), want.is_some());
            assert_eq!(queries[0], plain[0], "{filed}");
            assert!(!queries[0].without_noise());
        }
    }

    #[test]
    fn a_query_can_hold_every_field_a_windows_drop_may_name() {
        let fields = FIELDS["windows-event"].as_object().unwrap();
        assert!(!fields.is_empty());
        let list = "<QueryList><Query Path=\"System\"><Select>*</Select></Query></QueryList>";
        for (field, not) in fields.keys().flat_map(|f| [(f, false), (f, true)]) {
            let noise = NoiseFilter::from_text(&format!(
                r#"{{"format": 1, "rules": [{{"id": "test-drop", "source": "windows-event", "channel": "System", "event_ids": [7], "match": [{{"field": "{field}", "equals": "S-1-5-18", "not": {not}}}]}}]}}"#
            ))
            .unwrap();
            let query = &filtered_query_list(list, &noise).unwrap()[0];
            assert_eq!(query.drops, ["test-drop"], "{field}");
            #[cfg(windows)]
            assert_eq!(crate::ffi::probe(&query.xml), Ok(()), "{}", query.xml);
        }
        assert_eq!(comparison("Data", "=", "a"), None, "no place for the value");
    }

    fn ids(text: &str) -> Vec<String> {
        roxmltree::Document::parse(text)
            .unwrap()
            .root_element()
            .children()
            .filter_map(|n| n.attribute("Id"))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn merging_keeps_every_query_of_each_list_and_refuses_a_bad_one() {
        let one =
            "<QueryList><Query Id=\"1\" Path=\"System\">\n<Select>*</Select></Query></QueryList>";
        let two = "<!-- c --><QueryList>\n  <Query Id=\"2\" Path=\"Security\"><Select>*</Select></Query>\n</QueryList>";
        let (merged, count) = merge(&[one, two]).unwrap();
        assert_eq!(
            (ids(&merged), count),
            (vec!["1".to_owned(), "2".to_owned()], 2)
        );
        assert_eq!(from_query_list(&merged).unwrap().len(), 2);
        assert_eq!(
            merge(&[one, two, one, &one.replace('\n', "\r\n")]).unwrap(),
            (merged, 2),
            "a query two lists have"
        );
        assert!(merge(&[one, "<QueryList><Query"]).is_err());
        assert!(
            merge(&["<Queries/>"])
                .unwrap_err()
                .to_string()
                .contains("not QueryList")
        );
    }

    #[test]
    fn each_shipped_level_parses_covers_the_core_channels_and_holds_the_level_below() {
        let levels = [
            include_str!("../assets/hyperi-wef-low.xml"),
            include_str!("../assets/hyperi-wef-medium.xml"),
            include_str!("../assets/hyperi-wef-high.xml"),
        ];
        let mut below: Vec<String> = Vec::new();
        for text in levels {
            let queries = from_query_list(text).unwrap();
            let channels: Vec<&str> = queries.iter().map(|q| q.channel.as_str()).collect();
            for wanted in ["Security", "System", "Application"] {
                assert!(channels.contains(&wanted), "{wanted} missing: {channels:?}");
            }
            let mut sorted = channels.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), channels.len(), "a channel split twice");
            let ids = ids(text);
            assert!(
                below.iter().all(|id| ids.contains(id)),
                "a level drops a query below it"
            );
            below = ids;
        }
    }

    /// Windows gives a query with too many `and`s no error and returns the whole channel.
    #[cfg(windows)]
    #[test]
    fn windows_returns_only_the_events_each_shipped_query_names() {
        let lists = crate::SHIPPED.map(|(_, text)| text);
        let (read, wrong) = strays(&merge(&lists).unwrap().0);
        assert!(read > 50, "only {read} queries ran");
        assert_eq!(wrong, Vec::<String>::new());
    }

    /// How many of a list's queries ran on this host, and the ones that failed or returned another
    /// event.
    #[cfg(windows)]
    fn strays(list: &str) -> (usize, Vec<String>) {
        let doc = roxmltree::Document::parse(list).unwrap();
        let (mut read, mut wrong) = (0, Vec::new());
        for query in doc.descendants().filter(|n| n.has_tag_name("Query")) {
            let selects = query.children().filter(|n| n.has_tag_name("Select"));
            let named: Vec<_> = selects.map(|n| named_ids(n.text().unwrap())).collect();
            let text = &list[query.range()];
            let only = format!("<QueryList>{text}</QueryList>");
            let mut events = crate::ffi::oldest(&only, crate::eventlog::BATCH);
            if matches!(&events, Err(code) if code.is_too_many()) {
                events = crate::ffi::oldest(&only, 1);
            }
            let events = match events {
                Ok(events) => events,
                Err(code) if code.is_missing_channel() || code.is_denied() => continue,
                Err(code) => {
                    wrong.push(format!("{code}: {text}"));
                    continue;
                }
            };
            read += 1;
            if named.iter().any(Vec::is_empty) {
                continue;
            }
            let strange = events.iter().find_map(|event| {
                let event = roxmltree::Document::parse(event).unwrap();
                let id = event.descendants().find(|n| n.has_tag_name("EventID"));
                let id = id.and_then(|n| n.text()).unwrap().to_owned();
                (!named.iter().flatten().any(|name| *name == id)).then_some(id)
            });
            wrong.extend(strange.map(|id| format!("event {id} from {text}")));
        }
        (read, wrong)
    }

    /// The event ids a query is held to, and none for one that takes a range or a whole provider.
    #[cfg(windows)]
    fn named_ids(xpath: &str) -> Vec<String> {
        let xpath = xpath.replace("EventID = ", "EventID=");
        if xpath.contains("EventID >") {
            return Vec::new();
        }
        let parts = xpath.split("EventID=").skip(1);
        parts
            .map(|part| part.chars().take_while(char::is_ascii_digit).collect())
            .collect()
    }

    /// The digest of each list's channels and their queries, so a change to what the agent collects
    /// changes a line here too.
    #[test]
    fn the_shipped_lists_select_what_they_did() {
        let lists = [
            (
                "low",
                include_str!("../assets/hyperi-wef-low.xml"),
                "a61563dcffabaf4b479f348a6c99b376",
            ),
            (
                "medium",
                include_str!("../assets/hyperi-wef-medium.xml"),
                "9ee93453fa686657171d22c7e010cb35",
            ),
            (
                "high",
                include_str!("../assets/hyperi-wef-high.xml"),
                "74182c156c81ecf2ecbc6fb18e7316ad",
            ),
            (
                "no-sysmon-low",
                include_str!("../assets/hyperi-wef-no-sysmon-low.xml"),
                "7208f2ca5409f707c9c8323815f519db",
            ),
            (
                "no-sysmon-medium",
                include_str!("../assets/hyperi-wef-no-sysmon-medium.xml"),
                "b0995b8a6ecc24cd14b7e7012a241aaf",
            ),
            (
                "no-sysmon-high",
                include_str!("../assets/hyperi-wef-no-sysmon-high.xml"),
                "b0995b8a6ecc24cd14b7e7012a241aaf",
            ),
            (
                "ad-ds",
                include_str!("../assets/hyperi-wef-ad-ds.xml"),
                "af0068543dd4e2f8de4812a73263b27e",
            ),
            (
                "ad-fs",
                include_str!("../assets/hyperi-wef-ad-fs.xml"),
                "284e91cda05410389effa41492f3a3a8",
            ),
            (
                "developer",
                include_str!("../assets/hyperi-wef-developer.xml"),
                "2e89e64cff5ad05f220dbd990795beef",
            ),
            (
                "dns-server",
                include_str!("../assets/hyperi-wef-dns-server.xml"),
                "bfeccb5677c678b0b52ac4f947885dcd",
            ),
            (
                "file-server",
                include_str!("../assets/hyperi-wef-file-server.xml"),
                "dc2cfe84e523e5eb62ea6e0c2cd0ba5a",
            ),
            (
                "iis",
                include_str!("../assets/hyperi-wef-iis.xml"),
                "9b5111f1125be85a7fc87c29c8b20b7c",
            ),
            (
                "mssql",
                include_str!("../assets/hyperi-wef-mssql.xml"),
                "ae1f857c76a1b0f62bf991181ffe499c",
            ),
            (
                "nps",
                include_str!("../assets/hyperi-wef-nps.xml"),
                "81e4c4288ba09e3b35be13e88f81be6a",
            ),
            (
                "rd-gateway",
                include_str!("../assets/hyperi-wef-rd-gateway.xml"),
                "8873b29a990f24fce752afc18a471c21",
            ),
            (
                "rras",
                include_str!("../assets/hyperi-wef-rras.xml"),
                "58915a8ad11bd58a50c3fd92b9421e3b",
            ),
            (
                "sshd",
                include_str!("../assets/hyperi-wef-sshd.xml"),
                "0095de9c5f0795bc2b66e3fab65767ac",
            ),
        ];
        for (name, text, _) in lists {
            for query in from_query_list(text).unwrap() {
                let dataset = tags::channel(&query.channel);
                let is_named = dataset != tags::sources().event_log_other;
                assert!(is_named, "{name}: {} has no dataset", query.channel);
            }
        }
        let digest = |text: &str| {
            let queries = from_query_list(text).unwrap();
            let parts = queries.iter().flat_map(|q| [q.channel.as_str(), &q.xml]);
            let parts: Vec<&[u8]> = parts.map(str::as_bytes).collect();
            agent_core::record::derive_id(&parts)
        };
        let got = lists.map(|(name, text, _)| (name, digest(text)));
        let want = lists.map(|(name, _, digest)| (name, digest.to_owned()));
        assert_eq!(got, want);
    }

    #[test]
    fn a_bad_query_list_is_refused_with_the_query_id() {
        assert!(from_query_list("<QueryList><Query").is_err());
        for (text, wanted) in [
            ("<Queries/>", "not QueryList"),
            (
                "<QueryList><Query Id=\"7\"><Suppress Path=\"System\">*<X>a</X></Suppress></Query></QueryList>",
                "query 7: the select for System holds an element",
            ),
            (
                "<QueryList><Query Id=\"7\"><Select>*</Select></Query></QueryList>",
                "query 7: a select names no channel",
            ),
            (
                "<QueryList><Query Id=\"3\" Path=\"System\"><Select> </Select></Query></QueryList>",
                "query 3: the select for System has no XPath",
            ),
            (
                "<QueryList><Query Id=\"1\" Path=\"System\"><Suppress>*</Suppress></Query></QueryList>",
                "selects nothing",
            ),
        ] {
            let error = from_query_list(text).unwrap_err().to_string();
            assert!(error.contains(wanted), "{text}: {error}");
        }
    }

    #[test]
    fn a_channel_and_xpath_become_one_select_defaulting_to_every_event() {
        let all = from_xpath("Application", None);
        assert_eq!(
            all.xml,
            "<QueryList><Query Id=\"0\" Path=\"Application\">\
             <Select Path=\"Application\">*</Select></Query></QueryList>"
        );
        let some = from_xpath("System", Some("*[System[Level<=3]]"));
        assert!(some.xml.contains("*[System[Level&lt;=3]]"));
    }
}
