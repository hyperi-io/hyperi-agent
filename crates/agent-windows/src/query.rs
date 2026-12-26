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

use std::fmt::Write as _;

/// The structured query for one channel, built from every `Select` and `Suppress` that names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelQuery {
    /// The channel path, such as `Security`.
    pub channel: String,
    /// The `Query` ids in the source `QueryList` that contributed, for error messages.
    pub query_ids: Vec<String>,
    /// A `QueryList` holding only this channel's selects and suppresses.
    pub xml: String,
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

/// The query for `channel` with `xpath` as its filter, `*` when there is none.
#[must_use]
pub fn from_xpath(channel: &str, xpath: Option<&str>) -> ChannelQuery {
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
    }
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

/// One query per channel from a WEF-format `QueryList`, in the order channels first appear.
///
/// # Errors
///
/// Returns [`QueryError`] for XML that does not parse, a root that is not `QueryList`, a
/// select with no channel or no `XPath` (naming its query id), or a list that selects nothing.
pub fn from_query_list(text: &str) -> Result<Vec<ChannelQuery>, QueryError> {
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
                    channels.push((channel.to_owned(), Vec::new()));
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
            let groups: Vec<Group> = groups
                .into_iter()
                .filter(|g| g.parts.iter().any(|p| matches!(p.kind, Kind::Select)))
                .collect();
            (!groups.is_empty()).then(|| ChannelQuery {
                query_ids: groups.iter().map(|g| g.query_id.clone()).collect(),
                xml: render(&channel, &groups),
                channel,
            })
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
    let mut count = 0;
    for text in lists {
        let doc = parse(text)?;
        for query in doc
            .root_element()
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "Query")
        {
            xml.push_str(&text[query.range()]);
            xml.push('\n');
            count += 1;
        }
    }
    xml.push_str("</QueryList>");
    Ok((xml, count))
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
    use super::{from_query_list, from_xpath, merge, unread_elements};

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
            "<QueryList><Query Id=\"1\" Path=\"System\"><Select>*</Select></Query></QueryList>";
        let two = "<!-- c --><QueryList>\n  <Query Id=\"2\" Path=\"Security\"><Select>*</Select></Query>\n</QueryList>";
        let (merged, count) = merge(&[one, two]).unwrap();
        assert_eq!(
            (ids(&merged), count),
            (vec!["1".to_owned(), "2".to_owned()], 2)
        );
        assert_eq!(from_query_list(&merged).unwrap().len(), 2);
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

    #[test]
    fn a_bad_query_list_is_refused_with_the_query_id() {
        assert!(from_query_list("<QueryList><Query").is_err());
        for (text, wanted) in [
            ("<Queries/>", "not QueryList"),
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
