// Project:   hyperi-agent
// File:      crates/agent-core/tests/common/json_schema.rs
// Purpose:   Holds a document to one of the schemas in compliance/schema
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Holds a document to one of the schemas in `compliance/schema`.
//!
//! It knows the keywords those files use, and panics on any other so that none is passed over.

use scalo::grippo::regex::Regex;
use serde_json::{Map, Value};
use time::Date;
use time::format_description::well_known::Iso8601;

/// What is wrong with `doc` by `schema`, each with where it is.
pub fn problems(schema: &Value, doc: &Value) -> Vec<String> {
    let mut found = Vec::new();
    check(schema, schema, doc, "$", &mut found);
    found
}

fn holds(root: &Value, schema: &Value, doc: &Value) -> bool {
    let mut found = Vec::new();
    check(root, schema, doc, "$", &mut found);
    found.is_empty()
}

fn check(root: &Value, schema: &Value, doc: &Value, at: &str, found: &mut Vec<String>) {
    let rules = schema.as_object().expect("a schema is an object");
    for (keyword, rule) in rules {
        let held = match keyword.as_str() {
            "$schema" | "$defs" | "$comment" | "title" | "description" | "default" | "minimum"
            | "maximum" | "then" => true,
            "$ref" => {
                let path = rule.as_str().and_then(|r| r.strip_prefix('#')).unwrap();
                check(root, root.pointer(path).unwrap(), doc, at, found);
                true
            }
            "type" => is_type(rule.as_str().unwrap(), doc),
            "const" => same(rule, doc),
            "enum" => rule.as_array().unwrap().iter().any(|one| same(one, doc)),
            "oneOf" => {
                let options = rule.as_array().unwrap();
                options.iter().filter(|one| holds(root, one, doc)).count() == 1
            }
            "anyOf" => {
                let options = rule.as_array().unwrap();
                options.iter().any(|one| holds(root, one, doc))
            }
            "allOf" => {
                for one in rule.as_array().unwrap() {
                    check(root, one, doc, at, found);
                }
                true
            }
            "if" => {
                if let Some(then) = rules.get("then")
                    && holds(root, rule, doc)
                {
                    check(root, then, doc, at, found);
                }
                true
            }
            "not" => !holds(root, rule, doc),
            _ if !is_known(keyword) => panic!("the test reader has no {keyword}"),
            _ => match doc {
                Value::String(text) => holds_text(keyword, rule, text),
                Value::Array(items) => check_items(root, (keyword, rule), items, at, found),
                Value::Object(fields) => check_fields(root, (rules, keyword), fields, at, found),
                _ => true,
            },
        };
        if !held {
            found.push(format!("{at} breaks {keyword}: {doc}"));
        }
    }
    if let (Some(least), Some(number)) = (rules.get("minimum"), doc.as_f64())
        && number < least.as_f64().unwrap()
    {
        found.push(format!("{at} is under the minimum: {doc}"));
    }
    if let (Some(most), Some(number)) = (rules.get("maximum"), doc.as_f64())
        && number > most.as_f64().unwrap()
    {
        found.push(format!("{at} is over the maximum: {doc}"));
    }
}

/// Whether two values are equal as JSON Schema has it, where 1 and 1.0 are.
fn same(one: &Value, other: &Value) -> bool {
    one == other || one.as_f64().is_some_and(|n| Some(n) == other.as_f64())
}

fn is_type(name: &str, doc: &Value) -> bool {
    match name {
        "object" => doc.is_object(),
        "array" => doc.is_array(),
        "string" => doc.is_string(),
        "boolean" => doc.is_boolean(),
        // As the reference has it, 1.0 is not one.
        "integer" => doc.is_i64() || doc.is_u64(),
        other => panic!("the test reader has no type {other}"),
    }
}

fn is_known(keyword: &str) -> bool {
    matches!(
        keyword,
        "pattern"
            | "format"
            | "minItems"
            | "maxItems"
            | "items"
            | "properties"
            | "additionalProperties"
            | "required"
            | "dependentRequired"
            | "propertyNames"
            | "minProperties"
            | "maxProperties"
    )
}

fn holds_text(keyword: &str, rule: &Value, text: &str) -> bool {
    match (keyword, rule.as_str()) {
        ("pattern", Some(pattern)) => Regex::new(pattern).unwrap().is_match(text),
        ("format", Some("date")) => Date::parse(text, &Iso8601::DATE).is_ok(),
        ("format", _) => panic!("the test reader has no format {rule}"),
        _ => true,
    }
}

fn check_items(
    root: &Value,
    (keyword, rule): (&str, &Value),
    items: &[Value],
    at: &str,
    found: &mut Vec<String>,
) -> bool {
    let limit = || usize::try_from(rule.as_u64().unwrap()).unwrap();
    match keyword {
        "minItems" => items.len() >= limit(),
        "maxItems" => items.len() <= limit(),
        "items" => {
            for (n, item) in items.iter().enumerate() {
                check(root, rule, item, &format!("{at}[{n}]"), found);
            }
            true
        }
        _ => true,
    }
}

fn check_fields(
    root: &Value,
    (rules, keyword): (&Map<String, Value>, &str),
    fields: &Map<String, Value>,
    at: &str,
    found: &mut Vec<String>,
) -> bool {
    let rule = &rules[keyword];
    let limit = || usize::try_from(rule.as_u64().unwrap()).unwrap();
    let has_all = |names: &Value| {
        let mut names = names.as_array().unwrap().iter();
        names.all(|name| fields.contains_key(name.as_str().unwrap()))
    };
    match keyword {
        "minProperties" => fields.len() >= limit(),
        "maxProperties" => fields.len() <= limit(),
        "required" => has_all(rule),
        "dependentRequired" => (rule.as_object().unwrap().iter())
            .all(|(name, needs)| !fields.contains_key(name) || has_all(needs)),
        "propertyNames" => fields
            .keys()
            .all(|name| holds(root, rule, &Value::from(name.as_str()))),
        "properties" => {
            for (name, schema) in rule.as_object().unwrap() {
                if let Some(value) = fields.get(name) {
                    check(root, schema, value, &format!("{at}.{name}"), found);
                }
            }
            true
        }
        "additionalProperties" => {
            let named = rules.get("properties").and_then(Value::as_object);
            let more = fields
                .iter()
                .filter(|(name, _)| !named.is_some_and(|named| named.contains_key(*name)));
            for (name, value) in more {
                if rule == &Value::Bool(false) {
                    found.push(format!("{at} has an unknown key {name}"));
                } else {
                    check(root, rule, value, &format!("{at}.{name}"), found);
                }
            }
            true
        }
        _ => true,
    }
}
