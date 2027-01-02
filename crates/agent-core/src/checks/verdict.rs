// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/verdict.rs
// Purpose:   What one fact comes to against a profile's axis or a check's wanted value
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What one fact comes to against a profile's axis or a check's wanted value.

use std::cmp::Reverse;
use std::fmt::Write as _;

use time::Date;

use super::facts::{Fact, Found, Unreadable};
use super::names::{Axis, MAX_TEXT, MAX_VALUE, Names, clean, distinct, joined, named};
use super::profile::{Limits, Ruling, takes};
use super::spec::{Check, Read, Want};
use super::version::Version;
use crate::hashes::text_hash;

/// Longest `status_detail`.
pub(super) const MAX_DETAIL: usize = 500;
/// Longest list inside a detail, which leaves room for the words around it.
const MAX_PART: usize = 150;
/// Most values of one setting. More are never judged in part.
pub(super) const MAX_VALUES: usize = 512;
/// What a setting can say without being on the check's list and still be shown.
const PLAIN_WORDS: [&str; 9] = [
    "yes", "no", "on", "off", "true", "false", "enabled", "disabled", "none",
];
/// Stands in for a value that could be a secret.
const NOT_SHOWN: &str = "a value not shown";

/// How a check came out, the worst last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Grade {
    #[default]
    Other,
    Pass,
    Warn,
    Unknown,
    Fail,
}

impl Grade {
    /// OCSF's `status_id` and its name.
    pub(super) const fn status(self) -> (u8, &'static str) {
        match self {
            Self::Unknown => (0, "Unknown"),
            Self::Pass => (1, "Pass"),
            Self::Warn => (2, "Warning"),
            Self::Fail => (3, "Fail"),
            Self::Other => (99, "Other"),
        }
    }
}

/// What one check found.
#[derive(Debug, Default)]
pub(super) struct Verdict {
    pub grade: Grade,
    pub code: &'static str,
    /// OCSF's `severity_id`.
    pub severity: u8,
    pub detail: String,
    pub found: String,
    pub wanted: String,
    /// What was found that is not wanted.
    pub outside: String,
    /// On a warning, the last day it passes.
    pub until: String,
    /// What the live test said of the config.
    pub live: &'static str,
    /// A line for each thing found, by every fact on the target and check.
    pub lines: String,
}

impl Verdict {
    /// The verdict on a check whose target has gone.
    pub(super) fn removed() -> Self {
        Self {
            code: "removed",
            severity: 1,
            detail: "it is no longer there to check".to_owned(),
            ..Self::default()
        }
    }

    fn unreadable(why: Unreadable, wanted: String) -> Self {
        let mut verdict = Self {
            grade: Grade::Unknown,
            code: why.code(),
            detail: why.says().to_owned(),
            wanted,
            ..Self::default()
        };
        verdict.note("unread", [why.code()]);
        verdict
    }

    /// Adds a line of `word` for each of `texts`, with its length in bytes before it so that no two
    /// lists read the same.
    fn note<T: AsRef<str>>(&mut self, word: &str, texts: impl IntoIterator<Item = T>) {
        for text in texts {
            let text = text.as_ref();
            let _ = writeln!(self.lines, "{word} {}:{text}", text.len());
        }
    }

    /// All that one fact came to, its own code first.
    pub(super) fn told(&self) -> String {
        format!("code {}:{}\n{}", self.code.len(), self.code, self.lines)
    }

    /// How bad it is beside another on the same target and check: a value that is not set is the
    /// least of the unknowns, and the first date the worst of the warnings.
    pub(super) fn rank(&self) -> (Grade, bool, Reverse<&str>) {
        let is_known = self.code != Unreadable::NotSet.code();
        (self.grade, is_known, Reverse(&self.until))
    }

    /// The hash of all that was found, as a list in a record can be cut.
    pub(super) fn seen(&self) -> String {
        text_hash(&self.lines)
    }

    /// The record's message about the check `title` on `target`.
    pub(super) fn message(&self, target: &str, title: &str, against: &str) -> String {
        let detail = &self.detail;
        let said = match self.grade {
            Grade::Pass => format!("meets {against}"),
            Grade::Warn => format!("meets {against} for now ({detail})"),
            Grade::Fail => format!("does not meet {against} ({detail})"),
            Grade::Unknown => format!("could not be checked ({detail})"),
            Grade::Other if self.code == "removed" => "is no longer checked".to_owned(),
            Grade::Other => format!("does not apply ({detail})"),
        };
        format!("{target}, {title}: {said}")
    }
}

/// The values of `fact`, none for a service with TLS off, or why there is nothing to judge.
pub(super) fn values_of(fact: &Fact) -> Result<&[String], Unreadable> {
    match &fact.found {
        Found::Values(values) if values.len() > MAX_VALUES => Err(Unreadable::TooLarge),
        Found::Values(values) => Ok(values),
        Found::Off => Ok(&[]),
        Found::Unreadable(why) => Err(*why),
    }
}

/// The names of one fact by what the profile says of each.
#[derive(Default)]
struct Sorted {
    refused: Vec<String>,
    expired: Vec<String>,
    unknown: Vec<String>,
    dated: Vec<(String, Date)>,
}

/// The versions a live test asks for, each by itself.
const ASKED_VERSIONS: [&str; 4] = ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

/// What the live tests of one target and check found together.
#[derive(Debug, Clone, Default)]
pub(super) struct Tested {
    /// Every value, or None where no test ended.
    pub seen: Option<Vec<String>>,
    /// Why one of them didn't end, so what it would have taken isn't known.
    pub cut: Option<Unreadable>,
    /// Every value the config has, in any of its blocks.
    pub listed: Vec<String>,
}

/// Judges one TLS fact, with the live test of it where there was one. With `is_part` another fact
/// says that there may be more, so no name counts as missing.
pub(super) fn judge_axis(
    fact: &Fact,
    live: Option<&Tested>,
    axis: Axis,
    limits: Option<&Limits>,
    names: Names<'_>,
    today: Date,
    is_part: bool,
) -> Verdict {
    let Some(limits) = limits else {
        return Verdict {
            code: "not_in_profile",
            detail: "the profile sets nothing for it".to_owned(),
            ..Verdict::default()
        };
    };
    let read = match values_of(fact) {
        Ok([]) if fact.found != Found::Off => Err(Unreadable::NotSet),
        read => read,
    };
    let readable = read.is_ok();
    let values = names.canonical(axis, read.unwrap_or_default());
    let seen = live.and_then(|live| live.seen.as_ref());
    let tested = seen.is_some();
    let seen = seen.map_or_default(|seen| names.canonical(axis, seen));
    let listed = live.map_or_default(|live| names.canonical(axis, &live.listed));
    let extra = (seen.iter()).filter(|name| !values.contains(name) && !listed.contains(name));
    let extra: Vec<String> = extra.cloned().collect();
    // Each of these is asked for, so one the config has and the server didn't take was refused.
    let is_refused =
        |name: &&String| ASKED_VERSIONS.contains(&name.as_str()) && !seen.contains(name);
    let cut = live.and_then(|live| live.cut);
    let has_asked = tested && cut.is_none() && axis == Axis::Versions;
    let refused: Vec<&String> = (values.iter())
        .filter(|name| has_asked && is_refused(name))
        .collect();
    let state = match (live, tested, readable) {
        (None, ..) => "",
        (Some(_), false, _) => "failed",
        (_, _, false) => "only",
        // What one address does says nothing of the one that didn't answer.
        _ if extra.is_empty() && cut.is_some() => "failed",
        _ if extra.is_empty() && refused.is_empty() => "agrees",
        _ => "differs",
    };
    let wanted = limits.wanted();
    let mut verdict = match read {
        Err(why) => Verdict {
            found: joined(&named(&seen), MAX_TEXT),
            ..Verdict::unreadable(why, wanted)
        },
        Ok(_) if values.is_empty() && extra.is_empty() => {
            return Verdict {
                code: "tls_off",
                detail: "TLS is off".to_owned(),
                wanted,
                live: state,
                ..Verdict::default()
            };
        }
        Ok(_) => {
            let show = |name: String| {
                if refused.contains(&&name) {
                    format!("{name} (refused)")
                } else {
                    name
                }
            };
            let mut shown: Vec<String> = named(&values).into_iter().map(show).collect();
            shown.extend(named(&extra).iter().map(|name| format!("{name} (live)")));
            Verdict {
                grade: Grade::Pass,
                code: "met",
                found: joined(&shown, MAX_TEXT),
                wanted,
                ..Verdict::default()
            }
        }
    };
    verdict.live = state;
    let sort = |found: &[String]| {
        let mut sorted = Sorted::default();
        for name in found.iter().cloned() {
            if names.find(axis, &name).is_none() {
                sorted.unknown.push(name);
                continue;
            }
            match limits.rule(&name, today) {
                Ruling::Allowed => {}
                Ruling::Until(day) => sorted.dated.push((name, day)),
                Ruling::Expired => sorted.expired.push(name),
                Ruling::Refused => sorted.refused.push(name),
            }
        }
        sorted
    };
    // A service that takes TLS with it off in the config runs with an older one.
    let is_off = fact.found == Found::Off;
    let in_use = if is_off { &seen } else { &values };
    // A name the version doesn't have does nothing in its config.
    let has = fact.available.as_ref();
    let has = has.map(|names_of| names.canonical(axis, names_of));
    let is_had = |value: &String| has.as_ref().is_none_or(|has| has.contains(value));
    let is_there = |name: &str| (in_use.iter()).any(|value| takes(name, value) && is_had(value));
    let is_whole = readable && !is_part && !(is_off && cut.is_some());
    let needed = |(name, _): &&(String, Option<Date>)| is_whole && !is_there(name);
    let (absent, later): (Vec<_>, Vec<_>) = (limits.require.iter().filter(needed))
        .partition(|(_, day)| day.is_none_or(|day| today >= day));
    let absent: Vec<String> = absent.into_iter().map(|(name, _)| name.clone()).collect();
    let both = sort(&[&values[..], &extra].concat());
    let outside = [&both.refused[..], &both.expired].concat();
    verdict.outside = joined(&outside, MAX_TEXT);
    verdict.note("value", &values);
    verdict.note("live", &extra);
    verdict.note("refused", refused);
    verdict.note("outside", &outside);
    verdict.note("missing", &absent);

    if !(both.refused.is_empty() && both.expired.is_empty() && absent.is_empty()) {
        let mut parts: Vec<String> = [
            ("not allowed", &both.refused),
            ("no longer allowed", &both.expired),
            ("missing", &absent),
        ]
        .into_iter()
        .filter(|(_, names)| !names.is_empty())
        .map(|(said, names)| format!("{said}: {}", joined(names, MAX_PART)))
        .collect();
        let in_config =
            !is_off && (!absent.is_empty() || outside.iter().any(|name| values.contains(name)));
        verdict.grade = Grade::Fail;
        verdict.code = if version_limited(fact, axis, limits, names, &absent, today) {
            parts.push("this version has no setting that meets the profile".to_owned());
            "version_limit"
        } else if readable && !in_config {
            let why = if is_off {
                "TLS is off in the config and on in the running service"
            } else {
                "the config does not show it, the running service does"
            };
            parts.push(why.to_owned());
            "live_differs"
        } else if !both.refused.is_empty() {
            "not_allowed"
        } else if !both.expired.is_empty() {
            "expired"
        } else {
            "missing"
        };
        if !readable {
            parts.push("seen by the live test alone, as the config was not read".to_owned());
        }
        verdict.detail = joined(&parts, MAX_DETAIL);
    } else if let (true, Some(why)) = (is_off, cut) {
        verdict.grade = Grade::Unknown;
        verdict.code = why.code();
        "TLS is off in the config, the running service takes it and its live test didn't end"
            .clone_into(&mut verdict.detail);
    } else if readable && !both.unknown.is_empty() {
        verdict.grade = Grade::Unknown;
        verdict.code = "unrecognized";
        verdict.detail = format!(
            "not recognised: {}",
            joined(&named(&both.unknown), MAX_PART)
        );
    } else if readable && !(both.dated.is_empty() && later.is_empty()) {
        let needed = || (later.iter()).filter_map(|(name, day)| Some((name, (*day)?)));
        let last = (both.dated.iter().map(|(_, day)| *day))
            .chain(needed().filter_map(|(_, day)| day.previous_day()))
            .min();
        let parts: Vec<String> = (both.dated.iter())
            .map(|(name, day)| format!("{name} until {day}"))
            .chain(needed().map(|(name, day)| format!("{name} needed from {day}")))
            .collect();
        verdict.grade = Grade::Warn;
        verdict.code = "allowed_until";
        verdict.until = last.map_or_default(|day| day.to_string());
        verdict.detail = joined(&parts, MAX_DETAIL);
    }
    verdict
}

/// Whether no setting of the installed version meets the profile.
fn version_limited(
    fact: &Fact,
    axis: Axis,
    limits: &Limits,
    names: Names<'_>,
    absent: &[String],
    today: Date,
) -> bool {
    if fact.fixed {
        return true;
    }
    let Some(available) = &fact.available else {
        return false;
    };
    let available = names.canonical(axis, available);
    let accepts =
        |name: &String| matches!(limits.rule(name, today), Ruling::Allowed | Ruling::Until(_));
    let can_be = |name: &String| available.iter().any(|a| takes(name, a) && accepts(a));
    !available.iter().any(accepts) || !absent.iter().all(can_be)
}

/// Judges a fact that is not about TLS against what its check wants.
pub(super) fn judge_value(fact: &Fact, check: &Check) -> Verdict {
    let one = |text: &String| std::slice::from_ref(text).to_vec();
    let (lead, listed) = match &check.want {
        Want::OneOf(listed) => ("", listed.0.clone()),
        Want::NoneOf(listed) => ("none of ", listed.0.clone()),
        Want::AtLeast(version) => ("at least ", one(version)),
        Want::Present(true) => ("", vec!["present".to_owned()]),
        Want::Present(false) => ("", vec!["absent".to_owned()]),
        Want::Profile(axis) => ("", vec![axis.as_str().to_owned()]),
    };
    let asked = format!("{lead}{}", joined(&listed, MAX_TEXT - lead.len()));
    let is_present = matches!(check.want, Want::Present(_));
    let values = match values_of(fact) {
        Err(why) => return Verdict::unreadable(why, asked),
        Ok([]) if !is_present => return Verdict::unreadable(Unreadable::NotSet, asked),
        Ok(values) => values.to_vec(),
    };
    let is_listed = |value: &str| listed.iter().any(|l| l.eq_ignore_ascii_case(value));
    let shown = |value: &String| {
        let safe = matches!(
            check.read,
            Some(Read::Package(_) | Read::File(_) | Read::Service(_))
        ) || is_listed(value)
            || PLAIN_WORDS.iter().any(|w| w.eq_ignore_ascii_case(value))
            || (matches!(check.want, Want::AtLeast(_)) && Version::new(value).is_some());
        match (is_present, safe) {
            (true, _) => "present".to_owned(),
            (_, true) => clean(value, MAX_VALUE),
            _ => NOT_SHOWN.to_owned(),
        }
    };
    let is_package = matches!(check.read, Some(Read::Package(_)));
    let outside = values.iter().filter(|value| match &check.want {
        Want::OneOf(_) => !is_listed(value) && (Version::new(value).is_some() || !is_package),
        Want::NoneOf(_) => is_listed(value),
        Want::AtLeast(least) => {
            Version::new(value).is_some_and(|v| Version::new(least).is_some_and(|least| v < least))
        }
        Want::Present(_) | Want::Profile(_) => false,
    });
    let failing: Vec<&String> = outside.collect();
    let outside = distinct(failing.iter().copied().map(shown));
    let wrong = match check.want {
        Want::Present(wanted) => values.is_empty() == wanted,
        _ => !outside.is_empty(),
    };
    let is_versions = matches!(check.want, Want::AtLeast(_)) || (is_package && !is_present);
    let odd = is_versions && !values.iter().all(|v| Version::new(v).is_some());
    let mut said = distinct(values.iter().map(shown));
    if said.is_empty() {
        said.push("absent".to_owned());
    }
    let mut verdict = Verdict {
        grade: Grade::Pass,
        code: "met",
        found: joined(&said, MAX_TEXT),
        ..Verdict::default()
    };
    verdict.note("value", &values);
    verdict.note("outside", failing);
    if wrong {
        verdict.grade = Grade::Fail;
        verdict.code = "not_allowed";
        verdict.outside = joined(&outside, MAX_TEXT);
        verdict.detail = format!(
            "found {}, wanted {}",
            joined(&said, MAX_PART),
            clean(&asked, MAX_PART)
        );
    } else if odd {
        verdict.grade = Grade::Unknown;
        verdict.code = "unrecognized";
        verdict
            .detail
            .push_str("its value is not a plain version number");
    }
    verdict.wanted = asked;
    verdict
}
