// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/judge.rs
// Purpose:   Facts, a plan, the time and the last state in, records and the next state out
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Facts, a plan, the time and the last state in, records and the next state out.
//!
//! Nothing here reads a file, a clock or the environment, so `compliance/cases/` tests it whole.
//! `scripts/compliance.py` is the reference, and both give the same records.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Value, json};
use time::{Duration, OffsetDateTime, UtcOffset};

use super::facts::{Fact, Found, Method, Target, TargetId, Unreadable};
use super::names::{Index, MAX_TEXT, MAX_VALUE, clean};
use super::spec::{Check, Severity, Want};
use super::state::{Outcome, State, stamp};
use super::verdict::{
    Grade, MAX_DETAIL, MAX_VALUES, Tested, Verdict, judge_axis, judge_value, values_of,
};
use super::{Loose, Plan, Reference, Refusal, Set, Shared};
use crate::product;

/// How long until every record is sent again.
pub(super) const FULL_EVERY: Duration = Duration::hours(24);

/// What every record of one scan says about it.
#[derive(Debug, Clone, Copy)]
pub struct Scan<'a> {
    /// When it runs.
    pub now: OffsetDateTime,
    /// The agent's start it runs in.
    pub boot: &'a str,
    /// Seconds between scans.
    pub interval_secs: u64,
    /// Its id, the same on each of its records.
    pub scan_uid: &'a str,
    /// SHA-256 of the program.
    pub checker_hash: &'a str,
    /// The name and version of the product that reports.
    pub product: (&'a str, &'a str),
    /// The host.
    pub device: &'a Device,
}

/// The host a record is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    hostname: String,
    uid: String,
    os_name: String,
    os_type: String,
}

/// What a scan gives.
#[derive(Debug)]
pub struct Judged {
    /// The records to send before the summary, each with its result's row in the state.
    pub records: Vec<(String, Value)>,
    /// The record that closes the scan.
    pub summary: Value,
    /// What the next scan needs.
    pub state: State,
}

/// What sets one record of a scan apart from the others.
struct Finding<'a> {
    target: &'a str,
    check: &'a str,
    title: &'a str,
    message: String,
    reason: &'static str,
    verdict: &'a Verdict,
    reference: &'a Reference,
}

impl Device {
    /// The host `hostname`, with its own id `uid`, running `os_name` of the type `os_type`.
    #[must_use]
    pub fn new(hostname: &str, uid: &str, os_name: &str, os_type: &str) -> Self {
        let word = |text: &str, limit: usize| match clean(text, limit).replace(' ', "?") {
            empty if empty.is_empty() => "unknown".to_owned(),
            word => word,
        };
        Self {
            hostname: word(hostname, 253),
            uid: word(uid, 64),
            os_name: clean(os_name, MAX_VALUE),
            os_type: os_type.to_owned(),
        }
    }
}

impl Scan<'_> {
    /// Judges `facts` by `plan`, after a scan that left `before`.
    #[must_use]
    pub fn judge(
        &self,
        shared: &Shared,
        plan: &Plan,
        facts: &[Fact],
        before: Option<&State>,
    ) -> Judged {
        let start = self.is_start(before);
        let last_full = before.map_or(self.now, |state| state.full);
        let daily = !start && self.now - last_full >= FULL_EVERY;
        let none = BTreeMap::new();
        let old = before.map_or(&none, |state| &state.results);
        let (mut records, mut results) = (Vec::new(), BTreeMap::new());
        let mut tally = Tally::default();
        for (fact, check, mut verdict) in self.worst(&shared.names, plan, facts) {
            let row = format!("{}/{}", fact.target.id.as_str(), check.id);
            let outcome = Outcome {
                status_id: verdict.grade.status().0,
                status_code: verdict.code.to_owned(),
                seen: verdict.seen(),
                name: clean(&fact.target.name, MAX_VALUE),
                kind: fact.target.kind,
            };
            let was = old.get(&row);
            let lost = was.is_some_and(|was| was.status_id != 0);
            verdict.severity = severity(&verdict, check.severity, lost);
            tally.add(&verdict);
            let reason = if start {
                Some("start")
            } else if !was.is_some_and(|was| was.is_same(&outcome)) {
                Some("change")
            } else {
                daily.then_some("daily")
            };
            if let Some(reason) = reason {
                let titled = (check.id.as_str(), check.title.as_str());
                let method = fact.method.as_str();
                let record = self.checked(plan, &fact.target, titled, method, reason, &verdict);
                records.push((row.clone(), record));
            }
            results.insert(row, outcome);
        }
        for (row, was) in old.iter().filter(|(row, _)| !results.contains_key(*row)) {
            let Some((id, check)) = row.split_once('/') else {
                continue;
            };
            let Some(id) = TargetId::new(id) else {
                continue;
            };
            let gone = Target::new(id, was.name.clone(), was.kind);
            let title = plan.checks.get(check).map_or(check, |c| c.title.as_str());
            let reason = if start { "start" } else { "change" };
            let verdict = Verdict::removed();
            let record = self.checked(plan, &gone, (check, title), "", reason, &verdict);
            records.push((row.clone(), record));
        }
        let about = match plan.set {
            Set::Tls => format!("{}, {}", plan.title, plan.reference.name),
            Set::Site => plan.title.clone(),
        };
        let closing = Verdict {
            grade: tally.worst,
            code: tally.code(),
            severity: tally.severity.max(1),
            ..Verdict::default()
        };
        let (title, reference) = ((plan.set, plan.title.as_str()), &plan.reference);
        let message = tally.message(&about);
        Judged {
            records,
            summary: self.summary(title, reference, start, &closing, message, &tally),
            state: State {
                boot: self.boot.to_owned(),
                full: if start || daily {
                    self.second()
                } else {
                    last_full
                },
                results,
            },
        }
    }

    /// The one record of a scan that checked nothing. The state stays as it was.
    #[must_use]
    pub fn refused(&self, refusal: &Refusal, before: Option<&State>) -> Value {
        let Refusal {
            set,
            title,
            code,
            what,
            detail,
            reference,
        } = refusal;
        let verdict = Verdict {
            grade: Grade::Unknown,
            code,
            detail: clean(detail, MAX_DETAIL),
            severity: 4,
            ..Verdict::default()
        };
        let message = format!("{title}: nothing was checked, as {what} can't be used ({detail})");
        let start = self.is_start(before);
        let (title, tally) = ((*set, title.as_str()), Tally::default());
        self.summary(title, reference, start, &verdict, message, &tally)
    }

    /// The one record of a scan that would not run with `loose`. It repeats no profile and no
    /// hash of the program, as neither can be relied on. The state stays as it was.
    #[must_use]
    pub fn untrusted(&self, shared: &Shared, set: Set, loose: Loose<'_>) -> Value {
        self.nothing(shared, set, "untrusted", loose.says())
    }

    /// The one record of a scan that did not end in time, as `detail` says. The state stays as
    /// it was.
    #[must_use]
    pub fn unfinished(&self, shared: &Shared, set: Set, detail: String) -> Value {
        self.nothing(shared, set, "error", detail)
    }

    fn nothing(&self, shared: &Shared, set: Set, code: &'static str, detail: String) -> Value {
        let title = shared.title(set);
        let message = format!("{title}: nothing was checked, as {detail}");
        let verdict = Verdict {
            grade: Grade::Unknown,
            code,
            detail,
            severity: 4,
            ..Verdict::default()
        };
        let scan = Scan {
            checker_hash: "",
            ..*self
        };
        let (titled, reference) = ((set, title.as_str()), Reference::default());
        scan.summary(
            titled,
            &reference,
            false,
            &verdict,
            message,
            &Tally::default(),
        )
    }

    fn is_start(&self, before: Option<&State>) -> bool {
        before.is_none_or(|state| state.boot != self.boot)
    }

    /// The time every record of the scan has.
    const fn second(&self) -> OffsetDateTime {
        self.now.to_offset(UtcOffset::UTC).truncate_to_second()
    }

    /// Each target and check once, in the order found, with its worst fact and the verdict on it,
    /// which has the lines of them all.
    fn worst<'f>(
        &self,
        names: &Index,
        plan: &'f Plan,
        facts: &'f [Fact],
    ) -> Vec<(&'f Fact, &'f Check, Verdict)> {
        let key = |fact: &'f Fact| (&fact.target.id, fact.check.as_str());
        let (live, read): (Vec<&Fact>, Vec<&Fact>) =
            (facts.iter()).partition(|fact| fact.method == Method::Live);
        // Every value any of the live tests saw, as each may have asked another address.
        let mut tested: HashMap<_, Tested> = HashMap::new();
        for fact in live {
            let held: &mut Tested = tested.entry(key(fact)).or_default();
            match &fact.found {
                Found::Values(more) if more.len() <= MAX_VALUES => {
                    held.seen
                        .get_or_insert_default()
                        .extend(more.iter().cloned());
                }
                _ => held.is_partial = true,
            }
        }
        for fact in &read {
            if let Some(held) = tested.get_mut(&key(fact)) {
                held.listed
                    .extend(values_of(fact).unwrap_or_default().iter().cloned());
            }
        }
        // Each side of each library or service with a part that wasn't read.
        let part = |fact: &'f Fact| (key(fact), fact.target.role, &fact.target.version);
        let parts = read.iter().filter(|fact| values_of(fact).is_err());
        let parts: Vec<_> = parts.map(|fact| part(fact)).collect();
        let (mut places, mut worst) = (HashMap::new(), Vec::new());
        for fact in read {
            let Some(check) = plan.checks.get(&fact.check) else {
                continue;
            };
            let mut verdict = if let Want::Profile(axis) = check.want {
                let (live, limits) = (tested.get(&key(fact)), plan.profile.limits(axis));
                let names = plan.profile.names(names);
                let is_part = parts.contains(&part(fact));
                judge_axis(
                    fact,
                    live,
                    axis,
                    limits,
                    names,
                    self.second().date(),
                    is_part,
                )
            } else {
                judge_value(fact, check)
            };
            verdict.lines = verdict.told();
            let place = *places.entry(key(fact)).or_insert(worst.len());
            let Some(held) = worst.get_mut(place) else {
                worst.push((fact, check, verdict));
                continue;
            };
            let lines = std::mem::take(&mut held.2.lines) + &verdict.lines;
            if verdict.rank() > held.2.rank() {
                *held = (fact, check, verdict);
            }
            held.2.lines = lines;
        }
        worst
    }

    /// The record of one check, its id and title in `titled`, on one target.
    fn checked(
        &self,
        plan: &Plan,
        target: &Target,
        titled: (&str, &str),
        method: &str,
        reason: &'static str,
        verdict: &Verdict,
    ) -> Value {
        let mut record = self.record(&Finding {
            target: target.id.as_str(),
            check: titled.0,
            title: titled.1,
            message: verdict.message(&target.name, titled.1, &plan.reference.name),
            reason,
            verdict,
            reference: &plan.reference,
        });
        record["target"] = json!({
            "id": target.id.as_str(),
            "name": clean(&target.name, MAX_VALUE),
            "kind": target.kind,
            "version": clean(&target.version, MAX_VALUE),
            "path": clean(&target.path, MAX_VALUE),
            "role": target.role.map_or_else(|| json!(""), |role| json!(role)),
        });
        record["check"] = json!({
            "found": verdict.found,
            "wanted": verdict.wanted,
            "outside": verdict.outside,
            "until": verdict.until,
            "method": method,
            "live": verdict.live,
        });
        record
    }

    /// The record that closes the scan of the set and title in `titled`.
    fn summary(
        &self,
        titled: (Set, &str),
        reference: &Reference,
        start: bool,
        verdict: &Verdict,
        message: String,
        tally: &Tally,
    ) -> Value {
        let mut record = self.record(&Finding {
            target: "summary",
            check: &format!("{}.summary", titled.0.as_str()),
            title: &format!("{} summary", titled.1),
            message,
            reason: if start { "start" } else { "interval" },
            verdict,
            reference,
        });
        let report = &mut record["report"];
        report["interval_secs"] = self.interval_secs.into();
        for (key, count) in tally.counts() {
            report[key] = count.into();
        }
        record
    }

    /// The fields a check's record and a summary share.
    fn record(&self, finding: &Finding<'_>) -> Value {
        let Finding {
            target,
            check,
            title,
            message,
            reason,
            verdict,
            reference,
        } = finding;
        let activity = match (verdict.code, *reason) {
            ("removed", _) => 3,
            (_, "start") => 1,
            _ => 2,
        };
        let (status_id, status) = verdict.grade.status();
        let device = self.device;
        let host = device.hostname.to_ascii_lowercase();
        json!({
            "activity_id": activity,
            "category_uid": 2,
            "class_name": "Compliance Finding",
            "class_uid": 2003,
            "type_uid": 200_300 + activity,
            "time": stamp(self.now),
            "severity_id": verdict.severity,
            "message": clean(message, MAX_TEXT),
            "metadata": {
                "version": "1.10.0",
                "product": {
                    "name": self.product.0,
                    "vendor_name": product::VENDOR,
                    "version": self.product.1,
                },
            },
            "device": {
                "hostname": device.hostname,
                "uid": device.uid,
                "os": { "name": device.os_name, "type": device.os_type },
            },
            "finding_info": {
                "uid": format!("{host}/{}/{target}/{check}", device.uid),
                "title": title,
            },
            "compliance": {
                "control": check,
                "standards": [reference.name],
                "status_id": status_id,
                "status": status,
                "status_code": verdict.code,
                "status_detail": verdict.detail,
            },
            "profile": {
                "name": reference.name,
                "version": reference.version,
                "hash": reference.hash,
            },
            "report": {
                "schema": 1,
                "reason": reason,
                "scan_uid": self.scan_uid,
                "checker_hash": self.checker_hash,
            },
        })
    }
}

/// OCSF's `severity_id` for a check of `severity`, where `lost` says the last scan could still
/// tell, which makes an unknown matter as much as a failure. A value that is not set doesn't, as
/// an OS update to a version with no known default gives it on every host at once.
fn severity(verdict: &Verdict, severity: Severity, lost: bool) -> u8 {
    let failed = match severity {
        Severity::Low => 2,
        Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    };
    match verdict.grade {
        Grade::Fail => failed,
        Grade::Unknown if lost && verdict.code != Unreadable::NotSet.code() => failed,
        Grade::Unknown | Grade::Warn => 2,
        Grade::Pass | Grade::Other => 1,
    }
}

/// How many checks came out each way, the worst and the highest severity.
#[derive(Default)]
struct Tally {
    passed: u64,
    warned: u64,
    failed: u64,
    unreadable: u64,
    not_in_use: u64,
    worst: Grade,
    severity: u8,
}

impl Tally {
    fn add(&mut self, verdict: &Verdict) {
        *match verdict.grade {
            Grade::Pass => &mut self.passed,
            Grade::Warn => &mut self.warned,
            Grade::Fail => &mut self.failed,
            Grade::Unknown => &mut self.unreadable,
            Grade::Other => &mut self.not_in_use,
        } += 1;
        self.worst = self.worst.max(verdict.grade);
        self.severity = self.severity.max(verdict.severity);
    }

    const fn checks(&self) -> u64 {
        self.passed + self.warned + self.failed + self.unreadable + self.not_in_use
    }

    const fn counts(&self) -> [(&'static str, u64); 6] {
        [
            ("checks", self.checks()),
            ("passed", self.passed),
            ("warned", self.warned),
            ("failed", self.failed),
            ("unreadable", self.unreadable),
            ("not_in_use", self.not_in_use),
        ]
    }

    /// The summary's `status_code`.
    const fn code(&self) -> &'static str {
        match self.worst {
            Grade::Other => "none_apply",
            Grade::Pass => "met",
            Grade::Warn => "warn",
            Grade::Unknown => "unknown",
            Grade::Fail => "fail",
        }
    }

    fn message(&self, about: &str) -> String {
        format!(
            "{about}: {} checked, {} passed, {} warned, {} failed, {} could not be checked, {} not applicable",
            self.checks(),
            self.passed,
            self.warned,
            self.failed,
            self.unreadable,
            self.not_in_use
        )
    }
}
