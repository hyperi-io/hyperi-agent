// Project:   hyperi-agent
// File:      crates/agent-core/src/filter.rs
// Purpose:   CEL filter rules on records, per source and before the sink
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CEL filter rules on records, run by scalo's `TransportFilterEngine`, the engine every
//! scalo transport runs its `filters_in` and `filters_out` with.
//!
//! A dropped record keeps its envelope and cursor, so the position moves past it and a
//! restart does not read it again.

use std::slice;
use std::sync::Arc;

use scalo::transport::filter::{
    FilterAction, FilterDisposition, FilterRule, TransportFilterEngine, TransportFilterTierConfig,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::config::{FilterActionSection, FilterSection};
use crate::cursor::StreamId;
use crate::record::Record;
use crate::source::{Envelope, Source, SourceCtx, SourceError};

/// Called once for each record the rules drop.
pub type OnDrop = Arc<dyn Fn() + Send + Sync>;

/// Compiled rules, and what counts the records they drop.
pub struct RecordFilter {
    engine: TransportFilterEngine,
    on_drop: OnDrop,
}

impl std::fmt::Debug for RecordFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordFilter").finish_non_exhaustive()
    }
}

impl RecordFilter {
    /// `rules` compiled, calling `on_drop` for each drop, or `None` when there are no rules.
    ///
    /// # Errors
    ///
    /// A rule that does not parse, exceeds the budget, or needs the complex tier without
    /// `allow_complex`.
    pub fn new(
        rules: &[FilterSection],
        allow_complex: bool,
        on_drop: OnDrop,
    ) -> Result<Option<Arc<Self>>, String> {
        if rules.is_empty() {
            return Ok(None);
        }
        let rules: Vec<FilterRule> = rules
            .iter()
            .map(|rule| FilterRule {
                expression: rule.expression.clone(),
                action: match rule.action {
                    FilterActionSection::Drop => FilterAction::Drop,
                },
            })
            .collect();
        let tiers = TransportFilterTierConfig {
            allow_cel_filters_in: true,
            allow_complex_filters_in: allow_complex,
            ..TransportFilterTierConfig::default()
        };
        let engine = TransportFilterEngine::new(&rules, &[], &tiers).map_err(|e| e.to_string())?;
        Ok(Some(Arc::new(Self { engine, on_drop })))
    }

    /// Checks each rule alone, so an error names the rule that caused it.
    ///
    /// # Errors
    ///
    /// The index of the first rule that does not compile, and why.
    pub fn check(rules: &[FilterSection], allow_complex: bool) -> Result<(), (usize, String)> {
        for (i, rule) in rules.iter().enumerate() {
            Self::new(slice::from_ref(rule), allow_complex, Arc::new(|| {})).map_err(|e| (i, e))?;
        }
        Ok(())
    }

    /// Whether `record` is sent. A record that cannot be serialised is sent.
    pub fn keeps(&self, record: &Record) -> bool {
        let Ok(json) = serde_json::to_vec(record) else {
            return true;
        };
        match self.engine.apply_inbound(&json) {
            FilterDisposition::Pass => true,
            FilterDisposition::Drop | FilterDisposition::Dlq => {
                (self.on_drop)();
                false
            }
        }
    }
}

/// A source whose records pass `filter` on their way to the pipeline.
///
/// Each start gives the inner source its own channel, and a task moves each envelope on,
/// emptying the record of one the rules drop. Its channel holds as many envelopes as the
/// pipeline's, so a stalled sink still holds the source back.
pub struct FilteredSource {
    inner: Arc<dyn Source>,
    filter: Arc<RecordFilter>,
}

impl FilteredSource {
    /// `inner` with `filter` in front of the pipeline.
    #[must_use]
    pub fn new(inner: Arc<dyn Source>, filter: Arc<RecordFilter>) -> Self {
        Self { inner, filter }
    }
}

impl Source for FilteredSource {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn owns(&self, stream: &StreamId) -> bool {
        self.inner.owns(stream)
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let out = ctx.out.clone();
        let (tx, mut rx) = mpsc::channel::<Envelope>(out.max_capacity().max(1));
        let filter = Arc::clone(&self.filter);
        tokio::spawn(async move {
            while let Some(mut envelope) = rx.recv().await {
                if envelope.record.as_ref().is_some_and(|r| !filter.keeps(r)) {
                    envelope.record = None;
                }
                if out.send(envelope).await.is_err() {
                    return;
                }
            }
        });
        self.inner.spawn(SourceCtx { out: tx, ..ctx })
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::cursor::{Cursor, Cursors};
    use crate::source::Envelope;

    fn rule(expression: &str) -> FilterSection {
        FilterSection {
            expression: expression.into(),
            action: FilterActionSection::Drop,
        }
    }

    fn record(source: &str, event: &serde_json::Value) -> Record {
        serde_json::from_value(json!({
            "id": "1",
            "collected": "2026-11-23T00:00:00Z",
            "host": {"name": "h", "os": "linux"},
            "agent": {"version": "0", "id": "a"},
            "source": {"type": "file", "name": source},
            "event": event,
        }))
        .unwrap()
    }

    #[test]
    fn a_record_a_rule_matches_is_dropped_and_one_it_cannot_judge_is_kept() {
        // (rule, complex allowed, source name, event, kept)
        let cases = [
            (
                r#"event.level == "debug""#,
                false,
                "app",
                json!({"level": "debug"}),
                false,
            ),
            (
                r#"event.level == "debug""#,
                false,
                "app",
                json!({"level": "info"}),
                true,
            ),
            (
                r#"source.name == "dns" && event.n > 5"#,
                false,
                "dns",
                json!({"n": 7}),
                false,
            ),
            (
                r#"source.name == "dns" && event.n > 5"#,
                false,
                "dns",
                json!({"n": 3}),
                true,
            ),
            (
                r#"source.name == "dns" && event.n > 5"#,
                false,
                "app",
                json!({"n": 7}),
                true,
            ),
            (
                r#"source.name == "dns" && event.n > 5"#,
                false,
                "dns",
                json!({"n": "x"}),
                true,
            ),
            (
                "event.system.event_id == 5158",
                false,
                "windows",
                json!({"system": {"event_id": 5158}}),
                false,
            ),
            (
                "event.system.event_id == 5158",
                false,
                "windows",
                json!({"system": {"event_id": 4624}}),
                true,
            ),
            (
                r#"event.msg.matches("^a+$")"#,
                true,
                "app",
                json!({"msg": "aaa"}),
                false,
            ),
            (
                r#"event.msg.matches("^a+$")"#,
                true,
                "app",
                json!({"msg": "ab"}),
                true,
            ),
        ];
        for (expression, complex, source, event, kept) in cases {
            let counter = Arc::new(AtomicU64::new(0));
            let drops = Arc::clone(&counter);
            let on_drop: OnDrop = Arc::new(move || {
                drops.fetch_add(1, Ordering::Relaxed);
            });
            let filter = RecordFilter::new(&[rule(expression)], complex, on_drop)
                .unwrap()
                .unwrap();
            let record = record(source, &event);
            assert_eq!(
                filter.keeps(&record),
                kept,
                "{expression} on {source} {event}"
            );
            assert_eq!(
                counter.load(Ordering::Relaxed),
                u64::from(!kept),
                "{expression}"
            );
        }
    }

    #[test]
    fn a_rule_that_does_not_compile_or_needs_the_complex_tier_is_refused_by_index() {
        // (rules, complex allowed, the index refused)
        let cases: [(&[&str], bool, Option<usize>); 4] = [
            (&[r#"event.level == "debug""#], false, None),
            (
                &[r#"event.level == "debug""#, "event.level =="],
                false,
                Some(1),
            ),
            (&[r#"event.msg.matches("^a")"#], false, Some(0)),
            (&[r#"event.msg.matches("^a")"#], true, None),
        ];
        for (rules, complex, refused) in cases {
            let rules: Vec<FilterSection> = rules.iter().map(|r| rule(r)).collect();
            let got = RecordFilter::check(&rules, complex).err().map(|(i, _)| i);
            assert_eq!(got, refused, "{rules:?}");
        }
        assert!(
            RecordFilter::new(&[], false, Arc::new(|| {}))
                .unwrap()
                .is_none()
        );
    }

    /// Sends its envelopes, then stops.
    struct Fixed(Vec<Envelope>);

    impl Source for Fixed {
        fn name(&self) -> &'static str {
            "fixed"
        }

        fn owns(&self, _stream: &StreamId) -> bool {
            true
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            let envelopes = self.0.clone();
            tokio::spawn(async move {
                for envelope in envelopes {
                    let _ = ctx.out.send(envelope).await;
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn a_dropped_record_keeps_its_envelope_and_cursor_in_order() {
        let envelopes: Vec<Envelope> = ["keep", "drop", "keep"]
            .iter()
            .enumerate()
            .map(|(i, word)| Envelope {
                stream: StreamId("s".into()),
                record: Some(record("app", &json!({"message": word}))),
                cursor: Cursor(Bytes::from(vec![u8::try_from(i).unwrap()])),
                start_no: 1,
            })
            .collect();
        let filter = RecordFilter::new(
            &[rule(r#"event.message == "drop""#)],
            false,
            Arc::new(|| {}),
        )
        .unwrap()
        .unwrap();
        let source = FilteredSource::new(Arc::new(Fixed(envelopes)), filter);
        let (out, mut rx) = mpsc::channel(8);
        let ctx = SourceCtx {
            cursors: Cursors::new(),
            out,
            shutdown: tokio_util::sync::CancellationToken::new(),
            start_no: 1,
            registry: Arc::default(),
        };
        source.spawn(ctx).await.unwrap().unwrap();
        let mut got = Vec::new();
        while let Some(envelope) = rx.recv().await {
            got.push((envelope.cursor.0.to_vec(), envelope.record.is_some()));
        }
        assert_eq!(got, [(vec![0], true), (vec![1], false), (vec![2], true)]);
    }
}
