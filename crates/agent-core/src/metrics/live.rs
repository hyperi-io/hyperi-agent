// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics/live.rs
// Purpose:   Gauges whose series end with what they measure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Gauges whose series end with what they measure, such as a filesystem's.
//!
//! The `metrics` facade keeps a series for good, so an unmounted disk would go on reporting its
//! last value. These go to OpenTelemetry as observable gauges, and an export has only the series
//! of the last reading.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use opentelemetry::KeyValue;
use tokio_util::sync::CancellationToken;

use super::{DESCRIPTORS, Descriptor};
use crate::otlp_sink::SERVICE_NAME;

/// One series: its attributes and its value.
pub(super) type Series = (Vec<(&'static str, String)>, f64);

/// The last reading of each gauge, by name.
#[derive(Debug, Default)]
pub(super) struct Live {
    series: Mutex<BTreeMap<&'static str, Vec<Series>>>,
    /// Held while a run records or a new run clears, so a late pass can't come after the clearing.
    recording: Mutex<()>,
}

impl Live {
    /// Has `record` set gauges unless `ended`, the end of the run that read them, has come.
    pub(super) fn record_until(&self, ended: &CancellationToken, record: impl FnOnce(&Self)) {
        let _recording = self
            .recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !ended.is_cancelled() {
            record(self);
        }
    }

    /// Ends every series of `names`. An earlier run has ended by then and records nothing more.
    pub(super) fn clear(&self, names: &[&'static str]) {
        let _recording = self
            .recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for name in names {
            self.set(name, Vec::new());
        }
    }

    /// Makes `series` all there is of the gauge called `name`.
    pub(super) fn set(&self, name: &'static str, series: Vec<Series>) {
        let mut held = self.series.lock().unwrap_or_else(PoisonError::into_inner);
        held.insert(name, series);
    }

    /// The series of `name` in its last reading.
    pub(super) fn series(&self, name: &str) -> Vec<Series> {
        let held = self.series.lock().unwrap_or_else(PoisonError::into_inner);
        held.get(name).cloned().unwrap_or_default()
    }

    /// Has every export read the gauges in `names`. Call it once the push is installed, as an
    /// earlier call reaches no exporter.
    pub(super) fn export(self: &Arc<Self>, names: &[&str]) {
        let meter = opentelemetry::global::meter(SERVICE_NAME);
        for d in DESCRIPTORS.iter().filter(|d| names.contains(&d.name)) {
            let (name, live) = (d.name, Arc::clone(self));
            let gauge = meter
                .f64_observable_gauge(name)
                .with_unit(otlp_unit(d))
                .with_description(d.description);
            // The provider keeps the callback, and the handle has no other use.
            let _ = gauge
                .with_callback(move |out| {
                    for (labels, value) in live.series(name) {
                        let labels = labels.into_iter().map(|(key, of)| KeyValue::new(key, of));
                        out.observe(value, &labels.collect::<Vec<_>>());
                    }
                })
                .build();
        }
    }
}

/// The unit OpenTelemetry has for a gauge's, as scalo's recorder gives the others.
const fn otlp_unit(d: &Descriptor) -> &'static str {
    match d.unit {
        Some(metrics::Unit::Bytes) => "By",
        _ => "1",
    }
}
