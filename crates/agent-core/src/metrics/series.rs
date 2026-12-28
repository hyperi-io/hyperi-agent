// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics/series.rs
// Purpose:   Gathers a pass's points under the metrics the agent names itself
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Gathers a pass's points under the metrics the agent names itself.

use std::time::SystemTime;

use super::request::{Attribute, Family, Number, Point, Points};
use super::{DESCRIPTORS, service_series::SERVICES};

/// A point's attributes, sorted by key.
pub type Attributes = Vec<(&'static str, Attribute)>;

/// The points so far, by metric in the order each came first.
#[derive(Default)]
pub struct Series(pub Points);

impl Series {
    pub fn push(&mut self, metric: &str, attributes: Attributes, value: Number) {
        self.push_from(metric, attributes, value, None);
    }

    /// Adds a point, `from` when its count began where that isn't the boot. A metric with no
    /// descriptor has no type or unit to go under and is left out.
    pub fn push_from(
        &mut self,
        metric: &str,
        attributes: Attributes,
        value: Number,
        from: Option<SystemTime>,
    ) {
        let attributes = attributes.into_iter();
        let point = Point {
            attributes: attributes.map(|(key, value)| (key.into(), value)).collect(),
            value,
            from,
        };
        if let Some(family) = self.0.iter_mut().find(|family| family.name == metric) {
            family.points.push(point);
        } else if let Some(descriptor) =
            (DESCRIPTORS.iter().chain(SERVICES)).find(|d| d.name == metric)
        {
            self.0.push(Family {
                points: vec![point],
                ..Family::of(descriptor)
            });
        }
    }

    pub fn whole(&mut self, metric: &str, attributes: Attributes, value: u64) {
        self.push(metric, attributes, Number::Whole(value));
    }
}
