// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics/request.rs
// Purpose:   The OTLP metrics request for figures the agent did not count itself
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The OTLP metrics request for figures the agent did not count itself, such as the host's.
//!
//! A host's counts run from its boot and not from the agent's start, and the OpenTelemetry SDK
//! gives every count the time it was made. A reader would then take the whole total since boot
//! as new after each agent restart, so the request is built here.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime};

use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value};
use opentelemetry_proto::tonic::metrics::v1::{
    AggregationTemporality, Gauge, Histogram, HistogramDataPoint, Metric, NumberDataPoint,
    ResourceMetrics, ScopeMetrics, Sum, Summary, SummaryDataPoint, metric, number_data_point,
    summary_data_point,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use serde::{Deserialize, Serialize};

use super::{CPU_TIME, Descriptor, Instrument, otlp_unit};
use crate::otlp_sink::SERVICE_NAME;

/// An attribute's value, of the type the conventions give it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Attribute {
    Text(String),
    Number(i64),
}

impl From<&str> for Attribute {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

/// A point's value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Number {
    Whole(u64),
    Fraction(f64),
    /// The upper bounds but the last, which has none, and how many fell in each bucket.
    Buckets {
        bounds: Vec<f64>,
        counts: Vec<u64>,
        sum: f64,
    },
    /// Each quantile and its value.
    Quantiles {
        quantiles: Vec<(f64, f64)>,
        count: u64,
        sum: f64,
    },
}

/// A time that goes back by less than this, in seconds, is the kernel's rounding and no reset.
/// Linux works out its idle and iowait times afresh at each read, and either can go back a little.
const ROUNDING: f64 = 3.0;

/// The same for one CPU, whose idle time the kernel can hand over to its iowait and back. One
/// taken out and put back has lost more.
const ONE_CPU: f64 = 60.0;

/// How far a count's own start can move with no restart, as a service gives its uptime in whole
/// seconds.
const DRIFT: Duration = Duration::from_secs(10);

impl Number {
    /// Whether this reading of a count follows `last`, or it was reset since. One that went back by
    /// no more than `slack` is put back to `last`.
    fn follows(&mut self, last: &Self, slack: f64) -> bool {
        match (self, last) {
            (Self::Whole(now), Self::Whole(was)) => *now >= *was,
            (Self::Fraction(now), Self::Fraction(was)) => {
                let follows = *now >= was - slack;
                if follows {
                    *now = now.max(*was);
                }
                follows
            }
            (
                Self::Buckets { bounds, counts, .. },
                Self::Buckets {
                    bounds: had,
                    counts: was,
                    ..
                },
            ) => bounds == had && counts.iter().zip(was).all(|(now, was)| now >= was),
            (Self::Quantiles { count, .. }, Self::Quantiles { count: was, .. }) => *count >= *was,
            _ => false,
        }
    }

    /// How many numbers it holds.
    fn size(&self) -> usize {
        match self {
            Self::Whole(_) | Self::Fraction(_) => 1,
            Self::Buckets { counts, .. } => counts.len(),
            Self::Quantiles { quantiles, .. } => quantiles.len().max(1),
        }
    }

    /// A plain number as OTLP has it, whose whole numbers are signed. No count here comes near
    /// the most one holds.
    fn wire(&self) -> Option<number_data_point::Value> {
        match self {
            Self::Whole(n) => Some(number_data_point::Value::AsInt(
                i64::try_from(*n).unwrap_or(i64::MAX),
            )),
            Self::Fraction(n) => Some(number_data_point::Value::AsDouble(*n)),
            Self::Buckets { .. } | Self::Quantiles { .. } => None,
        }
    }
}

impl From<Duration> for Number {
    fn from(time: Duration) -> Self {
        Self::Fraction(time.as_secs_f64())
    }
}

/// A series' attributes, sorted by key.
pub type Attributes = Vec<(Cow<'static, str>, Attribute)>;

/// One series' value in a pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Point {
    pub attributes: Attributes,
    pub value: Number,
    /// When a count began, where its source says.
    pub from: Option<SystemTime>,
}

/// One metric and every series it has in a pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Family {
    pub name: Cow<'static, str>,
    pub instrument: Instrument,
    /// As OTLP writes it. Empty for a scraped metric, whose page gives none.
    pub unit: Cow<'static, str>,
    pub description: Cow<'static, str>,
    pub points: Vec<Point>,
}

impl Family {
    /// The metric `descriptor` describes, with no points yet.
    pub fn of(descriptor: &'static Descriptor) -> Self {
        Self {
            name: descriptor.name.into(),
            instrument: descriptor.instrument,
            unit: otlp_unit(descriptor).into(),
            description: super::manifest_unit(descriptor).1.into(),
            points: Vec::new(),
        }
    }
}

/// Every metric of a pass.
pub type Points = Vec<Family>;

/// The most numbers remembered. A series that isn't in a pass is kept for its return until then.
const MOST_KEPT: usize = 5000;

/// When each count began, kept from pass to pass and over a reload.
#[derive(Debug, Default)]
pub(super) struct Starts {
    /// The boot as the first pass had it. The OS works it out from the clock, so a later pass can
    /// have it a little different, and a start that moves reads as a reset.
    boot: Option<SystemTime>,
    /// The OS gave no boot, so the first pass's own time stands in for it.
    guessed: bool,
    last: HashMap<(Cow<'static, str>, Attributes), (Number, SystemTime)>,
    /// When the last pass read.
    read: Option<SystemTime>,
    /// The collector took that pass.
    pub(super) taken: bool,
}

impl Starts {
    /// The boot to count from, in a pass read `now`. One in the future is from before the clock
    /// was set back, so everything starts over.
    fn boot(&mut self, booted: Option<SystemTime>, now: SystemTime) -> SystemTime {
        if let Some(boot) = self.boot.filter(|&boot| boot <= now)
            && !(self.guessed && booted.is_some())
        {
            return boot;
        }
        let boot = booted.map_or(now, |at| at.min(now));
        *self = Self {
            boot: Some(boot),
            guessed: booted.is_none(),
            ..Self::default()
        };
        boot
    }

    /// Takes the counts of a pass read `now`, and puts each one's start on its point.
    ///
    /// A count runs from `boot`, one first seen in a later pass too, as all it counted was since
    /// then. With no boot known it runs from the pass that first saw it. One that went down belongs to a device that was replaced since the last pass, so it
    /// starts there. Where the source says when a count began, that wins, and a start that moves
    /// is a restart. No start is later than `now`, which a clock set back would make it.
    fn take(&mut self, points: &mut Points, boot: SystemTime, now: SystemTime) {
        if !std::mem::take(&mut self.taken) {
            self.unsent();
        }
        let mut next = HashMap::with_capacity(self.last.len());
        let unseen = if self.guessed { now } else { boot };
        for family in points.iter_mut().filter(|f| f.instrument.counts()) {
            let is_time = family.unit == "s";
            for point in &mut family.points {
                let slack = match is_time {
                    // The host's whole CPU time can't be reset with the host still up.
                    true if family.name == CPU_TIME && point.attributes.len() == 1 => f64::INFINITY,
                    true if family.name == CPU_TIME => ONE_CPU,
                    true => ROUNDING,
                    false => 0.0,
                };
                let from = point.from.filter(|&from| from <= now);
                let key = (family.name.clone(), point.attributes.clone());
                let start = match self.last.get(&key) {
                    None => from.unwrap_or(unseen),
                    Some((last, start)) => {
                        // A new run's count is its own, so it is never held to the last one.
                        let moved = from.is_some_and(|from| from > *start + DRIFT);
                        if !moved && point.value.follows(last, slack) {
                            *start
                        } else {
                            from.or(self.read).unwrap_or(boot)
                        }
                    }
                };
                let start = if start > now { boot } else { start };
                point.from = Some(start);
                next.insert(key, (point.value.clone(), start));
            }
        }
        let gone = std::mem::take(&mut self.last);
        let mut room = MOST_KEPT.saturating_sub(next.len());
        for (key, had) in gone {
            let size = had.0.size();
            if size <= room && !next.contains_key(&key) {
                room -= size;
                next.insert(key, had);
            }
        }
        (self.last, self.read) = (next, Some(now));
    }

    /// The collector took the last pass.
    pub(super) const fn sent(&mut self) {
        self.taken = true;
    }

    /// The collector didn't take the last pass, or a stop came before its answer. A count that
    /// began with it has shown the reader no total to grow from, so it begins with the next.
    fn unsent(&mut self) {
        if let Some(read) = self.read {
            self.last.retain(|_, (_, start)| *start < read);
        }
    }
}

/// The request that sends `points`, read `now` from a host that says it `booted` then, under
/// `resource`. None when there is nothing in it.
pub(super) fn request(
    mut points: Points,
    resource: &BTreeMap<String, String>,
    starts: &mut Starts,
    booted: Option<SystemTime>,
    now: SystemTime,
) -> Option<ExportMetricsServiceRequest> {
    let boot = starts.boot(booted, now);
    starts.take(&mut points, boot, now);
    let metrics: Vec<Metric> = points
        .into_iter()
        .filter(|family| !family.points.is_empty())
        .map(|family| one_metric(family, boot, now))
        .collect();
    if metrics.is_empty() {
        return None;
    }
    let attributes = resource
        .iter()
        .map(|(key, value)| key_value(key, &Attribute::Text(value.clone())))
        .collect();
    Some(ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes,
                ..Resource::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(InstrumentationScope {
                    name: SERVICE_NAME.to_owned(),
                    version: crate::VERSION.to_owned(),
                    ..InstrumentationScope::default()
                }),
                metrics,
                ..ScopeMetrics::default()
            }],
            ..ResourceMetrics::default()
        }],
    })
}

fn one_metric(family: Family, boot: SystemTime, now: SystemTime) -> Metric {
    let instrument = family.instrument;
    let cumulative = AggregationTemporality::Cumulative.into();
    // A sum that goes down too has been running since the boot. A gauge has no start.
    let start = |point: &Point| match instrument {
        Instrument::Gauge | Instrument::Rate => 0,
        Instrument::UpDownCounter => nanos(boot),
        Instrument::Counter | Instrument::Histogram | Instrument::Summary => {
            nanos(point.from.unwrap_or(boot))
        }
    };
    let time = nanos(now);
    let points = family.points.into_iter();
    let data = match instrument {
        Instrument::Histogram => metric::Data::Histogram(Histogram {
            data_points: points
                .filter_map(|point| {
                    let start = start(&point);
                    buckets(point, start, time)
                })
                .collect(),
            aggregation_temporality: cumulative,
        }),
        Instrument::Summary => metric::Data::Summary(Summary {
            data_points: points
                .filter_map(|point| {
                    let start = start(&point);
                    quantiles(point, start, time)
                })
                .collect(),
        }),
        Instrument::Gauge | Instrument::Rate => metric::Data::Gauge(Gauge {
            data_points: points
                .map(|point| number(&point, start(&point), time))
                .collect(),
        }),
        Instrument::Counter | Instrument::UpDownCounter => metric::Data::Sum(Sum {
            data_points: points
                .map(|point| number(&point, start(&point), time))
                .collect(),
            aggregation_temporality: cumulative,
            is_monotonic: instrument == Instrument::Counter,
        }),
    };
    Metric {
        name: family.name.into_owned(),
        description: family.description.into_owned(),
        unit: family.unit.into_owned(),
        data: Some(data),
        ..Metric::default()
    }
}

fn number(point: &Point, start: u64, time: u64) -> NumberDataPoint {
    NumberDataPoint {
        attributes: attributes(&point.attributes),
        start_time_unix_nano: start,
        time_unix_nano: time,
        value: point.value.wire(),
        ..NumberDataPoint::default()
    }
}

fn buckets(point: Point, start: u64, time: u64) -> Option<HistogramDataPoint> {
    let Number::Buckets {
        bounds,
        counts,
        sum,
    } = point.value
    else {
        return None;
    };
    Some(HistogramDataPoint {
        attributes: attributes(&point.attributes),
        start_time_unix_nano: start,
        time_unix_nano: time,
        count: counts.iter().sum(),
        sum: Some(sum),
        bucket_counts: counts,
        explicit_bounds: bounds,
        ..HistogramDataPoint::default()
    })
}

fn quantiles(point: Point, start: u64, time: u64) -> Option<SummaryDataPoint> {
    let Number::Quantiles {
        quantiles,
        count,
        sum,
    } = point.value
    else {
        return None;
    };
    let one = |(quantile, value)| summary_data_point::ValueAtQuantile { quantile, value };
    Some(SummaryDataPoint {
        attributes: attributes(&point.attributes),
        start_time_unix_nano: start,
        time_unix_nano: time,
        count,
        sum,
        quantile_values: quantiles.into_iter().map(one).collect(),
        ..SummaryDataPoint::default()
    })
}

fn attributes(of: &Attributes) -> Vec<KeyValue> {
    of.iter()
        .map(|(key, value)| key_value(key, value))
        .collect()
}

fn key_value(key: &str, value: &Attribute) -> KeyValue {
    let value = match value {
        Attribute::Text(text) => any_value::Value::StringValue(text.clone()),
        Attribute::Number(n) => any_value::Value::IntValue(*n),
    };
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue { value: Some(value) }),
        ..KeyValue::default()
    }
}

/// Nanoseconds since the Unix epoch, 0 for a time before it.
fn nanos(at: SystemTime) -> u64 {
    let since = at.duration_since(SystemTime::UNIX_EPOCH);
    u64::try_from(since.unwrap_or_default().as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrics::Unit;

    static COUNT: Descriptor = Descriptor {
        name: "system.network.io",
        instrument: Instrument::Counter,
        unit: Some(Unit::Bytes),
        description: "Bytes",
        labels: &["network.interface.name"],
        group: "host",
    };
    static BUSY: Descriptor = Descriptor {
        name: "system.disk.io_time",
        instrument: Instrument::Counter,
        unit: Some(Unit::Seconds),
        description: "Time",
        labels: &[],
        group: "host",
    };
    static SUM: Descriptor = Descriptor {
        name: "system.process.count",
        instrument: Instrument::UpDownCounter,
        unit: None,
        description: "{process} Processes",
        labels: &[],
        group: "host",
    };
    static GAUGE: Descriptor = Descriptor {
        name: "system.memory.utilization",
        instrument: Instrument::Gauge,
        unit: None,
        description: "Share",
        labels: &[],
        group: "host",
    };

    /// A pass the collector took.
    fn request(
        points: Points,
        resource: &BTreeMap<String, String>,
        starts: &mut Starts,
        booted: Option<SystemTime>,
        now: SystemTime,
    ) -> Option<ExportMetricsServiceRequest> {
        let request = super::request(points, resource, starts, booted, now);
        starts.sent();
        request
    }

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn family(of: &'static Descriptor, points: Vec<Point>) -> Points {
        vec![Family {
            points,
            ..Family::of(of)
        }]
    }

    /// Each interface and its bytes.
    type Traffic<'a> = &'a [(&'a str, u64)];

    fn traffic(of: Traffic) -> Points {
        let point = |&(name, bytes): &(&str, u64)| Point {
            attributes: vec![("network.interface.name".into(), name.into())],
            value: Number::Whole(bytes),
            from: None,
        };
        family(&COUNT, of.iter().map(point).collect())
    }

    /// Each point's start in seconds, in order.
    fn starts_of(request: &ExportMetricsServiceRequest) -> Vec<u64> {
        let metric = &request.resource_metrics[0].scope_metrics[0].metrics[0];
        let Some(metric::Data::Sum(sum)) = &metric.data else {
            panic!("not a sum: {metric:?}");
        };
        let start = |p: &NumberDataPoint| p.start_time_unix_nano / 1_000_000_000;
        sum.data_points.iter().map(start).collect()
    }

    #[test]
    fn a_count_starts_at_the_boot_and_one_that_went_down_at_the_last_pass() {
        let none = BTreeMap::new();
        let mut starts = Starts::default();
        // read at, traffic, starts
        let passes: [(u64, Traffic, &[u64]); 6] = [
            (100, &[("eth0", 5), ("wlan0", 9)], &[10, 10]),
            (160, &[("eth0", 6), ("wlan0", 9)], &[10, 10]),
            // One turned on by a reload or plugged in since: it has counted since the boot.
            (220, &[("eth0", 6), ("usb0", 700)], &[10, 10]),
            // One that was away came back lower, so it is another device.
            (
                280,
                &[("eth0", 7), ("usb0", 800), ("wlan0", 1)],
                &[10, 10, 220],
            ),
            (340, &[("eth0", 3), ("wlan0", 2)], &[280, 220]),
            // One that was away came back higher, so it is the same.
            (400, &[("eth0", 4), ("usb0", 900)], &[280, 10]),
        ];
        for (now, figures, want) in passes {
            let sent =
                request(traffic(figures), &none, &mut starts, Some(at(10)), at(now)).unwrap();
            assert_eq!(starts_of(&sent), want, "read at {now}");
        }
    }

    #[test]
    fn a_start_never_moves_with_the_clock_and_is_never_after_the_reading() {
        let none = BTreeMap::new();
        let mut starts = Starts::default();
        // booted, read at, bytes, start
        for (booted, now, bytes, want) in [
            (Some(10), 100, 1, 10),
            (Some(11), 160, 2, 10),
            (None, 220, 3, 10),
            // The clock is set back to before that boot.
            (Some(2), 5, 4, 2),
            (Some(9), 8, 5, 2),
        ] {
            let points = traffic(&[("eth0", bytes)]);
            let sent = request(points, &none, &mut starts, booted.map(at), at(now)).unwrap();
            assert_eq!(starts_of(&sent), [want], "read at {now}");
        }
        // A count that says when it began, and the clock set back to before that for one pass.
        let mut starts = Starts::default();
        for (now, want) in [(100, 50), (30, 10), (90, 50)] {
            let mut own = traffic(&[("eth0", now)]);
            own[0].points[0].from = Some(at(50));
            own[0].points[0].value = Number::Whole(1000);
            let sent = request(own, &none, &mut starts, Some(at(10)), at(now)).unwrap();
            assert_eq!(starts_of(&sent), [want], "read at {now}");
        }
        // A start from a reset, and then the clock set back to before it.
        let mut starts = Starts::default();
        for (now, bytes, want) in [(100, 9, 10), (160, 1, 100), (90, 2, 10)] {
            let points = traffic(&[("eth0", bytes)]);
            let sent = request(points, &none, &mut starts, Some(at(10)), at(now)).unwrap();
            assert_eq!(starts_of(&sent), [want], "read at {now}");
        }
    }

    #[test]
    fn a_time_that_goes_back_a_little_is_held_and_a_reset_starts_again() {
        let mut starts = Starts::default();
        // read at, seconds counted, seconds sent, start
        for (now, seconds, want, start) in [
            (100, 50.0, 50.0, 10),
            (160, 49.5, 50.0, 10),
            (220, 51.0, 51.0, 10),
            (280, 4.0, 4.0, 220),
        ] {
            let point = Point {
                attributes: Vec::new(),
                value: Number::Fraction(seconds),
                from: None,
            };
            let points = family(&BUSY, vec![point]);
            let none = BTreeMap::new();
            let sent = request(points, &none, &mut starts, Some(at(10)), at(now)).unwrap();
            assert_eq!(starts_of(&sent), [start], "read at {now}");
            let metric = &sent.resource_metrics[0].scope_metrics[0].metrics[0];
            let Some(metric::Data::Sum(sum)) = &metric.data else {
                panic!("{metric:?}")
            };
            let value = Some(number_data_point::Value::AsDouble(want));
            assert_eq!(sum.data_points[0].value, value, "read at {now}");
        }
    }

    #[test]
    fn each_kind_goes_as_the_conventions_have_it() {
        let whole = |n| Point {
            attributes: vec![
                ("process.state".into(), "running".into()),
                ("n".into(), Attribute::Number(3)),
            ],
            value: Number::Whole(n),
            from: None,
        };
        let share = Point {
            attributes: Vec::new(),
            value: Number::Fraction(0.25),
            from: None,
        };
        let points = [
            family(&SUM, vec![whole(4)]),
            family(&COUNT, Vec::new()),
            family(&GAUGE, vec![share]),
        ]
        .concat();
        let resource = BTreeMap::from([("host.name".to_owned(), "web1".to_owned())]);
        let sent = request(
            points,
            &resource,
            &mut Starts::default(),
            Some(at(10)),
            at(100),
        )
        .unwrap();
        let of = &sent.resource_metrics[0];
        assert_eq!(of.resource.as_ref().unwrap().attributes[0].key, "host.name");
        let [sum, gauge] = &of.scope_metrics[0].metrics[..] else {
            panic!("a metric with no point was sent: {sent:?}");
        };
        assert_eq!(
            (sum.unit.as_str(), sum.description.as_str()),
            ("{process}", "Processes")
        );
        let Some(metric::Data::Sum(data)) = &sum.data else {
            panic!("{sum:?}")
        };
        assert!(!data.is_monotonic);
        assert_eq!(
            data.aggregation_temporality(),
            AggregationTemporality::Cumulative
        );
        let point = &data.data_points[0];
        assert_eq!(point.value, Some(number_data_point::Value::AsInt(4)));
        assert_eq!(point.time_unix_nano, 100_000_000_000);
        let number = point.attributes[1].value.clone().unwrap().value;
        assert_eq!(number, Some(any_value::Value::IntValue(3)));
        let Some(metric::Data::Gauge(data)) = &gauge.data else {
            panic!("{gauge:?}")
        };
        assert_eq!(gauge.unit, "1");
        assert_eq!(data.data_points[0].start_time_unix_nano, 0);
        assert_eq!(
            data.data_points[0].value,
            Some(number_data_point::Value::AsDouble(0.25))
        );
    }

    #[test]
    fn the_whole_cpu_time_is_never_reset_and_one_cpus_can_be() {
        for (keys, later, want) in [
            (&["cpu.mode"][..], 4000.0, 10),
            (&["cpu.logical_number", "cpu.mode"], 4000.0, 100),
            (&["cpu.logical_number", "cpu.mode"], 4950.0, 10),
        ] {
            let mut starts = Starts::default();
            for (now, seconds, want) in [(100, 5000.0, 10), (160, later, want)] {
                let point = Point {
                    attributes: keys.iter().map(|key| ((*key).into(), "x".into())).collect(),
                    value: Number::Fraction(seconds),
                    from: None,
                };
                let mut points = family(&BUSY, vec![point]);
                points[0].name = CPU_TIME.into();
                let sent = request(points, &BTreeMap::new(), &mut starts, Some(at(10)), at(now));
                assert_eq!(starts_of(&sent.unwrap()), [want], "{keys:?} read at {now}");
            }
        }
    }

    #[test]
    fn a_service_that_restarts_says_so_by_its_own_start() {
        let mut starts = Starts::default();
        // read at, bytes, its own start, start sent
        for (now, bytes, from, want) in [
            (100, 5, 40, 40),
            // Its uptime is in whole seconds, so its start moves a little.
            (160, 6, 42, 40),
            (220, 7, 39, 40),
            // It restarted, and is past its old count already.
            (280, 900, 230, 230),
            (340, 3, 330, 330),
        ] {
            let mut points = traffic(&[("eth0", bytes)]);
            points[0].points[0].from = Some(at(from));
            let sent = request(points, &BTreeMap::new(), &mut starts, None, at(now)).unwrap();
            assert_eq!(starts_of(&sent), [want], "read at {now}");
        }
    }

    #[test]
    fn a_time_that_restarts_is_its_own_and_not_the_last_one() {
        let mut starts = Starts::default();
        // read at, seconds up, its start
        for (now, up, from) in [(100, 2.0, 98), (160, 0.5, 159)] {
            let point = Point {
                attributes: Vec::new(),
                value: Number::Fraction(up),
                from: Some(at(from)),
            };
            let mut points = family(&BUSY, vec![point]);
            let boot = starts.boot(None, at(now));
            starts.take(&mut points, boot, at(now));
            starts.sent();
            assert_eq!(points[0].points[0].from, Some(at(from)), "read at {now}");
            assert_eq!(points[0].points[0].value, Number::Fraction(up));
        }
    }

    #[test]
    fn a_boot_that_comes_late_replaces_the_first_passs_own_time() {
        let mut starts = Starts::default();
        for (booted, now, want) in [
            (None, 100, 100),
            (None, 160, 100),
            (Some(10), 220, 10),
            (None, 280, 10),
        ] {
            let points = traffic(&[("eth0", now)]);
            let sent = request(
                points,
                &BTreeMap::new(),
                &mut starts,
                booted.map(at),
                at(now),
            );
            assert_eq!(starts_of(&sent.unwrap()), [want], "read at {now}");
        }
    }

    #[test]
    fn a_count_with_no_known_start_begins_with_the_first_pass_the_collector_took() {
        let mut starts = Starts::default();
        // read at, counts, starts, whether the collector took it
        let passes: [(u64, Traffic, &[u64], bool); 5] = [
            (100, &[("a", 1_000_000)], &[100], false),
            (160, &[("a", 1_000_060)], &[160], true),
            (220, &[("a", 1_000_070), ("b", 500)], &[160, 220], false),
            (280, &[("a", 1_000_080), ("b", 510)], &[160, 280], true),
            (340, &[("a", 1_000_090), ("b", 3)], &[160, 280], true),
        ];
        for (now, figures, want, taken) in passes {
            let sent = request(
                traffic(figures),
                &BTreeMap::new(),
                &mut starts,
                None,
                at(now),
            );
            assert_eq!(starts_of(&sent.unwrap()), want, "read at {now}");
            if !taken {
                starts.taken = false;
            }
        }
        // A start the boot gives doesn't hang on what the collector took.
        let mut starts = Starts::default();
        for now in [100, 160] {
            let points = traffic(&[("eth0", now)]);
            let sent = request(points, &BTreeMap::new(), &mut starts, Some(at(10)), at(now));
            assert_eq!(starts_of(&sent.unwrap()), [10], "read at {now}");
            starts.taken = false;
        }
    }

    #[test]
    fn histograms_that_are_gone_take_the_room_of_their_buckets() {
        let mut starts = Starts::default();
        for now in 0..10 {
            let point = Point {
                attributes: vec![("run".into(), Attribute::Number(now))],
                value: Number::Buckets {
                    bounds: vec![0.0; MOST_KEPT / 4 - 1],
                    counts: vec![1; MOST_KEPT / 4],
                    sum: 1.0,
                },
                from: None,
            };
            let mut points = family(&COUNT, vec![point]);
            points[0].instrument = Instrument::Histogram;
            starts.take(&mut points, at(10), at(100));
        }
        // The one there now, and three gone.
        assert_eq!(starts.last.len(), 4);
    }

    #[test]
    fn a_series_still_there_takes_no_room_from_one_that_is_gone() {
        let names: Vec<String> = (0..MOST_KEPT).map(|n| format!("eth{n}")).collect();
        let all: Vec<(&str, u64)> = names.iter().map(|name| (name.as_str(), 5)).collect();
        let mut starts = Starts::default();
        for (now, figures) in [(100, &all[..]), (160, &all[1..])] {
            let _ = request(
                traffic(figures),
                &BTreeMap::new(),
                &mut starts,
                Some(at(10)),
                at(now),
            );
        }
        assert_eq!(starts.last.len(), MOST_KEPT);
        assert!(
            starts
                .last
                .keys()
                .any(|(_, labels)| labels[0].1 == "eth0".into())
        );
    }

    #[test]
    fn a_scraped_count_that_goes_back_at_all_was_reset() {
        let mut starts = Starts::default();
        for (now, value, want) in [(100, 2.5, 100), (160, 2.5, 100), (220, 0.5, 160)] {
            let point = Point {
                attributes: Vec::new(),
                value: Number::Fraction(value),
                from: None,
            };
            let points = family(&COUNT, vec![point]);
            let sent = request(points, &BTreeMap::new(), &mut starts, None, at(now)).unwrap();
            assert_eq!(starts_of(&sent), [want], "read at {now}");
        }
    }

    #[test]
    fn a_histogram_and_a_summary_go_on_as_they_came() {
        let of = |instrument, value| Family {
            name: "x".into(),
            instrument,
            unit: "".into(),
            description: "X".into(),
            points: vec![Point {
                attributes: Vec::new(),
                value,
                from: None,
            }],
        };
        let histogram = Number::Buckets {
            bounds: vec![0.1, 1.0],
            counts: vec![3, 0, 2],
            sum: 9.5,
        };
        let summary = Number::Quantiles {
            quantiles: vec![(0.5, 0.2)],
            count: 4,
            sum: 1.5,
        };
        let points = vec![
            of(Instrument::Histogram, histogram),
            of(Instrument::Summary, summary),
        ];
        let mut starts = Starts::default();
        let sent = request(points, &BTreeMap::new(), &mut starts, None, at(9)).unwrap();
        let [histogram, summary] = &sent.resource_metrics[0].scope_metrics[0].metrics[..] else {
            panic!("{sent:?}")
        };
        let Some(metric::Data::Histogram(data)) = &histogram.data else {
            panic!("{histogram:?}")
        };
        let point = &data.data_points[0];
        assert_eq!((point.count, point.sum), (5, Some(9.5)));
        assert_eq!(point.bucket_counts, [3, 0, 2]);
        assert_eq!(point.explicit_bounds, [0.1, 1.0]);
        assert_eq!(point.start_time_unix_nano, 9_000_000_000);
        let Some(metric::Data::Summary(data)) = &summary.data else {
            panic!("{summary:?}")
        };
        let point = &data.data_points[0];
        assert_eq!((point.count, point.sum), (4, 1.5));
        let first = &point.quantile_values[0];
        assert_eq!((first.quantile, first.value), (0.5, 0.2));
    }

    #[test]
    fn a_pass_with_nothing_sends_nothing() {
        let empty = family(&COUNT, Vec::new());
        let none = BTreeMap::new();
        let sent = request(empty, &none, &mut Starts::default(), Some(at(1)), at(2));
        assert!(sent.is_none());
    }
}
