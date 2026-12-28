// Project:   hyperi-agent
// File:      crates/agent-core/src/service_metrics/exposition.rs
// Purpose:   Turns a Prometheus page into metrics, with what a service may not send left out
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Turns a Prometheus page into metrics, with what a service may not send left out.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use scalo::grippo::format::prometheus::{PrometheusReader, PrometheusSample};

use super::Dropped;
use crate::metrics::Instrument;
use crate::metrics::request::{Attribute, Attributes, Family, Number, Point, Points};

/// The most labels on a series.
const MOST_LABELS: usize = 30;

/// The most characters in a label's value. A longer one is left out rather than cut, as two cut
/// values can become one series.
const MOST_CHARS: usize = 256;

/// The most characters in a metric's or a label's name.
const MOST_NAME_CHARS: usize = 200;

/// Labels only the agent sets, which say where a metric came from.
const OURS: &[&str] = &["job", "instance"];

/// What the agent's own labels begin with, up to a dot or an underscore.
const OUR_SPACES: &[&str] = &["host", "service", "os", "exported", "hyperi", "otel"];

/// What one family's lines have given so far.
#[derive(Default)]
struct Building {
    kind: Option<&'static str>,
    help: String,
    samples: Vec<PrometheusSample>,
}

/// The metrics of `page`, by name, with each thing left out counted by reason in `dropped`.
///
/// A sample's own timestamp is left out, as every point goes with the time its page was read.
pub(super) fn families(page: &str, dropped: &mut Dropped) -> Result<Points, String> {
    // The format ends every line, so a page that stops inside one was cut short.
    if !page.ends_with('\n') {
        return Err("its page is empty or stops part way".into());
    }
    let mut reader = PrometheusReader::new();
    let mut all: BTreeMap<String, Building> = BTreeMap::new();
    let mut broken: BTreeSet<String> = BTreeSet::new();
    for line in page.lines() {
        let sample = match reader.sample(line.as_bytes()) {
            Ok(Some(sample)) => sample,
            Ok(None) => continue,
            Err(_) => {
                dropped.add("unreadable");
                let of = reader.family().map(|family| &family.name);
                broken.extend(
                    of.filter(|name| line.trim_start().starts_with(*name))
                        .cloned(),
                );
                continue;
            }
        };
        let family =
            (reader.family()).filter(|family| sample.kind.is_some() || family.name == sample.name);
        // When a count began, which is a time and no count.
        if family.is_some_and(|f| sample.name.strip_suffix("_created") == Some(&f.name)) {
            continue;
        }
        let whole = matches!(sample.kind, Some("histogram" | "summary"));
        // A histogram's lines make one metric. Any other line is a metric by its own name.
        let name = family
            .filter(|_| whole)
            .map_or(&sample.name, |family| &family.name);
        let building = all.entry(name.clone()).or_insert_with(|| Building {
            kind: sample.kind,
            help: family
                .and_then(|family| family.help.clone())
                .unwrap_or_default(),
            samples: Vec::new(),
        });
        building.samples.push(sample);
    }
    // A histogram that lost a line would have other buckets, which reads as a reset.
    all.retain(|name, one| {
        !(matches!(one.kind, Some("histogram" | "summary")) && broken.contains(name))
    });
    if all.is_empty() {
        return Err("its page has no metric".into());
    }
    let points: Points = (all.into_iter())
        .filter_map(|(name, building)| family(name, building, dropped))
        .collect();
    if points.is_empty() {
        return Err("nothing on its page can be sent".into());
    }
    Ok(points)
}

fn family(name: String, building: Building, dropped: &mut Dropped) -> Option<Family> {
    let (instrument, points) = match building.kind {
        Some("counter") => (
            Instrument::Counter,
            plain(building.samples, dropped, |value| value >= 0.0),
        ),
        Some("histogram") => (
            Instrument::Histogram,
            grouped(&name, building.samples, "le", dropped, histogram),
        ),
        Some("summary") => (
            Instrument::Summary,
            grouped(&name, building.samples, "quantile", dropped, summary),
        ),
        // With no type it could be either, and a gauge claims nothing.
        _ => (
            Instrument::Gauge,
            plain(building.samples, dropped, |_| true),
        ),
    };
    if !valid(&name, true) || name == "target_info" {
        dropped.add_many("name", points.len());
        return None;
    }
    (!points.is_empty()).then(|| Family {
        name: name.into(),
        instrument,
        unit: "".into(),
        description: building.help.into(),
        points,
    })
}

/// A point for each sample, always as a fraction so a series never changes type between passes.
fn plain(
    samples: Vec<PrometheusSample>,
    dropped: &mut Dropped,
    fits: impl Fn(f64) -> bool,
) -> Vec<Point> {
    let mut points: BTreeMap<Vec<(String, String)>, Point> = BTreeMap::new();
    for sample in samples {
        if !sample.value.is_finite() || !fits(sample.value) {
            dropped.add("value");
            continue;
        }
        let labels = sorted(sample.labels);
        if let Some(why) = refusal(&labels) {
            dropped.add(why);
            continue;
        }
        let point = Point {
            attributes: attributes(&labels),
            value: Number::Fraction(sample.value),
            from: None,
        };
        // The first counts, as it does for Prometheus.
        match points.entry(labels) {
            Entry::Vacant(free) => {
                free.insert(point);
            }
            Entry::Occupied(_) => dropped.add("duplicate"),
        }
    }
    points.into_values().collect()
}

/// One series of a histogram or a summary, before it is put together.
#[derive(Default)]
struct Parts {
    /// Each bucket's bound or quantile, and its value.
    steps: Vec<(f64, f64)>,
    sum: Option<f64>,
    count: Option<f64>,
    /// A line of it can't be read, or is there twice.
    broken: bool,
}

/// The samples of the family `name` put together by the labels they have besides `step`, the
/// one that tells a series' lines apart.
fn grouped(
    name: &str,
    samples: Vec<PrometheusSample>,
    step: &str,
    dropped: &mut Dropped,
    make: impl Fn(Parts) -> Option<Number>,
) -> Vec<Point> {
    let mut series: BTreeMap<Vec<(String, String)>, Parts> = BTreeMap::new();
    let mut refused: BTreeSet<Vec<(String, String)>> = BTreeSet::new();
    for mut sample in samples {
        let at = (sample.labels.iter().position(|(key, _)| key == step))
            .map(|at| sample.labels.remove(at).1);
        let labels = sorted(sample.labels);
        let twice = || labels.iter().any(|(key, _)| key == step).then_some("label");
        if let Some(why) = refusal(&labels).or_else(twice) {
            // Every line of it has the labels, and it is one series.
            if refused.insert(labels) {
                dropped.add(why);
            }
            continue;
        }
        let parts = series.entry(labels).or_default();
        let value = Some(sample.value);
        parts.broken |= match (sample.name.strip_prefix(name), at) {
            (Some("_sum"), None) => std::mem::replace(&mut parts.sum, value).is_some(),
            (Some("_count"), None) => std::mem::replace(&mut parts.count, value).is_some(),
            (Some("" | "_bucket"), Some(at)) => match at.parse::<f64>() {
                Ok(at) => {
                    parts.steps.push((at, sample.value));
                    false
                }
                Err(_) => true,
            },
            _ => true,
        };
    }
    let mut points = Vec::with_capacity(series.len());
    for (labels, parts) in series {
        if let Some(value) = Some(parts).filter(|parts| !parts.broken).and_then(&make) {
            points.push(Point {
                attributes: attributes(&labels),
                value,
                from: None,
            });
        } else {
            dropped.add("value");
        }
    }
    points
}

/// A count written as a number with a fraction, as the format has it.
fn whole(value: f64) -> Option<u64> {
    let fits = value.fract() == 0.0 && (0.0..9_007_199_254_740_992.0).contains(&value);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole number from 0 to 2^53"
    )]
    fits.then_some(value as u64)
}

fn histogram(mut parts: Parts) -> Option<Number> {
    parts.steps.sort_by(|a, b| a.0.total_cmp(&b.0));
    let top = parts.steps.pop_if(|(bound, _)| *bound == f64::INFINITY);
    let count = parts.count.map(whole);
    let total = top.map(|(_, count)| whole(count)).or(count)??;
    if count.is_some_and(|count| count != Some(total)) {
        return None;
    }
    let mut bounds = Vec::with_capacity(parts.steps.len());
    let mut counts = Vec::with_capacity(parts.steps.len() + 1);
    // Each bucket has all below it too, and OTLP wants each alone.
    let mut below = 0;
    for (bound, count) in parts.steps {
        let count = whole(count)?;
        if !bound.is_finite() || bounds.last() == Some(&bound) {
            return None;
        }
        counts.push(count.checked_sub(below)?);
        bounds.push(bound);
        below = count;
    }
    counts.push(total.checked_sub(below)?);
    let sum = sum_of(parts.sum, total)?;
    Some(Number::Buckets {
        bounds,
        counts,
        sum,
    })
}

/// The sum of `count` values. OTLP takes none but 0 for no values.
fn sum_of(sum: Option<f64>, count: u64) -> Option<f64> {
    sum.filter(|sum| sum.is_finite() && (count > 0 || sum.abs() <= 0.0))
}

fn summary(mut parts: Parts) -> Option<Number> {
    parts.steps.sort_by(|a, b| a.0.total_cmp(&b.0));
    // Two alike, -0 and 0 among them.
    if (parts.steps.array_windows()).any(|[a, b]| a.0 >= b.0) {
        return None;
    }
    // A quantile of no recent values is NaN, and OTLP has none below 0.
    parts
        .steps
        .retain(|(at, value)| (0.0..=1.0).contains(at) && value.is_finite() && *value >= 0.0);
    let count = whole(parts.count?)?;
    Some(Number::Quantiles {
        quantiles: parts.steps,
        count,
        sum: sum_of(parts.sum, count)?,
    })
}

/// `labels` by key, without an empty one, which is the same as none.
fn sorted(mut labels: Vec<(String, String)>) -> Vec<(String, String)> {
    labels.retain(|(_, value)| !value.is_empty());
    labels.sort_unstable();
    labels
}

/// Why a series with `labels`, sorted, is not a service's to send.
fn refusal(labels: &[(String, String)]) -> Option<&'static str> {
    if labels.len() > MOST_LABELS {
        Some("too_many_labels")
    } else if labels.array_windows().any(|[a, b]| a.0 == b.0)
        || labels
            .iter()
            .any(|(key, _)| !valid(key, false) || is_ours(key))
    {
        Some("label")
    } else if (labels.iter()).any(|(_, value)| value.chars().nth(MOST_CHARS).is_some()) {
        Some("label_length")
    } else {
        None
    }
}

fn attributes(labels: &[(String, String)]) -> Attributes {
    labels
        .iter()
        .map(|(key, value)| (key.clone().into(), Attribute::Text(value.clone())))
        .collect()
}

/// A name the classic format has with no quotes.
fn valid(name: &str, metric: bool) -> bool {
    let fits = |c: char| c.is_ascii_alphanumeric() || c == '_' || (metric && c == ':');
    name.len() <= MOST_NAME_CHARS
        && name.starts_with(|c: char| fits(c) && !c.is_ascii_digit())
        && name.chars().all(fits)
}

fn is_ours(key: &str) -> bool {
    let space = key.split_once('_').map_or("", |(space, _)| space);
    key.starts_with("__") || OURS.contains(&key) || OUR_SPACES.contains(&space)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_metrics::tests::lines;

    fn read(page: &str) -> (Vec<String>, Vec<(&'static str, u64)>) {
        let mut dropped = Dropped::default();
        let points = families(page, &mut dropped).unwrap();
        (lines(&points), dropped.0.into_iter().collect())
    }

    #[test]
    fn each_type_goes_as_what_it_is() {
        let page = "# HELP http_requests_total Requests.\n# TYPE http_requests_total counter\nhttp_requests_total{method=\"post\",code=\"200\"} 1027 1395066363000\n# TYPE temp gauge\ntemp -3.5\nbare 7\n# TYPE took histogram\ntook_bucket{le=\"0.1\"} 3\ntook_bucket{le=\"1\"} 3\ntook_bucket{le=\"+Inf\"} 5\ntook_sum 9.5\ntook_count 5\n# TYPE size summary\nsize{quantile=\"0.5\"} 2\nsize{quantile=\"0.9\"} NaN\nsize_sum 12\nsize_count 4\n";
        let (got, dropped) = read(page);
        assert_eq!(
            got,
            [
                "bare{} 7.0",
                "http_requests_total{code=200,method=post} 1027.0",
                "size{} Quantiles { quantiles: [(0.5, 2.0)], count: 4, sum: 12.0 }",
                "temp{} -3.5",
                "took{} Buckets { bounds: [0.1, 1.0], counts: [3, 0, 2], sum: 9.5 }",
            ]
        );
        assert_eq!(dropped, []);
        let points = families(page, &mut Dropped::default()).unwrap();
        let kinds: Vec<Instrument> = points.iter().map(|family| family.instrument).collect();
        let want = [
            Instrument::Gauge,
            Instrument::Counter,
            Instrument::Summary,
            Instrument::Gauge,
            Instrument::Histogram,
        ];
        assert_eq!(kinds, want);
        assert_eq!(points[1].description, "Requests.");
    }

    #[test]
    fn a_help_with_no_type_is_kept_and_a_created_time_is_no_metric() {
        let page = "# HELP up Whether it is up.\nup 1\n# TYPE hits counter\nhits_total 5\nhits_created 1.7e9\n# TYPE took histogram\ntook_bucket{le=\"+Inf\"} 5\ntook_sum 9\ntook_count 5\ntook_created 1.7e9\n# TYPE own_created gauge\nown_created 3\n";
        let (got, dropped) = read(page);
        assert_eq!(
            got,
            [
                "hits_total{} 5.0",
                "own_created{} 3.0",
                "took{} Buckets { bounds: [], counts: [5], sum: 9.0 }",
                "up{} 1.0",
            ]
        );
        assert_eq!(dropped, []);
        let points = families(page, &mut Dropped::default()).unwrap();
        assert_eq!(points[3].description, "Whether it is up.");
    }

    #[test]
    fn a_refused_histogram_counts_once_and_a_summary_has_each_quantile_once() {
        for (lines, why) in [
            (
                "s_bucket{job=\"a\",le=\"1\"} 1\ns_bucket{job=\"a\",le=\"+Inf\"} 1\ns_sum{job=\"a\"} 1\ns_count{job=\"a\"} 1\n",
                "label",
            ),
            ("s_bucket{le=\"1\",le=\"2\"} 1\n", "label"),
            (
                "s_bucket{le=\"x\"} 1\ns_bucket{le=\"+Inf\"} 1\ns_sum 1\ns_count 1\n",
                "value",
            ),
            (
                "s_bucket{le=\"+Inf\"} 1\ns_sum 1\ns_sum 1\ns_count 1\n",
                "value",
            ),
        ] {
            let (got, dropped) = read(&format!("ok 1\n# TYPE s histogram\n{lines}"));
            assert_eq!(got, ["ok{} 1.0"], "{lines}");
            assert_eq!(dropped, [(why, 1)], "{lines}");
        }
        let summary = |quantiles: &str| {
            read(&format!(
                "ok 1\n# TYPE s summary\n{quantiles}s_sum 1\ns_count 1\n"
            ))
        };
        let (got, dropped) = summary("s{quantile=\"0.5\"} 1\ns{quantile=\"0.5\"} 2\n");
        assert_eq!((got.len(), dropped), (1, vec![("value", 1)]));
        let (got, dropped) = summary("s{quantile=\"0.5\"} -1\ns{quantile=\"0.9\"} 2\n");
        assert_eq!(
            got[1],
            "s{} Quantiles { quantiles: [(0.9, 2.0)], count: 1, sum: 1.0 }"
        );
        assert_eq!(dropped, []);
    }

    #[test]
    fn what_a_service_may_not_send_is_left_out_and_counted() {
        let long = "v".repeat(MOST_CHARS + 1);
        let many: Vec<String> = (0..=MOST_LABELS).map(|n| format!("l{n}=\"x\"")).collect();
        for (line, why) in [
            ("ok{service_name=\"other\"} 1".to_owned(), "label"),
            ("ok{host=\"a\",host_name=\"b\"} 1".into(), "label"),
            ("ok{job=\"a\"} 1".into(), "label"),
            ("ok{instance=\"a\"} 1".into(), "label"),
            ("ok{__name__=\"a\"} 1".into(), "label"),
            ("ok{a=\"1\",a=\"2\"} 1".into(), "label"),
            ("ok{\"host.name\"=\"b\"} 1".into(), "label"),
            (format!("ok{{a=\"{long}\"}} 1"), "label_length"),
            (format!("ok{{{}}} 1", many.join(",")), "too_many_labels"),
            ("target_info{version=\"1\"} 1".into(), "name"),
            ("{\"my.metric\"} 1".into(), "name"),
            ("ok{a=\"nan\"} NaN".into(), "value"),
            ("ok{a=\"inf\"} +Inf".into(), "value"),
            ("ok{a=\"x\"".into(), "unreadable"),
            ("fine 2".into(), "duplicate"),
            // The first counts, so a second value is no reset and no burst.
            ("fine 900".into(), "duplicate"),
        ] {
            let (got, dropped) = read(&format!("fine 2\n{line}\n"));
            assert_eq!(got, ["fine{} 2.0"], "{line}");
            assert_eq!(dropped, [(why, 1)], "{line}");
        }
        // Their own words beginning the same way are fine.
        let (got, dropped) = read("ok{hostgroup=\"a\",host=\"b\",osd=\"1\"} 1\n");
        assert_eq!(got, ["ok{host=b,hostgroup=a,osd=1} 1.0"]);
        assert_eq!(dropped, []);
    }

    #[test]
    fn a_histogram_with_a_line_that_cannot_be_read_is_left_out_whole() {
        let page = |bucket: &str| {
            format!(
                "ok 1\n# TYPE h histogram\n{bucket}\nh_bucket{{le=\"2\"}} 5\nh_bucket{{le=\"+Inf\"}} 5\nh_sum 1\nh_count 5\n"
            )
        };
        assert_eq!(read(&page("h_bucket{le=\"1\"} 5")).0.len(), 2);
        let (got, dropped) = read(&page("h_bucket{le=\"1\"} five"));
        assert_eq!(got, ["ok{} 1.0"]);
        assert_eq!(dropped, [("unreadable", 1)]);
    }

    #[test]
    fn a_summary_with_two_of_one_quantile_is_left_out() {
        let lines = "s{quantile=\"-0\"} 1\ns{quantile=\"0\"} 2\ns_sum 1\ns_count 5\n";
        let (got, dropped) = read(&format!("ok 1\n# TYPE s summary\n{lines}"));
        assert_eq!(got, ["ok{} 1.0"]);
        assert_eq!(dropped, [("value", 1)]);
    }

    #[test]
    fn a_histogram_that_does_not_add_up_is_left_out() {
        for lines in [
            // Buckets that go down.
            "h_bucket{le=\"1\"} 5\nh_bucket{le=\"2\"} 3\nh_bucket{le=\"+Inf\"} 5\nh_sum 1\nh_count 5\n",
            // Fewer in all than in a bucket.
            "h_bucket{le=\"1\"} 5\nh_bucket{le=\"+Inf\"} 3\nh_sum 1\nh_count 3\n",
            // No sum.
            "h_bucket{le=\"+Inf\"} 3\nh_count 3\n",
            // No count.
            "h_bucket{le=\"1\"} 5\nh_sum 1\n",
            // Two counts of all.
            "h_bucket{le=\"+Inf\"} 3\nh_sum 1\nh_count 4\n",
            // A sum of nothing.
            "h_bucket{le=\"+Inf\"} 0\nh_sum 5\nh_count 0\n",
            // Part of a request.
            "h_bucket{le=\"+Inf\"} 3.5\nh_sum 1\nh_count 3.5\n",
        ] {
            let (got, dropped) = read(&format!("ok 1\n# TYPE h histogram\n{lines}"));
            assert_eq!(got, ["ok{} 1.0"], "{lines}");
            assert_eq!(dropped, [("value", 1)], "{lines}");
        }
    }

    #[test]
    fn a_page_cut_short_or_with_no_metric_is_refused_whole() {
        for page in [
            "",
            "ok 1\nok2 12",
            "# TYPE a counter\n",
            "<html>\n",
            "a NaN\n",
        ] {
            let got = families(page, &mut Dropped::default());
            assert!(got.is_err(), "{page:?}: {got:?}");
        }
    }
}
