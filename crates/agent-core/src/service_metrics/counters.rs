// Project:   hyperi-agent
// File:      crates/agent-core/src/service_metrics/counters.rs
// Purpose:   The Windows performance counters each service's metrics come from
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Windows performance counters each service's metrics come from.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{Dropped, TOO_MANY};
use crate::metrics::request::{Attribute, Number, Points};
use crate::metrics::series::Series;
use crate::metrics::service_series as name;

/// The most pools or databases of a service.
const MOST_INSTANCES: usize = 200;

/// The most sites, whose 12 counters each leave room for the pools' among a service's points.
const MOST_SITES: usize = 100;

/// A service whose figures are performance counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Counted {
    /// IIS.
    Iis,
    /// One SQL Server instance, by name.
    SqlServer(String),
}

/// One instance's value, as the service keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterValue {
    /// The site, pool or database. Empty for an object with one instance.
    pub instance: String,
    /// The total or level.
    pub value: i64,
    /// What a share is of. 0 where the counter has none, or Windows didn't find it.
    pub base: i64,
}

/// Which instances of its object a counter is taken for.
#[derive(Clone, Copy)]
enum Of {
    /// The one there is.
    One,
    /// The one called `_Total`.
    Total,
    /// Each by name, under this attribute, without `_Total` which counts them all again.
    Each(&'static str),
}

struct Counter {
    object: &'static str,
    of: Of,
    called: &'static str,
    /// Whether it's a percentage of its base.
    share: bool,
    metric: &'static str,
    attribute: Option<(&'static str, &'static str)>,
}

impl Counter {
    /// What to send for `taken`. SQL Server's hit ratio can come with no base, which Performance
    /// Monitor shows as 0, so a share with none isn't sent.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a share of two counts needs no more than an f64 has"
    )]
    fn number(&self, taken: &CounterValue) -> Option<Number> {
        if self.share {
            let share = 100.0 * taken.value as f64 / taken.base as f64;
            (taken.value >= 0 && taken.base > 0).then_some(Number::Fraction(share))
        } else {
            u64::try_from(taken.value).ok().map(Number::Whole)
        }
    }
}

const fn kept(
    object: &'static str,
    of: Of,
    called: &'static str,
    metric: &'static str,
    attribute: Option<(&'static str, &'static str)>,
) -> Counter {
    Counter {
        object,
        of,
        called,
        share: false,
        metric,
        attribute,
    }
}

const SITES: Of = Of::Each("iis.site");
const POOLS: Of = Of::Each("iis.application_pool");
const DATABASES: Of = Of::Each("sqlserver.database.name");

const fn site(counter: &'static str, metric: &'static str) -> Counter {
    kept("Web Service", SITES, counter, metric, None)
}

const fn moved(counter: &'static str, way: &'static str) -> Counter {
    let way = Some(("network.io.direction", way));
    kept("Web Service", SITES, counter, name::IIS_IO, way)
}

const fn asked(counter: &'static str, method: &'static str) -> Counter {
    let method = Some(("http.request.method", method));
    kept("Web Service", SITES, counter, name::IIS_REQUESTS, method)
}

/// One instance a queue, of which any program that listens through HTTP.sys can have its own.
const QUEUES: &str = "HTTP Service Request Queues";

/// One instance an application pool.
const POOL_STATES: &str = "APP_POOL_WAS";

const IIS: &[Counter] = &[
    site("Current Connections", name::IIS_CONNECTIONS),
    site(
        "Total Connection Attempts (all instances)",
        name::IIS_ATTEMPTS,
    ),
    moved("Total Bytes Received", "receive"),
    moved("Total Bytes Sent", "transmit"),
    asked("Total Delete Requests", "DELETE"),
    asked("Total Get Requests", "GET"),
    asked("Total Head Requests", "HEAD"),
    asked("Total Options Requests", "OPTIONS"),
    asked("Total Post Requests", "POST"),
    asked("Total Put Requests", "PUT"),
    asked("Total Trace Requests", "TRACE"),
    site("Service Uptime", name::IIS_UPTIME),
    kept(QUEUES, POOLS, "CurrentQueueSize", name::IIS_QUEUE, None),
    kept(QUEUES, POOLS, "RejectedRequests", name::IIS_REJECTED, None),
    kept(
        POOL_STATES,
        POOLS,
        "Current Application Pool State",
        name::IIS_POOL_STATE,
        None,
    ),
];

const SQL_SERVER: &[Counter] = &[
    kept(
        "General Statistics",
        Of::One,
        "User Connections",
        name::SQL_USERS,
        None,
    ),
    kept(
        "SQL Statistics",
        Of::One,
        "Batch Requests/sec",
        name::SQL_BATCHES,
        None,
    ),
    kept(
        "SQL Statistics",
        Of::One,
        "SQL Compilations/sec",
        name::SQL_COMPILATIONS,
        None,
    ),
    kept(
        "Locks",
        Of::Total,
        "Lock Waits/sec",
        name::SQL_LOCK_WAITS,
        None,
    ),
    Counter {
        object: "Buffer Manager",
        of: Of::One,
        called: "Buffer cache hit ratio",
        share: true,
        metric: name::SQL_HIT_RATIO,
        attribute: None,
    },
    kept(
        "Buffer Manager",
        Of::One,
        "Page life expectancy",
        name::SQL_PAGE_LIFE,
        None,
    ),
    kept(
        "Buffer Manager",
        Of::One,
        "Page reads/sec",
        name::SQL_PAGES,
        Some(("type", "read")),
    ),
    kept(
        "Buffer Manager",
        Of::One,
        "Page writes/sec",
        name::SQL_PAGES,
        Some(("type", "write")),
    ),
    kept(
        "Databases",
        DATABASES,
        "Transactions/sec",
        name::SQL_TRANSACTIONS,
        None,
    ),
    kept(
        "Databases",
        DATABASES,
        "Percent Log Used",
        name::SQL_LOG_USAGE,
        None,
    ),
];

impl Counted {
    const fn counters(&self) -> &'static [Counter] {
        match self {
            Self::Iis => IIS,
            Self::SqlServer(_) => SQL_SERVER,
        }
    }

    /// What comes before an object's name. The default SQL Server instance has a name of its own
    /// there, and any other goes by its service's.
    fn prefix(&self) -> String {
        match self {
            Self::Iis => String::new(),
            Self::SqlServer(name) if name.eq_ignore_ascii_case("MSSQLSERVER") => {
                "SQLServer:".into()
            }
            Self::SqlServer(name) => format!("MSSQL${name}:"),
        }
    }

    /// The counters to read, in the order [`Self::points`] takes their values. Each goes by its
    /// English names, over every instance its object has.
    #[must_use]
    pub fn paths(&self) -> Vec<String> {
        let prefix = self.prefix();
        let path = |c: &Counter| {
            let instance = match c.of {
                Of::One => "",
                Of::Total => "(_Total)",
                Of::Each(_) => "(*)",
            };
            format!(r"\{prefix}{}{instance}\{}", c.object, c.called)
        };
        self.counters().iter().map(path).collect()
    }

    /// The values each path gave as points. A counter this Windows or this service doesn't have
    /// gives none. What is past the most instances is counted in `dropped`.
    pub(super) fn points(&self, values: Vec<Vec<CounterValue>>, dropped: &mut Dropped) -> Points {
        let mut all = Series::default();
        let states = (self.counters().iter().zip(&values)).filter(|(c, _)| c.object == POOL_STATES);
        let pools: BTreeSet<String> = states
            .flat_map(|(_, values)| values.iter().map(|value| value.instance.clone()))
            .collect();
        let is_its_own = |counter: &Counter, value: &CounterValue| match counter.of {
            Of::Each(_) if value.instance == "_Total" => false,
            _ => counter.object != QUEUES || pools.contains(&value.instance),
        };
        // One set of names for every counter that has them, so none has half of its figures.
        let mut kept: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for (counter, values) in self.counters().iter().zip(&values) {
            if let Of::Each(key) = counter.of {
                let own = values.iter().filter(|value| is_its_own(counter, value));
                let names = kept.entry(key).or_default();
                names.extend(own.map(|value| value.instance.clone()));
            }
        }
        for (key, names) in &mut kept {
            let is_site = matches!(SITES, Of::Each(site) if site == *key);
            let most = if is_site { MOST_SITES } else { MOST_INSTANCES };
            *names = std::mem::take(names).into_iter().take(most).collect();
        }
        for (counter, mut values) in self.counters().iter().zip(values) {
            values.retain(|value| is_its_own(counter, value));
            values.sort_by(|a, b| a.instance.cmp(&b.instance));
            if let Of::Each(key) = counter.of {
                let had = values.len();
                values.retain(|value| kept[key].contains(&value.instance));
                if had > values.len() {
                    dropped.add_many(TOO_MANY, had - values.len());
                }
            }
            for taken in values {
                let value = counter.number(&taken);
                let mut attributes: Vec<(&str, Attribute)> = Vec::new();
                if let Of::Each(key) = counter.of {
                    attributes.push((key, Attribute::Text(taken.instance)));
                }
                if let Some((key, value)) = counter.attribute {
                    attributes.push((key, value.into()));
                }
                attributes.sort_by_key(|(key, _)| *key);
                if let Some(value) = value {
                    all.push(counter.metric, attributes, value);
                }
            }
        }
        all.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_metrics::tests::lines;

    #[test]
    fn an_instance_goes_by_its_own_objects() {
        let first = |of: Counted| of.paths().swap_remove(0);
        assert_eq!(first(Counted::Iis), r"\Web Service(*)\Current Connections");
        for (instance, want) in [
            (
                "MSSQLSERVER",
                r"\SQLServer:General Statistics\User Connections",
            ),
            ("PROD", r"\MSSQL$PROD:General Statistics\User Connections"),
        ] {
            assert_eq!(first(Counted::SqlServer(instance.into())), want);
        }
        let paths = Counted::SqlServer("PROD".into()).paths();
        assert!(
            paths
                .iter()
                .any(|p| p == r"\MSSQL$PROD:Locks(_Total)\Lock Waits/sec")
        );
    }

    #[test]
    fn a_share_is_a_percentage_of_its_base_and_without_one_is_not_sent() {
        let sql = Counted::SqlServer("PROD".into());
        let at = (SQL_SERVER.iter()).position(|c| c.share).unwrap();
        for (value, base, want) in [
            (44, 44, Some("100.0")),
            (30, 40, Some("75.0")),
            (0, 40, Some("0.0")),
            (107, 0, None),
            (-1, 40, None),
        ] {
            let mut values = vec![Vec::new(); SQL_SERVER.len()];
            values[at] = vec![CounterValue {
                instance: String::new(),
                value,
                base,
            }];
            let sent = lines(&sql.points(values, &mut Dropped::default()));
            let want = want.map(|n| format!("sqlserver.page.buffer_cache.hit_ratio{{}} {n}"));
            assert_eq!(sent, Vec::from_iter(want), "{value} of {base}");
        }
    }

    #[test]
    fn a_site_is_a_series_and_the_total_of_them_is_not() {
        let value = |instance: &str, n| CounterValue {
            instance: instance.into(),
            value: n,
            base: 0,
        };
        let mut values = vec![Vec::new(); IIS.len()];
        values[0] = vec![value("_Total", 9), value("shop", 4), value("blog", 5)];
        values[2] = vec![value("shop", 100)];
        values[5] = vec![value("shop", 7), value("broken", -1)];
        // Another program's queue is no application pool.
        values[12] = vec![value("web", 1), value("another program", 2)];
        values[14] = vec![value("web", 3)];
        let mut dropped = Dropped::default();
        assert_eq!(
            lines(&Counted::Iis.points(values, &mut dropped)),
            [
                "iis.connection.active{iis.site=blog} 5",
                "iis.connection.active{iis.site=shop} 4",
                "iis.network.io{iis.site=shop,network.io.direction=receive} 100",
                "iis.request.count{http.request.method=GET,iis.site=shop} 7",
                "iis.request.queue.count{iis.application_pool=web} 1",
                "iis.application_pool.state{iis.application_pool=web} 3",
            ]
        );
        assert_eq!(dropped, Dropped::default());
        let mut values = vec![Vec::new(); IIS.len()];
        let site = |n: usize| value(&format!("site{n:03}"), 1);
        values[0] = (0..MOST_SITES + 3).map(site).collect();
        // The same sites for each counter, though this one lacks the first.
        values[5] = (1..MOST_SITES + 3).map(site).collect();
        let points = Counted::Iis.points(values, &mut dropped);
        let sizes: Vec<usize> = points.iter().map(|family| family.points.len()).collect();
        assert_eq!(sizes, [MOST_SITES, MOST_SITES - 1]);
        assert_eq!(dropped.0[TOO_MANY], 6);
    }

    #[test]
    fn a_service_with_the_most_of_each_fits_in_its_points() {
        for counted in [Counted::Iis, Counted::SqlServer("MSSQLSERVER".into())] {
            let one = |of: &Counter| match of.of {
                Of::Each(_) => (0..MOST_INSTANCES * 2)
                    .map(|n| CounterValue {
                        instance: format!("i{n:03}"),
                        value: 1,
                        base: 1,
                    })
                    .collect(),
                Of::One | Of::Total => vec![CounterValue {
                    instance: String::new(),
                    value: 1,
                    base: 1,
                }],
            };
            let values = counted.counters().iter().map(one).collect();
            let points = counted.points(values, &mut Dropped::default());
            let all: usize = points.iter().map(|family| family.points.len()).sum();
            assert!(
                all <= crate::service_metrics::MOST_POINTS,
                "{counted:?}: {all}"
            );
        }
    }

    #[test]
    fn every_counter_has_a_metric_with_its_attributes() {
        for counted in [Counted::Iis, Counted::SqlServer("MSSQLSERVER".into())] {
            let value = CounterValue {
                instance: "one".into(),
                value: 1,
                base: 1,
            };
            let values = vec![vec![value]; counted.counters().len()];
            let points = counted.points(values, &mut Dropped::default());
            let sent: usize = points.iter().map(|family| family.points.len()).sum();
            assert_eq!(sent, counted.counters().len());
        }
    }
}
