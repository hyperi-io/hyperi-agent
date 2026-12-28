// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics/service_series.rs
// Purpose:   The names, types and units of the services' metrics
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The names, types and units of the services' metrics: those of the OpenTelemetry Collector's
//! receiver for each service, with the semantic conventions' attribute keys where they have one.

use metrics::Unit;

use super::{Descriptor, Instrument};

pub const NGINX_REQUESTS: &str = "nginx.requests";
pub const NGINX_ACCEPTED: &str = "nginx.connections_accepted";
pub const NGINX_HANDLED: &str = "nginx.connections_handled";
pub const NGINX_CURRENT: &str = "nginx.connections_current";

pub const APACHE_REQUESTS: &str = "apache.request.count";
pub const APACHE_TIME: &str = "apache.request.time";
pub const APACHE_TRAFFIC: &str = "apache.traffic";
pub const APACHE_CONNECTIONS: &str = "apache.connection.active";
pub const APACHE_ASYNC: &str = "apache.connection.status";
pub const APACHE_BUSY: &str = "apache.worker.active";
pub const APACHE_IDLE: &str = "apache.worker.idle";
pub const APACHE_LIMIT: &str = "apache.worker.limit";
pub const APACHE_UPTIME: &str = "apache.uptime";

pub const IIS_CONNECTIONS: &str = "iis.connection.active";
pub const IIS_ATTEMPTS: &str = "iis.connection.attempt.count";
pub const IIS_IO: &str = "iis.network.io";
pub const IIS_REQUESTS: &str = "iis.request.count";
pub const IIS_UPTIME: &str = "iis.uptime";
pub const IIS_QUEUE: &str = "iis.request.queue.count";
pub const IIS_REJECTED: &str = "iis.request.rejected";
pub const IIS_POOL_STATE: &str = "iis.application_pool.state";

pub const SQL_USERS: &str = "sqlserver.user.connection.count";
pub const SQL_BATCHES: &str = "sqlserver.batch.request.rate";
pub const SQL_COMPILATIONS: &str = "sqlserver.batch.sql_compilation.rate";
pub const SQL_LOCK_WAITS: &str = "sqlserver.lock.wait.rate";
pub const SQL_HIT_RATIO: &str = "sqlserver.page.buffer_cache.hit_ratio";
pub const SQL_PAGE_LIFE: &str = "sqlserver.page.life_expectancy";
pub const SQL_PAGES: &str = "sqlserver.page.operation.rate";
pub const SQL_TRANSACTIONS: &str = "sqlserver.transaction.rate";
pub const SQL_LOG_USAGE: &str = "sqlserver.transaction_log.usage";

const fn service(
    name: &'static str,
    instrument: Instrument,
    unit: Option<Unit>,
    labels: &'static [&'static str],
    description: &'static str,
) -> Descriptor {
    Descriptor {
        name,
        instrument,
        unit,
        description,
        labels,
        group: "service",
    }
}

const SITE: &[&str] = &["iis.site"];
const POOL: &[&str] = &["iis.application_pool"];
const DATABASE: &[&str] = &["sqlserver.database.name"];

/// Every metric of the services the agent names itself. A scraped endpoint names its own.
pub const SERVICES: &[Descriptor] = &[
    service(
        NGINX_REQUESTS,
        Instrument::Counter,
        None,
        &[],
        "{request} Requests since nginx started",
    ),
    service(
        NGINX_ACCEPTED,
        Instrument::Counter,
        None,
        &[],
        "{connection} Client connections nginx accepted",
    ),
    service(
        NGINX_HANDLED,
        Instrument::Counter,
        None,
        &[],
        "{connection} Client connections nginx handled. Fewer than it accepted means it dropped some, as when it runs out of worker connections",
    ),
    service(
        NGINX_CURRENT,
        Instrument::UpDownCounter,
        None,
        &["state"],
        "{connection} Open client connections. The active state is the reading, writing and waiting ones together",
    ),
    service(
        APACHE_REQUESTS,
        Instrument::Counter,
        None,
        &[],
        "{request} Requests since Apache started",
    ),
    service(
        APACHE_TIME,
        Instrument::Counter,
        Some(Unit::Milliseconds),
        &[],
        "Time spent on requests since Apache started",
    ),
    service(
        APACHE_TRAFFIC,
        Instrument::Counter,
        Some(Unit::Bytes),
        &[],
        "Bytes sent since Apache started",
    ),
    service(
        APACHE_CONNECTIONS,
        Instrument::UpDownCounter,
        None,
        &[],
        "{connection} Open connections",
    ),
    service(
        APACHE_ASYNC,
        Instrument::UpDownCounter,
        None,
        &["apache.connection.state"],
        "{connection} Connections the event module handles with no worker, by state",
    ),
    service(
        APACHE_BUSY,
        Instrument::UpDownCounter,
        None,
        &[],
        "{worker} Workers serving a request",
    ),
    service(
        APACHE_IDLE,
        Instrument::UpDownCounter,
        None,
        &[],
        "{worker} Workers waiting for a request",
    ),
    service(
        APACHE_LIMIT,
        Instrument::UpDownCounter,
        None,
        &[],
        "{worker} Workers Apache may run",
    ),
    service(
        APACHE_UPTIME,
        Instrument::Counter,
        Some(Unit::Seconds),
        &[],
        "Time since Apache started",
    ),
    service(
        IIS_CONNECTIONS,
        Instrument::UpDownCounter,
        None,
        SITE,
        "{connection} Open connections",
    ),
    service(
        IIS_ATTEMPTS,
        Instrument::Counter,
        None,
        SITE,
        "{attempt} Connections tried since the web service started",
    ),
    service(
        IIS_IO,
        Instrument::Counter,
        Some(Unit::Bytes),
        &["iis.site", "network.io.direction"],
        "Bytes received and sent since the web service started",
    ),
    service(
        IIS_REQUESTS,
        Instrument::Counter,
        None,
        &["http.request.method", "iis.site"],
        "{request} Requests since the web service started",
    ),
    service(
        IIS_UPTIME,
        Instrument::Gauge,
        Some(Unit::Seconds),
        SITE,
        "Time since the site started",
    ),
    service(
        IIS_QUEUE,
        Instrument::UpDownCounter,
        None,
        POOL,
        "{request} Requests waiting for the application pool",
    ),
    service(
        IIS_REJECTED,
        Instrument::Counter,
        None,
        POOL,
        "{request} Requests turned away from the application pool's queue",
    ),
    service(
        IIS_POOL_STATE,
        Instrument::Gauge,
        None,
        POOL,
        "{state} The application pool's state: 1 uninitialised, 2 initialised, 3 running, 4 disabling, 5 disabled, 6 shutdown pending, 7 delete pending",
    ),
    service(
        SQL_USERS,
        Instrument::Gauge,
        None,
        &[],
        "{connection} Users connected",
    ),
    service(
        SQL_BATCHES,
        Instrument::Rate,
        None,
        &[],
        "{request}/s Batches received, over the interval",
    ),
    service(
        SQL_COMPILATIONS,
        Instrument::Rate,
        None,
        &[],
        "{compilation}/s SQL compilations, over the interval",
    ),
    service(
        SQL_LOCK_WAITS,
        Instrument::Rate,
        None,
        &[],
        "{request}/s Lock requests that had to wait, over the interval",
    ),
    service(
        SQL_HIT_RATIO,
        Instrument::Gauge,
        Some(Unit::Percent),
        &[],
        "Pages found in the buffer pool with no read from disk",
    ),
    service(
        SQL_PAGE_LIFE,
        Instrument::Gauge,
        Some(Unit::Seconds),
        &[],
        "How long a page stays in the buffer pool",
    ),
    service(
        SQL_PAGES,
        Instrument::Rate,
        None,
        &["type"],
        "{operation}/s Pages read from disk and written to it, over the interval",
    ),
    service(
        SQL_TRANSACTIONS,
        Instrument::Rate,
        None,
        DATABASE,
        "{transaction}/s Transactions started, over the interval",
    ),
    service(
        SQL_LOG_USAGE,
        Instrument::Gauge,
        Some(Unit::Percent),
        DATABASE,
        "Share of the transaction log in use",
    ),
];
