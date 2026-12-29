// Project:   hyperi-agent
// File:      crates/agent-core/src/service_metrics/status.rs
// Purpose:   Reads nginx's and Apache's status pages
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads nginx's `stub_status` page and Apache's `server-status?auto` page.

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use crate::metrics::request::{Number, Points};
use crate::metrics::series::Series;
use crate::metrics::service_series as name;

/// A count, up to the most OTLP's signed whole numbers hold.
fn whole(text: &str) -> Option<u64> {
    let count: i64 = text.trim().parse().ok()?;
    u64::try_from(count).ok()
}

/// The figures of nginx's page. None when it isn't one, or stops inside a line.
pub(super) fn nginx(page: &str) -> Option<Points> {
    if !page.ends_with('\n') {
        return None;
    }
    let mut lines = page.lines().map(str::trim);
    let active = lines.next()?.strip_prefix("Active connections:")?;
    let heading = lines.next()?;
    if !heading.starts_with("server accepts handled requests") {
        return None;
    }
    // A module can add its own figure to the end of the line.
    let mut totals = lines.next()?.split_whitespace().map(whole);
    let states: Vec<&str> = lines.next()?.split_whitespace().collect();
    let state = |label: &str| {
        let at = states.iter().position(|word| *word == label)?;
        whole(states.get(at + 1)?)
    };

    let mut all = Series::default();
    for metric in [
        name::NGINX_ACCEPTED,
        name::NGINX_HANDLED,
        name::NGINX_REQUESTS,
    ] {
        all.whole(metric, Vec::new(), totals.next()??);
    }
    for (label, count) in [
        ("active", whole(active)?),
        ("reading", state("Reading:")?),
        ("writing", state("Writing:")?),
        ("waiting", state("Waiting:")?),
    ] {
        all.whole(name::NGINX_CURRENT, vec![("state", label.into())], count);
    }
    Some(all.0)
}

/// The figures of Apache's page, read `now`. None when it isn't one, or stops inside a line.
///
/// With `ExtendedStatus Off` there are no totals, and only the event module counts connections.
pub(super) fn apache(page: &str, now: SystemTime) -> Option<Points> {
    if !page.ends_with('\n') {
        return None;
    }
    let fields: HashMap<&str, &str> = page
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(key, value)| (key.trim(), value.trim()))
        .collect();
    let whole = |key: &str| whole(fields.get(key)?);
    let busy = whole("BusyWorkers")?;

    let up = whole("ServerUptimeSeconds").map(Duration::from_secs);
    // A start before 1970 can't be sent, and no server has one.
    let from =
        (up.and_then(|up| now.checked_sub(up))).filter(|&from| from > SystemTime::UNIX_EPOCH);
    let mut all = Series::default();
    let totals = [
        (name::APACHE_REQUESTS, whole("Total Accesses")),
        (name::APACHE_TIME, whole("Total Duration")),
        (
            name::APACHE_TRAFFIC,
            whole("Total kBytes")
                .and_then(|kib| kib.checked_mul(1024))
                .filter(|&bytes| i64::try_from(bytes).is_ok()),
        ),
    ];
    for (metric, total) in totals {
        if let Some(total) = total {
            all.push_from(metric, Vec::new(), Number::Whole(total), from);
        }
    }
    if let Some(up) = up {
        all.push_from(name::APACHE_UPTIME, Vec::new(), up.into(), from);
    }
    let slots = fields
        .get("Scoreboard")
        .and_then(|board| u64::try_from(board.len()).ok())
        .filter(|&slots| slots > 0);
    for (metric, count) in [
        (name::APACHE_BUSY, Some(busy)),
        (name::APACHE_IDLE, whole("IdleWorkers")),
        (name::APACHE_LIMIT, slots),
        (name::APACHE_CONNECTIONS, whole("ConnsTotal")),
    ] {
        if let Some(count) = count {
            all.whole(metric, Vec::new(), count);
        }
    }
    for (state, key) in [
        ("writing", "ConnsAsyncWriting"),
        ("keepalive", "ConnsAsyncKeepAlive"),
        ("closing", "ConnsAsyncClosing"),
    ] {
        if let Some(count) = whole(key) {
            let state = vec![("apache.connection.state", state.into())];
            all.whole(name::APACHE_ASYNC, state, count);
        }
    }
    Some(all.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_metrics::tests::lines;

    #[test]
    fn nginx_gives_its_totals_and_each_state() {
        let page = "Active connections: 291 \nserver accepts handled requests\n 16630948 16630940 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n";
        assert_eq!(
            lines(&nginx(page).unwrap()),
            [
                "nginx.connections_accepted{} 16630948",
                "nginx.connections_handled{} 16630940",
                "nginx.requests{} 31070465",
                "nginx.connections_current{state=active} 291",
                "nginx.connections_current{state=reading} 6",
                "nginx.connections_current{state=writing} 179",
                "nginx.connections_current{state=waiting} 106",
            ]
        );
        for bad in [
            "",
            "<html>404</html>",
            "Active connections: 2\nserver accepts handled requests\n 1 2\nReading: 0 Writing: 1 Waiting: 0\n",
            "Active connections: -1\nserver accepts handled requests\n 1 2 3\nReading: 0 Writing: 1 Waiting: 0\n",
            "Active connections: 1\nserver accepts handled requests\n 1 2 3\nReading: 0 Writing:\n",
            "Active connections: 1\nserver accepts handled requests\n 1 2 9223372036854775808\nReading: 0 Writing: 1 Waiting: 0\n",
            "Active connections: 1\nserver accepts handled requests\n 1 2 3\nReading: 0 Writing: 1 Waiting: 1",
        ] {
            assert_eq!(nginx(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn apache_gives_what_its_page_has_and_when_it_started() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let page = "localhost\nServerVersion: Apache/2.4.68 (Debian)\nServerUptimeSeconds: 60\nTotal Accesses: 7\nTotal kBytes: 2\nTotal Duration: 15\nReqPerSec: .1\nBusyWorkers: 1\nIdleWorkers: 49\nConnsTotal: 3\nConnsAsyncWriting: 0\nConnsAsyncKeepAlive: 2\nConnsAsyncClosing: 1\nScoreboard: W_________....\n";
        let points = apache(page, now).unwrap();
        assert_eq!(
            lines(&points),
            [
                "apache.request.count{} 7",
                "apache.request.time{} 15",
                "apache.traffic{} 2048",
                "apache.uptime{} 60.0",
                "apache.worker.active{} 1",
                "apache.worker.idle{} 49",
                "apache.worker.limit{} 14",
                "apache.connection.active{} 3",
                "apache.connection.status{apache.connection.state=writing} 0",
                "apache.connection.status{apache.connection.state=keepalive} 2",
                "apache.connection.status{apache.connection.state=closing} 1",
            ]
        );
        let from = SystemTime::UNIX_EPOCH + Duration::from_secs(940);
        assert_eq!(points[0].points[0].from, Some(from));

        let short = apache("BusyWorkers: 1\nIdleWorkers: 2\n", now).unwrap();
        assert_eq!(
            lines(&short),
            ["apache.worker.active{} 1", "apache.worker.idle{} 2"]
        );
        assert_eq!(apache("<html>Apache Server Status</html>\n", now), None);
        assert_eq!(apache("BusyWorkers: 1\nIdleWorkers: 2", now), None);

        // An uptime from before 1970 costs the start alone.
        let old = "BusyWorkers: 1\nServerUptimeSeconds: 4000000000\nTotal Accesses: 18446744073709551615\nTotal kBytes: 9007199254740992\n";
        let points = apache(old, now).unwrap();
        assert_eq!(
            lines(&points),
            ["apache.uptime{} 4000000000.0", "apache.worker.active{} 1"]
        );
        assert_eq!(points[0].points[0].from, None);
    }
}
