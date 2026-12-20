//! A history belongs to exactly one open connections socket. Duration uses
//! a monotonic clock. Reconnection starts with an empty baseline.
use cfw_controller::{Connection, ConnectionsSnapshot};
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

const MAX_ROWS: usize = 4096;
const MAX_SAMPLES: usize = 2048;
const MAX_GAP: Duration = Duration::from_secs(3);
#[derive(Clone, Copy, Serialize, Debug)]
struct Speed {
    up: f64,
    down: f64,
}
#[derive(Clone, Copy)]
struct Counter {
    up: u64,
    down: u64,
}
impl Counter {
    fn delta(self, older: Self, dt: f64) -> Option<Speed> {
        Some(Speed {
            up: self.up.checked_sub(older.up)? as f64 / dt,
            down: self.down.checked_sub(older.down)? as f64 / dt,
        })
    }
}
#[derive(Serialize)]
struct Point {
    age: f64,
    #[serde(flatten)]
    speed: Speed,
    start: bool,
}
#[derive(Default)]
struct Series {
    previous: Option<Counter>,
    points: VecDeque<(Instant, Speed, bool)>,
    broken: bool,
}
impl Series {
    fn sample(
        &mut self,
        now: Instant,
        elapsed: Option<Duration>,
        value: Counter,
        window: Duration,
        max: usize,
    ) -> Option<Speed> {
        while self
            .points
            .front()
            .is_some_and(|(t, _, _)| now.saturating_duration_since(*t) > window)
        {
            self.points.pop_front();
        }
        let old = self.previous.replace(value)?;
        if value.up < old.up || value.down < old.down {
            self.points.clear();
            self.broken = true;
            return None;
        }
        let Some(dt) = elapsed.filter(|d| !d.is_zero() && *d <= MAX_GAP) else {
            self.broken = true;
            return None;
        };
        let speed = value.delta(old, dt.as_secs_f64())?;
        if self.points.len() >= max {
            self.points.pop_front();
        }
        self.points
            .push_back((now, speed, self.broken || self.points.is_empty()));
        self.broken = false;
        Some(speed)
    }
    fn frame(&self, now: Instant) -> Vec<Point> {
        self.points
            .iter()
            .map(|(t, speed, start)| Point {
                age: now.saturating_duration_since(*t).as_secs_f64(),
                speed: *speed,
                start: *start,
            })
            .collect()
    }
}
#[derive(Default)]
pub(super) struct History {
    previous: Option<Instant>,
    total: Series,
    pub(super) inspected: Option<String>,
    rows: HashMap<(String, String), Series>,
}
#[derive(Serialize)]
struct Row<'a> {
    #[serde(flatten)]
    connection: &'a Connection,
    // Sort instants, not RFC 3339 strings with different UTC offsets. A
    // missing timestamp remains unknown and sorts after observed values.
    started_ms: Option<i64>,
    rate: Option<Speed>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    history: Vec<Point>,
}
#[derive(Serialize)]
pub(super) struct Frame<'a> {
    upload: u64,
    download: u64,
    count: usize,
    rate: Option<Speed>,
    history: Vec<Point>,
    connections: Vec<Row<'a>>,
}
impl History {
    pub(super) fn record<'a>(
        &mut self,
        now: Instant,
        snapshot: &'a ConnectionsSnapshot,
    ) -> Frame<'a> {
        let elapsed = self
            .previous
            .replace(now)
            .and_then(|t| now.checked_duration_since(t));
        let total = Counter {
            up: snapshot.upload,
            down: snapshot.download,
        };
        if self
            .total
            .previous
            .is_some_and(|prev| prev.up > total.up || prev.down > total.down)
        {
            self.rows.clear()
        }
        let rate = self
            .total
            .sample(now, elapsed, total, Duration::from_secs(60), MAX_SAMPLES);
        let mut previous = std::mem::take(&mut self.rows);
        self.rows.reserve(snapshot.connections.len().min(MAX_ROWS));
        let connections = snapshot
            .connections
            .iter()
            .take(MAX_ROWS)
            .map(|connection| {
                let key = (connection.id.clone(), connection.start.clone());
                let mut series = previous.remove(&key).unwrap_or_default();
                let rate = series.sample(
                    now,
                    elapsed,
                    Counter {
                        up: connection.upload,
                        down: connection.download,
                    },
                    Duration::from_secs(30),
                    64,
                );
                // Never serialize thousands of individual 30-second histories into
                // a single UI event. Only the open inspector consumes these points.
                let history = if self.inspected.as_deref() == Some(connection.id.as_str()) {
                    series.frame(now)
                } else {
                    Vec::new()
                };
                if !connection.id.is_empty() {
                    self.rows.insert(key, series);
                }
                let started_ms = time::OffsetDateTime::parse(
                    &connection.start,
                    &time::format_description::well_known::Rfc3339,
                )
                .ok()
                .and_then(|t| i64::try_from(t.unix_timestamp_nanos().div_euclid(1_000_000)).ok());
                Row {
                    connection,
                    started_ms,
                    rate,
                    history,
                }
            })
            .collect();
        Frame {
            upload: total.up,
            download: total.down,
            count: snapshot.connections.len(),
            rate,
            history: self.total.frame(now),
            connections,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn data(bytes: u64) -> ConnectionsSnapshot {
        ConnectionsSnapshot {
            upload: bytes,
            download: 2 * bytes,
            connections: vec![Connection {
                id: "a".into(),
                download: bytes,
                start: "s".into(),
                ..Connection::default()
            }],
        }
    }
    #[test]
    fn projection_omits_unselected_series_without_losing_earlier_samples() {
        let mut history = History::default();
        let now = Instant::now();
        history.record(now, &data(1));
        let sample = data(2);
        let frame = history.record(now + Duration::from_secs(1), &sample);
        let json = serde_json::to_value(frame).unwrap();
        assert!(json["connections"][0].get("history").is_none());
        assert_eq!(json["connections"][0]["rate"]["down"], 1.0);
        history.inspected = Some("a".into());
        let next = data(3);
        assert_eq!(
            history
                .record(now + Duration::from_secs(2), &next)
                .connections[0]
                .history
                .len(),
            2
        );
    }
    #[test]
    fn connection_start_preserves_offsets_and_unknown_dates() {
        let mut history = History::default();
        let mut sample = data(1);
        for (date, expected) in [
            ("1970-01-01T01:00:02.123456+01:00", Some(2123)),
            ("1970-01-01T00:00:02.123Z", Some(2123)),
            ("1969-12-31T23:59:59.999Z", Some(-1)),
            ("", None),
            ("invalid", None),
        ] {
            sample.connections[0].start = date.into();
            assert_eq!(
                history.record(Instant::now(), &sample).connections[0].started_ms,
                expected
            );
        }
    }
    #[test]
    fn baseline_gap_rollover_and_replacement() {
        let mut h = History {
            inspected: Some("a".into()),
            ..Default::default()
        };
        let t = Instant::now();
        let at = |n| t + Duration::from_secs(n);
        assert!(h.record(t, &data(1)).rate.is_none());
        assert_eq!(h.record(at(1), &data(6)).rate.unwrap().down, 10.0);
        assert!(h.record(at(6), &data(8)).rate.is_none());
        let sample = data(10);
        let f = h.record(at(7), &sample);
        assert!(f.history.last().unwrap().start);
        assert_eq!(f.connections[0].history.len(), 2);
        let mut replaced = data(12);
        replaced.connections[0].start = "new".into();
        assert!(h.record(at(8), &replaced).connections[0].rate.is_none());
        assert!(h.record(at(9), &data(3)).history.is_empty());
    }
    #[test]
    fn windows_expire_and_socket_replacement_resets() {
        let mut h = History {
            inspected: Some("a".into()),
            ..Default::default()
        };
        let t = Instant::now();
        for i in 0..100 {
            h.record(t + Duration::from_secs(i), &data(i));
        }
        let sample = data(100);
        let f = h.record(t + Duration::from_secs(100), &sample);
        assert_eq!(f.history.len(), 61);
        assert_eq!(f.connections[0].history.len(), 31);
        assert!(History::default().record(t, &sample).rate.is_none());
    }
}
