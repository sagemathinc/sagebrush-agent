//! Retention's pure rules (#1082 PR ii): the forgotten list, the policy's choice over HEAD's history, the plan's
//! reasons, and the age rules for deleting. No I/O here: `prune.rs` reads the volume and applies the plan, and the
//! readers in `main.rs` honour the list.
//!
//! - **The forgotten list** (`vols/<name>/forgotten.json`, moved by compare-and-swap like HEAD): the snapshot ids
//!   forget, prune and squash removed from history, each with the date its file may be deleted after, plus the kept
//!   part of HEAD's history as forget last recorded it (`chain`), so history stays walkable once the forgotten
//!   snapshots between kept ones are deleted. Every reader honours it. A list that can't be read is an error, never
//!   "nothing forgotten". It is in `vols/`, which a VM can write: readers honour every entry, but only an entry with
//!   the hub's MAC (or one this run decided) drives a drop before the VM-driven age (below).
//! - **The policy** counts only HEAD's history (never an orphan from a failed push or a push that lost the race),
//!   with hourly, daily, weekly and monthly buckets in UTC.
//! - **Deleting by age:** an object no kept snapshot needs goes only once older than max(grace, lock age + 48 h), by
//!   the server's clock; a missing LastModified counts as too new.
//! - **What a VM can write never drives an early drop.** A VM can move HEAD (by CAS) and rewrite the forgotten list.
//!   So a snapshot dropped only because HEAD no longer reaches it (an orphan), or only because the list names it
//!   without the hub's MAC, goes only once its file is older than max(7 days, grace, lock age + 48 h).

use anyhow::{anyhow, bail, Result};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The forgotten list's object, under the volume's prefix.
pub(crate) const FORGOTTEN_FILE: &str = "forgotten.json";
const FORGOTTEN_VERSION: u32 = 1;

/// The least age, on every layout, of a snapshot dropped only on what a VM can write (an orphan, an unsigned
/// tombstone).
pub(crate) const VM_DRIVEN_MIN: i64 = 7 * 86400;
/// The margin added to the lock age before an unreferenced pack or index file may go: a push that crashed just
/// before the lock boundary may resume later and reuse what it uploaded.
pub(crate) const MARGIN: i64 = 48 * 3600;
/// The default grace for objects no kept snapshot references (a push may be in flight): `--grace`'s default, the
/// shortest grace a run may use unless no writer can be mid-push (--no-push-in-flight), and the age past which a push
/// no longer publishes (less a margin, #1184).
pub(crate) const GRACE_DEFAULT: i64 = 48 * 3600;
/// A `bases/` registration older than this (by its LastModified, the server's clock) keeps nothing: every push
/// refreshes its folder's registration (#1051), so this only drops folders gone quiet, and bounds what a hostile VM
/// can pin by registering old snapshots.
pub(crate) const BASES_MAX_AGE: i64 = 30 * 86400;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Forgotten {
    pub v: u32,
    #[serde(default)]
    pub forgotten: Vec<Tombstone>,
    /// The kept part of HEAD's history at the last forget, newest first, each with its depth (its generation along
    /// parents), so the walk and repair-head's ranking survive the deletion of the snapshots between kept ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<ChainEntry>,
    /// A squash ran without pruning: the next prune repacks every pack holding a dropped blob (max-unused 0).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub purge: bool,
}

impl Default for Forgotten {
    fn default() -> Self {
        Forgotten { v: FORGOTTEN_VERSION, forgotten: vec![], chain: vec![], purge: false }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tombstone {
    pub id: String,
    /// When its file may be deleted (RFC 3339, UTC): at once on the plain layout, after the lock age on a locked one.
    pub after: String,
    /// The hub's MAC of the entry (with its own key, which no VM holds): a tombstone without a valid one is
    /// honoured by readers, but drives no early drop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Written only by a scheduled retention forget, on its own new tombstones, in the same write: the run's start and
    /// the hub's MAC over (volume, id, after, start), domain-separated from the tombstone's. If that forget stops
    /// before its rescue step, the next run may rescue such a snapshot (named, verified) within a bounded time; every
    /// completed run clears it. Absent, unsigned, invalid, future-dated or too old: not pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub start: String,
    pub mac: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainEntry {
    pub id: String,
    pub depth: u64,
    /// Its parent was removed from history: the walk never follows it (a reader's local cache may still hold the
    /// parent's file after it was deleted), and goes on at the next entry.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gap: bool,
}

pub(crate) fn is_snapshot_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Forgotten {
    /// The list as stored. Anything malformed is an error (never "nothing forgotten"): bytes that aren't the list's
    /// JSON, another version, an id that isn't a snapshot id, a date that doesn't parse.
    pub fn parse(b: &[u8]) -> Result<Forgotten> {
        if b.iter().all(u8::is_ascii_whitespace) {
            bail!("the forgotten list is empty (not even {{}}): malformed");
        }
        let f: Forgotten = serde_json::from_slice(b).map_err(|e| anyhow!("the forgotten list is malformed: {e}"))?;
        if f.v != FORGOTTEN_VERSION {
            bail!("the forgotten list has version {}; this CLI reads version {FORGOTTEN_VERSION}", f.v);
        }
        for t in &f.forgotten {
            if !is_snapshot_id(&t.id) {
                bail!("the forgotten list names something that isn't a snapshot id");
            }
            t.after.parse::<Timestamp>().map_err(|_| anyhow!("the forgotten list has a date that doesn't parse"))?;
        }
        if f.chain.iter().any(|c| !is_snapshot_id(&c.id)) {
            bail!("the forgotten list's history names something that isn't a snapshot id");
        }
        Ok(f)
    }
    pub fn ids(&self) -> BTreeSet<String> {
        self.forgotten.iter().map(|t| t.id.clone()).collect()
    }
    pub fn contains(&self, id: &str) -> bool {
        self.forgotten.iter().any(|t| t.id == id)
    }
    /// The depths the last forget recorded.
    pub fn depths(&self) -> BTreeMap<String, u64> {
        self.chain.iter().map(|c| (c.id.clone(), c.depth)).collect()
    }
}

/// The next snapshot of HEAD's visible history after `cur` (whose parent is `parent`), and whether history between
/// the two was removed. The walk follows parents while they exist and aren't forgotten. At a gap (a forgotten or
/// missing parent), it goes on at the next older snapshot of the history forget recorded, when `cur` is in it (the
/// policy's keeps beyond the gap), else it stops there.
pub(crate) fn next_in_history(cur: &str, parent: Option<&str>, forgotten: &BTreeSet<String>, recorded: &[ChainEntry],
                              exists: &mut dyn FnMut(&str) -> Result<bool>) -> Result<(Option<String>, bool)> {
    let Some(p) = parent else { return Ok((None, false)) };
    let at = recorded.iter().position(|c| c.id == cur);
    if !at.is_some_and(|i| recorded[i].gap) && !forgotten.contains(p) && exists(p)? {
        return Ok((Some(p.to_string()), false));
    }
    if let Some(i) = at {
        for c in &recorded[i + 1..] {
            if !forgotten.contains(&c.id) && exists(&c.id)? {
                return Ok((Some(c.id.clone()), true));
            }
        }
    }
    Ok((None, true))
}

/// A retention policy: how many of HEAD's history to keep, the newest, and the newest of each hour, day, week and
/// month (UTC).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Policy {
    pub last: u32,
    pub hourly: u32,
    pub daily: u32,
    pub weekly: u32,
    pub monthly: u32,
}

impl Policy {
    /// The default presets (#1082): `home` for a /home saved every 15 minutes, `ckpt` for checkpoints, `base` for a base
    /// image (its `bases/` registrations are kept as for every policy).
    ///
    /// `home` keeps the last 3 complete saves, HEAD among them, and nothing by hour, day, week or month (William, Dec
    /// 18 2026: the cloud drive is a drive, not a backup): an interrupted save always leaves a restorable one. Not a
    /// backup: it doesn't protect against deleted files, a compromised VM, a leaked credential or losing the bucket.
    /// (A failed push never takes one of the 3; HEAD is always kept, and counts only if it is complete.)
    pub fn preset(name: &str) -> Option<Policy> {
        Some(match name {
            "home" => Policy { last: 3, ..Default::default() },
            "ckpt" => Policy { last: 3, daily: 2, ..Default::default() },
            "base" => Policy { last: 3, ..Default::default() },
            _ => return None,
        })
    }
    pub fn is_empty(&self) -> bool {
        *self == Policy::default()
    }
}

/// The bucket of `t` for a rule, in UTC (so a DST change neither merges nor splits one).
fn bucket(rule: &str, t: Timestamp) -> String {
    let z = t.to_zoned(jiff::tz::TimeZone::UTC);
    match rule {
        "hourly" => z.strftime("%Y-%m-%dT%H").to_string(),
        "daily" => z.strftime("%Y-%m-%d").to_string(),
        "weekly" => {
            let w = z.date().iso_week_date();
            format!("{}-W{:02}", w.year(), w.week())
        }
        _ => z.strftime("%Y-%m").to_string(),
    }
}

/// The snapshots `p` keeps among `history` (HEAD's history, newest first: position, not clock, says which is newer),
/// each with the rules that keep it. Each rule keeps the newest snapshot of each of its newest buckets.
pub(crate) fn select(history: &[(String, Timestamp)], p: &Policy) -> BTreeMap<String, Vec<&'static str>> {
    let mut kept: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    for (id, _) in history.iter().take(p.last as usize) {
        kept.entry(id.clone()).or_default().push("policy last");
    }
    for (rule, n, reason) in [("hourly", p.hourly, "policy hourly"), ("daily", p.daily, "policy daily"),
                              ("weekly", p.weekly, "policy weekly"), ("monthly", p.monthly, "policy monthly")] {
        let mut seen = BTreeSet::new();
        for (id, t) in history {
            if seen.len() >= n as usize {
                break;
            }
            if seen.insert(bucket(rule, *t)) {
                kept.entry(id.clone()).or_default().push(reason);
            }
        }
    }
    kept
}

/// One snapshot of the volume, as the plan sees it.
#[derive(Clone, Debug)]
pub(crate) struct Snap {
    pub time: Timestamp,
    /// A push that failed (its summary counts errors): never kept.
    pub failed: bool,
    /// Its file's LastModified (the server's clock).
    pub modified: Option<Timestamp>,
}

/// What the plan keeps of HEAD's history.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Keep {
    /// forget: the policy's choice.
    Policy(Policy),
    /// prune: all of it (only what is already forgotten, and orphans past the grace, go).
    History,
    /// squash: HEAD alone.
    Squash,
}

pub(crate) struct PlanIn<'a> {
    pub head: &'a str,
    /// HEAD's visible history, newest first, HEAD first.
    pub history: &'a [String],
    pub snaps: &'a BTreeMap<String, Snap>,
    pub forgotten: &'a BTreeSet<String>,
    pub bases: &'a BTreeSet<String>,
    pub trash: &'a BTreeSet<String>,
    pub keep: Keep,
    pub now: Timestamp,
    /// The forgotten list's entries without a valid hub MAC.
    pub unsigned: &'a BTreeSet<String>,
    /// Seconds a snapshot dropped only on VM-writable state (an orphan, an unsigned tombstone) must be older than
    /// (see [`Ages::vm_driven`]).
    pub vm_age: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Decision {
    pub id: String,
    pub keep: bool,
    /// Why: the keep reasons when kept, else why it goes.
    pub reasons: Vec<&'static str>,
    /// It was on the forgotten list before this run.
    pub was_forgotten: bool,
}

/// The plan for every snapshot of the volume (any written after the listing is not in it, and stays).
pub(crate) fn plan(p: &PlanIn) -> Vec<Decision> {
    let in_history: BTreeSet<&String> = p.history.iter().collect();
    let selected = match p.keep {
        Keep::Policy(pol) => {
            let h: Vec<(String, Timestamp)> = p.history.iter()
                .filter(|id| p.snaps.get(*id).is_some_and(|s| !s.failed))
                .map(|id| (id.clone(), p.snaps[id].time)).collect();
            select(&h, &pol)
        }
        _ => BTreeMap::new(),
    };
    let mut out = vec![];
    for (id, s) in p.snaps {
        let was_forgotten = p.forgotten.contains(id);
        let mut keep: Vec<&'static str> = vec![];
        let mut drop: Vec<&'static str> = vec![];
        if id == p.head {
            keep.push("HEAD");
        } else if s.failed {
            drop.push("failed push");
        } else {
            if in_history.contains(id) {
                match p.keep {
                    Keep::Policy(_) => match selected.get(id) {
                        Some(r) => keep.extend(r),
                        None => drop.push("policy"),
                    },
                    Keep::History => keep.push("history"),
                    Keep::Squash => drop.push("squash"),
                }
            } else {
                // (not reached from HEAD, or named by the list without the hub's MAC: both are what a VM can write,
                //  so they drop it only once its file is older than the VM-driven age)
                let young = s.modified.is_none_or(|m| p.now.as_second() - m.as_second() <= p.vm_age);
                match (was_forgotten, p.unsigned.contains(id), young) {
                    (true, false, _) => drop.push("forgotten earlier"),
                    (true, true, true) => keep.push("unsigned tombstone"),
                    (true, true, false) => drop.push("forgotten earlier"),
                    (false, _, true) => keep.push("grace"),
                    (false, _, false) => drop.push("orphan"),
                }
            }
            // (bases/ only adds keeps; the Trash's versions are kept, except by squash, which reports them lost)
            if p.bases.contains(id) {
                keep.push("base");
            }
            if p.trash.contains(id) && p.keep != Keep::Squash {
                keep.push("trash");
            }
        }
        let k = !keep.is_empty();
        out.push(Decision { id: id.clone(), keep: k, reasons: if k { keep } else { drop }, was_forgotten });
    }
    out
}

/// When an object may be deleted.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ages {
    pub grace: i64,
    /// The bucket's lock age for this volume (0: the plain layout).
    pub lock_age: i64,
    /// The hub lifted the volume's lock (a fresh-2FA "delete now"): no wait for the lock age.
    pub immediate: bool,
    /// The hub states the VM is stopped and no VM credential is live: no grace for pushes in flight either.
    pub no_push_in_flight: bool,
}

impl Ages {
    /// Seconds an object no kept snapshot references must be older than: max(grace, lock age + margin); with
    /// --immediate, the grace alone; with --no-push-in-flight too, none.
    pub fn threshold(&self) -> i64 {
        match (self.immediate, self.no_push_in_flight) {
            (true, true) => 0,
            (true, false) => self.grace,
            _ => self.grace.max(self.lock_age + MARGIN),
        }
    }
    /// An unreferenced pack or index file may go: its LastModified (none counts as too new) older than the threshold.
    pub fn may_delete(&self, modified: Option<Timestamp>, now: Timestamp) -> bool {
        let Some(m) = modified else { return false };
        let age = now.as_second() - m.as_second();
        let t = self.threshold();
        age > t || (t == 0 && age >= 0)
    }
    /// A forgotten snapshot's file may go: at once on the plain layout or with --immediate, else once past the lock
    /// age (a missing LastModified: not yet).
    pub fn snapshot_file_deletable(&self, modified: Option<Timestamp>, now: Timestamp) -> bool {
        if self.immediate || self.lock_age == 0 {
            return true;
        }
        modified.is_some_and(|m| now.as_second() - m.as_second() >= self.lock_age)
    }
    /// Seconds a snapshot dropped only on what a VM can write (an orphan, an unsigned tombstone) must be older
    /// than: max(7 days, grace, lock age + margin), even with --immediate (the hub's lift is for what it decided).
    pub fn vm_driven(&self) -> i64 {
        VM_DRIVEN_MIN.max(self.grace).max(self.lock_age + MARGIN)
    }
    /// The date a newly forgotten snapshot's file may be deleted after.
    pub fn tombstone_after(&self, modified: Option<Timestamp>, now: Timestamp) -> Timestamp {
        if self.immediate || self.lock_age == 0 {
            return now;
        }
        let m = modified.unwrap_or(now);
        Timestamp::from_second(m.as_second() + self.lock_age).unwrap_or(now).max(now)
    }
}

/// A `bases/` registration still keeps its snapshot: written (LastModified, the server's clock) within the cut-off.
pub(crate) fn base_in_window(modified: Option<Timestamp>, now: Timestamp) -> bool {
    modified.is_some_and(|m| now.as_second() - m.as_second() <= BASES_MAX_AGE)
}

/// A duration: a number of seconds, or with s, m, h, d or w.
pub(crate) fn parse_duration(s: &str) -> std::result::Result<i64, String> {
    let s = s.trim();
    let (n, unit) = match s.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, "s"),
    };
    let n: i64 = n.parse().map_err(|_| format!("{s:?}: a duration is a number with s, m, h, d or w (e.g. 48h, 7d)"))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 7 * 86400,
        _ => return Err(format!("{s:?}: a duration is a number with s, m, h, d or w (e.g. 48h, 7d)")),
    };
    n.checked_mul(mult).filter(|v| *v <= 3650 * 86400).ok_or_else(|| format!("{s:?}: too long"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Timestamp {
        s.parse().unwrap()
    }
    fn id(n: u32) -> String {
        format!("{n:064x}")
    }

    #[test]
    fn a_malformed_forgotten_list_is_an_error_never_nothing_forgotten() {
        for bad in [&b""[..], b"  ", b"not json", b"[]", b"{}", b"{\"v\":2,\"forgotten\":[]}",
                    b"{\"v\":1,\"forgotten\":[{\"id\":\"abc\",\"after\":\"2026-01-01T00:00:00Z\"}]}",
                    b"{\"v\":1,\"forgotten\":[{\"id\":\"ABCDEF0000000000000000000000000000000000000000000000000000000000\",\"after\":\"2026-01-01T00:00:00Z\"}]}",
                    b"{\"v\":1,\"forgotten\":\"all\"}"] {
            assert!(Forgotten::parse(bad).is_err(), "{:?} parsed", String::from_utf8_lossy(bad));
        }
        let bad_date = format!("{{\"v\":1,\"forgotten\":[{{\"id\":\"{}\",\"after\":\"soon\"}}]}}", id(1));
        assert!(Forgotten::parse(bad_date.as_bytes()).is_err());
        let bad_chain = "{\"v\":1,\"forgotten\":[],\"chain\":[{\"id\":\"x\",\"depth\":1}]}".to_string();
        assert!(Forgotten::parse(bad_chain.as_bytes()).is_err());
        let good = format!("{{\"v\":1,\"forgotten\":[{{\"id\":\"{}\",\"after\":\"2026-12-24T00:00:00Z\"}}],\"chain\":[{{\"id\":\"{}\",\"depth\":7}}]}}", id(1), id(2));
        let f = Forgotten::parse(good.as_bytes()).unwrap();
        assert!(f.contains(&id(1)) && !f.contains(&id(2)));
        assert_eq!(f.depths()[&id(2)], 7);
        // (what it writes, it reads back)
        assert_eq!(Forgotten::parse(&serde_json::to_vec(&f).unwrap()).unwrap(), f);
        assert_eq!(Forgotten::parse(&serde_json::to_vec(&Forgotten::default()).unwrap()).unwrap(), Forgotten::default());
    }

    #[test]
    fn buckets_are_utc() {
        // (23:30 and 00:30 UTC are two days, whatever the local zone; 2026-03-29 01:30 UTC is in Europe's DST change)
        assert_ne!(bucket("daily", t("2026-03-28T23:30:00Z")), bucket("daily", t("2026-03-29T00:30:00Z")));
        assert_eq!(bucket("daily", t("2026-03-29T00:10:00Z")), bucket("daily", t("2026-03-29T23:50:00Z")));
        assert_ne!(bucket("hourly", t("2026-03-29T00:59:59Z")), bucket("hourly", t("2026-03-29T01:00:00Z")));
        assert_eq!(bucket("hourly", t("2026-03-29T01:00:00Z")), "2026-03-29T01");
        // (ISO weeks: 2026-12-31 (Thursday) and 2027-01-03 (Sunday) are the same week, 2026-W53)
        assert_eq!(bucket("weekly", t("2026-12-31T12:00:00Z")), bucket("weekly", t("2027-01-03T12:00:00Z")));
        assert_ne!(bucket("weekly", t("2027-01-03T12:00:00Z")), bucket("weekly", t("2027-01-04T00:00:00Z")));
        assert_eq!(bucket("monthly", t("2026-12-31T23:59:59Z")), "2026-12");
    }

    #[test]
    fn the_policy_keeps_the_newest_of_each_bucket_by_history_position() {
        // (every 15 minutes for 3 days, newest first)
        let start = t("2026-12-14T00:00:00Z").as_second();
        let n = 3 * 24 * 4;
        let h: Vec<(String, Timestamp)> = (0..n).rev().map(|i| (id(i as u32 + 1), Timestamp::from_second(start + i * 900).unwrap())).collect();
        // (the tiered policy home had before Dec 18 2026: the rules still work for --keep-*)
        let tiered = Policy { last: 8, hourly: 24, daily: 7, weekly: 4, monthly: 0 };
        let k = select(&h, &tiered);
        let ids: BTreeSet<&String> = k.keys().collect();
        // (last 8, plus the newest of the 24 newest hours (the first 8 cover 2 hours), plus 3 days)
        for (i, (sid, _)) in h.iter().enumerate().take(8) {
            assert!(k[sid].contains(&"policy last"), "{i}");
        }
        let hourly: Vec<_> = k.values().filter(|r| r.contains(&"policy hourly")).collect();
        assert_eq!(hourly.len(), 24);
        let daily: Vec<_> = k.iter().filter(|(_, r)| r.contains(&"policy daily")).map(|(i, _)| i).collect();
        assert_eq!(daily.len(), 3, "three days of history: three daily keeps");
        // (the newest of each day is kept: 23:45 of the two older days, the newest snapshot for today)
        assert!(daily.contains(&&h[0].0));
        assert!(ids.len() < 8 + 24 + 3 + 1);
        // (the order is the history's, not the clock's: a snapshot with an earlier clock (a skewed VM) that is newer
        //  in history is the one "last 1" keeps)
        let skew = vec![(id(9), t("2026-12-01T00:00:00Z")), (id(8), t("2026-12-10T00:00:00Z"))];
        let k = select(&skew, &Policy { last: 1, ..Default::default() });
        assert!(k.contains_key(&id(9)) && !k.contains_key(&id(8)));
    }

    fn snaps(v: &[(String, &str, bool, Option<&str>)]) -> BTreeMap<String, Snap> {
        v.iter().map(|(i, time, failed, m)| (i.clone(), Snap { time: t(time), failed: *failed, modified: m.map(t) })).collect()
    }

    #[test]
    fn orphans_and_failed_pushes_never_fill_a_policy_slot() {
        // (history: 10 snapshots an hour apart; then 8 failed pushes and 2 orphans, newer than all of them)
        let mut v = vec![];
        let history: Vec<String> = (1..=10).rev().map(id).collect();
        for i in 1..=10u32 {
            v.push((id(i), Box::leak(format!("2026-12-16T{:02}:00:00Z", i).into_boxed_str()) as &str, false, Some("2026-12-16T12:00:00Z")));
        }
        for i in 11..=18u32 {
            v.push((id(i), "2026-12-16T20:00:00Z", true, Some("2026-12-16T20:00:00Z")));
        }
        v.push((id(19), "2026-12-01T21:00:00Z", false, Some("2026-12-01T21:00:00Z"))); // an orphan past 7 days
        v.push((id(21), "2026-12-12T21:00:00Z", false, Some("2026-12-12T21:00:00Z"))); // one within 7 days
        v.push((id(20), "2026-12-17T07:00:00Z", false, Some("2026-12-17T07:59:00Z"))); // a push about to move HEAD
        let s = snaps(&v);
        let none = BTreeSet::new();
        let p = PlanIn { head: &id(10), history: &history, snaps: &s, forgotten: &none, bases: &none, trash: &none,
                         keep: Keep::Policy(Policy { last: 8, ..Default::default() }), now: t("2026-12-17T08:00:00Z"), unsigned: &none, vm_age: VM_DRIVEN_MIN };
        let d: BTreeMap<String, Decision> = plan(&p).into_iter().map(|d| (d.id.clone(), d)).collect();
        for i in 3..=10 {
            assert!(d[&id(i)].keep, "history snapshot {i} is one of the 8 newest real ones");
        }
        assert_eq!(d[&id(10)].reasons, ["HEAD"]);
        for i in 1..=2 {
            assert!(!d[&id(i)].keep && d[&id(i)].reasons == ["policy"], "{i}: {:?}", d[&id(i)]);
        }
        for i in 11..=18 {
            assert!(!d[&id(i)].keep && d[&id(i)].reasons == ["failed push"], "{i}");
        }
        assert_eq!(d[&id(19)].reasons, ["orphan"]);
        assert!(d[&id(20)].keep && d[&id(20)].reasons == ["grace"]);
        assert!(d[&id(21)].keep && d[&id(21)].reasons == ["grace"], "an orphan within 7 days stays (HEAD is VM-writable)");
        // (a failed push stays unkept even when young, a base or in the Trash)
        let bases: BTreeSet<String> = [id(11), id(1)].into();
        let trash: BTreeSet<String> = [id(2), id(12)].into();
        let p = PlanIn { bases: &bases, trash: &trash, ..p };
        let d: BTreeMap<String, Decision> = plan(&p).into_iter().map(|d| (d.id.clone(), d)).collect();
        assert!(!d[&id(11)].keep && !d[&id(12)].keep);
        assert_eq!(d[&id(1)].reasons, ["base"]);
        assert_eq!(d[&id(2)].reasons, ["trash"]);
    }

    /// The plan of `history` (newest first, HEAD first) under the home preset, with `failed` marking pushes that failed.
    fn home_plan(n: u32, failed: &[u32], head: u32) -> BTreeMap<String, Decision> {
        let history: Vec<String> = (1..=n).rev().map(id).collect();
        let s = snaps(&(1..=n).map(|i| (id(i), "2026-12-16T00:00:00Z", failed.contains(&i), Some("2026-12-16T00:00:00Z")))
            .collect::<Vec<_>>());
        let none = BTreeSet::new();
        let p = PlanIn { head: &id(head), history: &history, snaps: &s, forgotten: &none, bases: &none, trash: &none,
                         keep: Keep::Policy(Policy::preset("home").unwrap()), now: t("2026-12-17T00:00:00Z"),
                         unsigned: &none, vm_age: VM_DRIVEN_MIN };
        plan(&p).into_iter().map(|d| (d.id.clone(), d)).collect()
    }

    fn kept(d: &BTreeMap<String, Decision>) -> BTreeSet<String> {
        d.values().filter(|d| d.keep).map(|d| d.id.clone()).collect()
    }

    #[test]
    fn home_keeps_the_last_3_complete_saves_head_counted() {
        assert_eq!(Policy::preset("home"), Some(Policy { last: 3, ..Default::default() }));
        // (6 saves, HEAD the newest: HEAD and the 2 before it; nothing by hour, day or week)
        let d = home_plan(6, &[], 6);
        assert_eq!(kept(&d), [id(6), id(5), id(4)].into());
        assert!(d[&id(6)].reasons.contains(&"HEAD"));
        for i in 1..=3 {
            assert_eq!(d[&id(i)].reasons, ["policy"], "{i}");
        }
        // (3 or fewer complete saves: nothing is forgotten)
        assert_eq!(kept(&home_plan(3, &[], 3)).len(), 3);
        assert_eq!(kept(&home_plan(2, &[], 2)).len(), 2);
    }

    #[test]
    fn a_failed_save_never_takes_one_of_the_3() {
        // (a failed push in HEAD's history: the 3 complete ones past it are kept)
        let d = home_plan(6, &[5], 6);
        assert_eq!(kept(&d), [id(6), id(4), id(3)].into());
        assert_eq!(d[&id(5)].reasons, ["failed push"]);
        // (an incomplete HEAD, as an old client could commit: kept, not counted, so 3 complete saves remain behind it)
        let d = home_plan(6, &[6], 6);
        assert_eq!(kept(&d), [id(6), id(5), id(4), id(3)].into());
        assert_eq!(d[&id(6)].reasons, ["HEAD"]);
    }

    #[test]
    fn squash_keeps_head_and_bases_and_drops_the_trash() {
        let history: Vec<String> = (1..=4).rev().map(id).collect();
        let s = snaps(&(1..=4u32).map(|i| (id(i), "2026-12-16T00:00:00Z", false, Some("2026-12-16T00:00:00Z"))).collect::<Vec<_>>());
        let bases: BTreeSet<String> = [id(2)].into();
        let trash: BTreeSet<String> = [id(3)].into();
        let forgotten = BTreeSet::new();
        let p = PlanIn { head: &id(4), history: &history, snaps: &s, forgotten: &forgotten, bases: &bases, trash: &trash,
                         keep: Keep::Squash, now: t("2026-12-17T00:00:00Z"), unsigned: &forgotten, vm_age: VM_DRIVEN_MIN };
        let d: BTreeMap<String, Decision> = plan(&p).into_iter().map(|d| (d.id.clone(), d)).collect();
        assert_eq!(d[&id(4)].reasons, ["HEAD"]);
        assert_eq!(d[&id(2)].reasons, ["base"]);
        assert!(!d[&id(3)].keep && d[&id(3)].reasons == ["squash"]);
        assert!(!d[&id(1)].keep);
        // (prune keeps all of history, and the Trash's)
        let p = PlanIn { keep: Keep::History, ..p };
        assert!(plan(&p).iter().all(|d| d.keep));
    }

    #[test]
    fn what_was_forgotten_stays_forgotten_unless_a_base_or_head() {
        let history = vec![id(3)];
        let s = snaps(&(1..=3u32).map(|i| (id(i), "2026-12-16T00:00:00Z", false, Some("2026-12-16T00:00:00Z"))).collect::<Vec<_>>());
        let forgotten: BTreeSet<String> = [id(1), id(2), id(3)].into();
        let bases: BTreeSet<String> = [id(2)].into();
        let none = BTreeSet::new();
        let p = PlanIn { head: &id(3), history: &history, snaps: &s, forgotten: &forgotten, bases: &bases, trash: &none,
                         keep: Keep::History, now: t("2026-12-17T00:00:00Z"), unsigned: &none, vm_age: 0 };
        let d: BTreeMap<String, Decision> = plan(&p).into_iter().map(|d| (d.id.clone(), d)).collect();
        assert_eq!(d[&id(1)].reasons, ["forgotten earlier"]);
        assert!(d[&id(2)].keep && d[&id(2)].was_forgotten);
        assert!(d[&id(3)].keep, "HEAD is kept even when listed");
        // (an unsigned tombstone (a VM may have written it) drops nothing before the VM-driven age; then it does)
        let p = PlanIn { unsigned: &forgotten, vm_age: VM_DRIVEN_MIN, ..p };
        let d: BTreeMap<String, Decision> = plan(&p).into_iter().map(|d| (d.id.clone(), d)).collect();
        assert!(d[&id(1)].keep && d[&id(1)].reasons == ["unsigned tombstone"]);
        let p = PlanIn { now: t("2026-12-24T00:00:01Z"), ..p };
        assert!(plan(&p).iter().any(|d| d.id == id(1) && !d.keep && d.reasons == ["forgotten earlier"]));
    }

    #[test]
    fn the_walk_stops_cleanly_or_continues_at_the_recorded_history() {
        let forgotten: BTreeSet<String> = [id(4)].into();
        let recorded = vec![ChainEntry { id: id(5), depth: 5, gap: true }, ChainEntry { id: id(4), depth: 4, gap: false },
                            ChainEntry { id: id(2), depth: 2, gap: false }, ChainEntry { id: id(7), depth: 7, gap: true }];
        let mut exists = |i: &str| -> Result<bool> { Ok(i != id(3)) };
        // (a recorded gap: the parent isn't followed even though it can still be read (a stale local cache), and
        //  the walk goes on at the next recorded snapshot, or stops when there is none)
        assert_eq!(next_in_history(&id(7), Some(&id(6)), &forgotten, &recorded, &mut exists).unwrap(), (None, true));
        // (a parent that exists and isn't forgotten: followed)
        assert_eq!(next_in_history(&id(9), Some(&id(8)), &forgotten, &recorded, &mut exists).unwrap(), (Some(id(8)), false));
        // (a forgotten parent: on at the recorded history's next kept one, past the forgotten one)
        assert_eq!(next_in_history(&id(5), Some(&id(4)), &forgotten, &recorded, &mut exists).unwrap(), (Some(id(2)), true));
        // (a missing parent, and the snapshot isn't in the recorded history: the walk stops, saying history was removed)
        assert_eq!(next_in_history(&id(7), Some(&id(3)), &forgotten, &recorded, &mut exists).unwrap(), (None, true));
        // (the first commit: the end, nothing removed)
        assert_eq!(next_in_history(&id(1), None, &forgotten, &recorded, &mut exists).unwrap(), (None, false));
    }

    #[test]
    fn grace_and_lock_age_by_the_server_clock() {
        let now = t("2026-12-17T12:00:00Z");
        let h = |n: i64| Some(Timestamp::from_second(now.as_second() - n * 3600).unwrap());
        let plain = Ages { grace: GRACE_DEFAULT, lock_age: 0, immediate: false, no_push_in_flight: false };
        assert_eq!(plain.threshold(), 48 * 3600);
        assert!(!plain.may_delete(h(47), now) && !plain.may_delete(h(48), now) && plain.may_delete(h(49), now));
        assert!(!plain.may_delete(None, now), "a missing LastModified is too new");
        // (a longer grace counts; a shorter one never goes below the margin)
        assert_eq!(Ages { grace: 72 * 3600, ..plain }.threshold(), 72 * 3600);
        assert_eq!(Ages { grace: 3600, ..plain }.threshold(), 48 * 3600);
        // (locked: lock age + margin)
        let locked = Ages { lock_age: 7 * 86400, ..plain };
        assert_eq!(locked.threshold(), 9 * 86400);
        assert!(!locked.may_delete(h(9 * 24 - 1), now) && locked.may_delete(h(9 * 24 + 1), now));
        // (--immediate: the grace alone; with --no-push-in-flight, none, but a missing LastModified still too new)
        let imm = Ages { immediate: true, ..locked };
        assert_eq!(imm.threshold(), GRACE_DEFAULT);
        assert!(!imm.may_delete(h(1), now) && imm.may_delete(h(49), now));
        let now_ok = Ages { no_push_in_flight: true, ..imm };
        assert!(now_ok.may_delete(h(0), now) && !now_ok.may_delete(None, now));
        // (a clock in the future: an object written "later" than now is too new)
        assert!(!now_ok.may_delete(Some(Timestamp::from_second(now.as_second() + 60).unwrap()), now));
        // (snapshot files: at once when plain or immediate; else past the lock age, a missing LastModified not yet)
        assert!(plain.snapshot_file_deletable(None, now) && imm.snapshot_file_deletable(None, now));
        assert!(!locked.snapshot_file_deletable(h(24), now) && locked.snapshot_file_deletable(h(7 * 24), now));
        assert!(!locked.snapshot_file_deletable(None, now));
        assert_eq!(locked.tombstone_after(h(24), now), Timestamp::from_second(now.as_second() + 6 * 86400).unwrap());
        assert_eq!(plain.tombstone_after(h(24), now), now);
        // (what a VM can write drives a drop only past max(7 days, grace, lock age + margin), --immediate or not)
        assert_eq!(plain.vm_driven(), 7 * 86400);
        assert_eq!(locked.vm_driven(), 9 * 86400);
        assert_eq!(now_ok.vm_driven(), 9 * 86400);
        // (bases/: registrations within 30 days)
        assert!(base_in_window(h(29 * 24), now) && !base_in_window(h(31 * 24), now) && !base_in_window(None, now));
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("48h"), Ok(48 * 3600));
        assert_eq!(parse_duration("7d"), Ok(7 * 86400));
        assert_eq!(parse_duration("90"), Ok(90));
        assert_eq!(parse_duration("2w"), Ok(14 * 86400));
        assert!(parse_duration("1y").is_err() && parse_duration("").is_err() && parse_duration("-1h").is_err());
        assert!(parse_duration("99999999d").is_err());
    }
}
