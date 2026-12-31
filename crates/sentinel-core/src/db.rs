//! SQLite persistence. One connection behind a mutex, WAL mode, versioned migrations
//! and bounded tables. Structured records that are only read back whole are stored as JSON.
use crate::{error::Result, model::*, settings::Settings};
use parking_lot::Mutex;
use rusqlite::{params, params_from_iter, types::Value, Connection as Sql, OptionalExtension, Row};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::path::Path;

const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE system_samples(ts INTEGER PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE process_samples(ts INTEGER NOT NULL, pid INTEGER NOT NULL, start_time INTEGER NOT NULL,
  app_key TEXT NOT NULL, name TEXT NOT NULL, cpu REAL NOT NULL, mem INTEGER NOT NULL, disk REAL NOT NULL);
CREATE INDEX idx_ps_ts ON process_samples(ts);
CREATE INDEX idx_ps_app ON process_samples(app_key, ts);
CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL,
  severity TEXT NOT NULL, app_key TEXT, pid INTEGER, title TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX idx_ev_ts ON events(ts);
CREATE INDEX idx_ev_app ON events(app_key, ts);
CREATE TABLE findings(id TEXT PRIMARY KEY, module TEXT NOT NULL, status TEXT NOT NULL, score INTEGER NOT NULL,
  last_seen INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE apps(key TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE connections(key TEXT PRIMARY KEY, app_key TEXT, last_seen INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE cve_cache(product TEXT PRIMARY KEY, fetched INTEGER NOT NULL, from_version TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE volume_history(ts INTEGER NOT NULL, mount TEXT NOT NULL, total INTEGER NOT NULL, free INTEGER NOT NULL);
CREATE INDEX idx_vh ON volume_history(mount, ts);
CREATE TABLE dir_history(ts INTEGER NOT NULL, root TEXT NOT NULL, path TEXT NOT NULL, size INTEGER NOT NULL);
CREATE INDEX idx_dh ON dir_history(root, ts);
CREATE TABLE cleanup_history(id TEXT PRIMARY KEY, ts INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE quarantine(id TEXT PRIMARY KEY, batch TEXT NOT NULL, ts INTEGER NOT NULL, original TEXT NOT NULL,
  stored TEXT NOT NULL, size INTEGER NOT NULL, app TEXT NOT NULL, state TEXT NOT NULL);
CREATE TABLE notifications(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, module TEXT NOT NULL,
  severity TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, finding_id TEXT, read INTEGER NOT NULL DEFAULT 0);
"#,
    r#"
CREATE TABLE actions(id TEXT PRIMARY KEY, ts INTEGER NOT NULL, status TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX idx_actions ON actions(ts);
CREATE TABLE snapshots(id TEXT PRIMARY KEY, ts INTEGER NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE health_history(day TEXT PRIMARY KEY, ts INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE endpoints(app_key TEXT NOT NULL, addr TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY(app_key, addr));
CREATE TABLE changes(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, area TEXT NOT NULL, item TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX idx_changes ON changes(area, ts);
"#,
];

pub struct Db {
    sql: Mutex<Sql>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EventQuery {
    pub from: Option<Millis>,
    pub to: Option<Millis>,
    pub kinds: Vec<EventKind>,
    pub app_key: Option<String>,
    pub search: Option<String>,
    pub min_severity: Option<Severity>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessPoint {
    pub ts: Millis,
    pub pid: u32,
    pub start_time: u64,
    pub app_key: String,
    pub name: String,
    pub cpu: f32,
    pub mem: u64,
    pub disk: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
    pub id: i64,
    pub ts: Millis,
    pub module: Module,
    pub severity: Severity,
    pub title: String,
    pub body: String,
    pub finding_id: Option<String>,
    pub read: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineItem {
    pub id: String,
    pub batch: String,
    pub ts: Millis,
    pub original: String,
    pub stored: String,
    pub size: u64,
    pub app: String,
    /// `pending` (move started), `held`, `restored` or `purged`.
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SizePoint {
    pub ts: Millis,
    pub path: String,
    pub total: u64,
    pub used: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub ts: Millis,
    pub item: String,
    pub detail: String,
}

fn event_row(r: &Row) -> rusqlite::Result<Event> {
    Ok(Event {
        id: r.get(0)?,
        ts: r.get(1)?,
        kind: EventKind::parse(&r.get::<_, String>(2)?).unwrap_or(EventKind::Collector),
        severity: Severity::parse(&r.get::<_, String>(3)?).unwrap_or(Severity::Info),
        app_key: r.get(4)?,
        pid: r.get(5)?,
        title: r.get(6)?,
        detail: r.get(7)?,
    })
}

fn like(s: &str) -> String {
    format!("%{}%", s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        Self::init(Sql::open(path)?)
    }

    pub fn memory() -> Result<Self> {
        Self::init(Sql::open_in_memory()?)
    }

    fn init(mut sql: Sql) -> Result<Self> {
        sql.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA secure_delete=ON;")?;
        let version: usize = sql.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
        for (i, m) in MIGRATIONS.iter().enumerate().skip(version) {
            let tx = sql.transaction()?;
            tx.execute_batch(m)?;
            tx.execute_batch(&format!("PRAGMA user_version={}", i + 1))?;
            tx.commit()?;
        }
        Ok(Self { sql: Mutex::new(sql) })
    }

    pub fn integrity_ok(&self) -> Result<bool> {
        Ok(self.sql.lock().query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok")
    }

    // --- actions -----------------------------------------------------------
    pub fn put_action(&self, a: &crate::actions::ActionRecord) -> Result<()> {
        self.sql.lock().execute(
            "INSERT INTO actions(id,ts,status,data) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status, data=excluded.data",
            params![a.id, a.created, a.status.as_str(), serde_json::to_string(a)?],
        )?;
        Ok(())
    }

    pub fn action(&self, id: &str) -> Result<Option<crate::actions::ActionRecord>> {
        let s: Option<String> = self.sql.lock().query_row("SELECT data FROM actions WHERE id=?", [id], |r| r.get(0)).optional()?;
        Ok(s.map(|s| serde_json::from_str(&s)).transpose()?)
    }

    pub fn actions(&self, limit: u32) -> Result<Vec<crate::actions::ActionRecord>> {
        self.json_rows("SELECT data FROM actions ORDER BY ts DESC, rowid DESC LIMIT ?", params![limit])
    }

    // --- snapshots ---------------------------------------------------------
    pub fn put_snapshot<T: Serialize>(&self, id: &str, ts: Millis, name: &str, data: &T) -> Result<()> {
        self.sql.lock().execute("INSERT OR REPLACE INTO snapshots(id,ts,name,data) VALUES(?,?,?,?)", params![id, ts, name, serde_json::to_string(data)?])?;
        Ok(())
    }

    pub fn snapshot<T: DeserializeOwned>(&self, id: &str) -> Result<Option<T>> {
        let s: Option<String> = self.sql.lock().query_row("SELECT data FROM snapshots WHERE id=?", [id], |r| r.get(0)).optional()?;
        Ok(s.map(|s| serde_json::from_str(&s)).transpose()?)
    }

    pub fn snapshots<T: DeserializeOwned>(&self) -> Result<Vec<T>> {
        self.json_rows("SELECT data FROM snapshots ORDER BY ts DESC", params![])
    }

    pub fn delete_snapshot(&self, id: &str) -> Result<bool> {
        Ok(self.sql.lock().execute("DELETE FROM snapshots WHERE id=?", [id])? > 0)
    }

    // --- daily health, contacted addresses, recorded changes ------------------
    pub fn put_health<T: Serialize>(&self, day: &str, data: &T) -> Result<()> {
        self.sql.lock().execute("INSERT OR REPLACE INTO health_history(day,ts,data) VALUES(?,?,?)", params![day, now_ms(), serde_json::to_string(data)?])?;
        Ok(())
    }

    pub fn health_history<T: DeserializeOwned>(&self, days: u32) -> Result<Vec<T>> {
        self.json_rows("SELECT data FROM health_history ORDER BY day DESC LIMIT ?", params![days])
    }

    /// Remembers that an application contacted an address. Returns when it did so for the first time.
    pub fn touch_endpoint(&self, app: &str, addr: &str, ts: Millis) -> Result<Millis> {
        let sql = self.sql.lock();
        sql.execute(
            "INSERT INTO endpoints(app_key,addr,first_seen,last_seen) VALUES(?,?,?,?) ON CONFLICT(app_key,addr) DO UPDATE SET last_seen=max(last_seen,excluded.last_seen)",
            params![app, addr, ts, ts],
        )?;
        Ok(sql.query_row("SELECT first_seen FROM endpoints WHERE app_key=? AND addr=?", params![app, addr], |r| r.get(0))?)
    }

    pub fn endpoints(&self) -> Result<std::collections::HashMap<(String, String), Millis>> {
        let sql = self.sql.lock();
        let mut q = sql.prepare("SELECT app_key,addr,first_seen FROM endpoints")?;
        let r = q.query_map([], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(r)
    }

    /// Something Sentinel noticed or did, kept for longer than events. `area` is `startup` or `software`.
    pub fn add_change(&self, area: &str, item: &str, detail: &str) -> Result<()> {
        self.sql.lock().execute("INSERT INTO changes(ts,area,item,detail) VALUES(?,?,?,?)", params![now_ms(), area, item, detail])?;
        Ok(())
    }

    pub fn changes(&self, area: &str, limit: u32) -> Result<Vec<Change>> {
        let sql = self.sql.lock();
        let mut q = sql.prepare("SELECT ts,item,detail FROM changes WHERE area=? ORDER BY id DESC LIMIT ?")?;
        let r = q.query_map(params![area, limit], |r| Ok(Change { ts: r.get(0)?, item: r.get(1)?, detail: r.get(2)? }))?.collect::<rusqlite::Result<_>>()?;
        Ok(r)
    }

    /// Rows and bytes per table, for the diagnostics page.
    pub fn sizes(&self) -> Result<(u64, Vec<(String, u64)>)> {
        let sql = self.sql.lock();
        let bytes: i64 = sql.query_row("SELECT page_count*page_size FROM pragma_page_count(), pragma_page_size()", [], |r| r.get(0))?;
        let mut q = sql.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?;
        let names: Vec<String> = q.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let mut out = vec![];
        for n in names {
            let c: i64 = sql.query_row(&format!("SELECT count(*) FROM {n}"), [], |r| r.get(0))?;
            out.push((n, c as u64));
        }
        Ok((bytes as u64, out))
    }

    // --- key/value -------------------------------------------------------
    pub fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let s: Option<String> = self.sql.lock().query_row("SELECT value FROM kv WHERE key=?", [key], |r| r.get(0)).optional()?;
        Ok(s.map(|s| serde_json::from_str(&s)).transpose()?)
    }

    pub fn set<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.sql.lock().execute("INSERT INTO kv VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, serde_json::to_string(value)?])?;
        Ok(())
    }

    pub fn settings(&self) -> Settings {
        // A damaged settings row must not stop the application: fall back to defaults.
        self.get("settings").ok().flatten().filter(|s: &Settings| s.validate().is_ok()).unwrap_or_default()
    }

    pub fn save_settings(&self, s: &Settings) -> Result<()> {
        s.validate()?;
        self.set("settings", s)
    }

    // --- samples ---------------------------------------------------------
    pub fn add_sample(&self, s: &SystemSample) -> Result<()> {
        self.sql.lock().execute("INSERT OR REPLACE INTO system_samples VALUES(?,?)", params![s.ts, serde_json::to_string(s)?])?;
        Ok(())
    }

    /// Samples in a range, thinned to at most `max` evenly spaced points.
    pub fn samples(&self, from: Millis, to: Millis, max: u32) -> Result<Vec<SystemSample>> {
        let sql = self.sql.lock();
        let max = i64::from(max.max(1));
        let count: i64 = sql.query_row("SELECT count(*) FROM system_samples WHERE ts BETWEEN ? AND ?", [from, to], |r| r.get(0))?;
        let step = (count + max - 1) / max;
        let mut st = sql.prepare("SELECT data FROM (SELECT data, ts, row_number() OVER (ORDER BY ts) - 1 AS n FROM system_samples WHERE ts BETWEEN ?1 AND ?2) WHERE n % ?3 = 0 ORDER BY ts")?;
        let rows = st.query_map([from, to, step.max(1)], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    /// Times without any measurement that are longer than `min`, such as while Sentinel was closed.
    pub fn gaps(&self, from: Millis, to: Millis, min: Millis) -> Result<Vec<(Millis, Millis)>> {
        let sql = self.sql.lock();
        let mut st = sql.prepare("SELECT before, ts FROM (SELECT ts, lag(ts, 1, ?1) OVER (ORDER BY ts) AS before FROM (SELECT ts FROM system_samples WHERE ts BETWEEN ?1 AND ?2 UNION SELECT ?2)) WHERE ts - before > ?3 ORDER BY ts")?;
        let rows = st.query_map([from, to, min], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn add_process_points(&self, points: &[ProcessPoint]) -> Result<()> {
        let mut sql = self.sql.lock();
        let tx = sql.transaction()?;
        {
            let mut st = tx.prepare_cached("INSERT INTO process_samples VALUES(?,?,?,?,?,?,?,?)")?;
            for p in points {
                st.execute(params![p.ts, p.pid, p.start_time as i64, p.app_key, p.name, p.cpu, p.mem as i64, p.disk])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn process_points(&self, from: Millis, to: Millis, app_key: Option<&str>) -> Result<Vec<ProcessPoint>> {
        let sql = self.sql.lock();
        let mut st = sql.prepare_cached("SELECT ts,pid,start_time,app_key,name,cpu,mem,disk FROM process_samples WHERE ts BETWEEN ?1 AND ?2 AND (?3 IS NULL OR app_key=?3) ORDER BY ts LIMIT 20000")?;
        let rows = st.query_map(params![from, to, app_key], |r| {
            Ok(ProcessPoint {
                ts: r.get(0)?,
                pid: r.get(1)?,
                start_time: r.get::<_, i64>(2)? as u64,
                app_key: r.get(3)?,
                name: r.get(4)?,
                cpu: r.get(5)?,
                mem: r.get::<_, i64>(6)? as u64,
                disk: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // --- events ----------------------------------------------------------
    pub fn add_events(&self, events: &[Event]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut sql = self.sql.lock();
        let tx = sql.transaction()?;
        {
            let mut st = tx.prepare_cached("INSERT INTO events(ts,kind,severity,app_key,pid,title,detail) VALUES(?,?,?,?,?,?,?)")?;
            for e in events {
                st.execute(params![e.ts, e.kind.as_str(), e.severity.as_str(), e.app_key, e.pid, e.title, e.detail])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn events(&self, q: &EventQuery) -> Result<Vec<Event>> {
        let mut text = String::from("SELECT id,ts,kind,severity,app_key,pid,title,detail FROM events WHERE 1=1");
        let mut args: Vec<Value> = vec![];
        if let Some(v) = q.from {
            text += " AND ts>=?";
            args.push(v.into());
        }
        if let Some(v) = q.to {
            text += " AND ts<=?";
            args.push(v.into());
        }
        if !q.kinds.is_empty() {
            text += &format!(" AND kind IN ({})", vec!["?"; q.kinds.len()].join(","));
            args.extend(q.kinds.iter().map(|k| Value::from(k.as_str().to_string())));
        }
        if let Some(a) = &q.app_key {
            text += " AND app_key=?";
            args.push(a.clone().into());
        }
        if let Some(s) = q.search.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            text += " AND (title LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')";
            args.push(like(s).into());
            args.push(like(s).into());
        }
        if let Some(min) = q.min_severity {
            let all = [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical];
            let keep: Vec<_> = all.iter().filter(|s| **s >= min).collect();
            text += &format!(" AND severity IN ({})", vec!["?"; keep.len()].join(","));
            args.extend(keep.iter().map(|k| Value::from(k.as_str().to_string())));
        }
        text += " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?";
        args.push(i64::from(q.limit.unwrap_or(200).min(5000)).into());
        args.push(i64::from(q.offset.unwrap_or(0)).into());
        let sql = self.sql.lock();
        let mut st = sql.prepare(&text)?;
        let rows = st.query_map(params_from_iter(args), event_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // --- findings --------------------------------------------------------
    pub fn put_finding(&self, f: &Finding) -> Result<()> {
        self.sql.lock().execute(
            "INSERT INTO findings VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET module=excluded.module,status=excluded.status,score=excluded.score,last_seen=excluded.last_seen,data=excluded.data",
            params![f.id, f.module.as_str(), f.status.as_str(), f.score, f.last_seen, serde_json::to_string(f)?],
        )?;
        Ok(())
    }

    pub fn finding(&self, id: &str) -> Result<Option<Finding>> {
        let s: Option<String> = self.sql.lock().query_row("SELECT data FROM findings WHERE id=?", [id], |r| r.get(0)).optional()?;
        Ok(s.map(|s| serde_json::from_str(&s)).transpose()?)
    }

    pub fn findings(&self, status: Option<FindingStatus>) -> Result<Vec<Finding>> {
        self.json_rows("SELECT data FROM findings WHERE (?1 IS NULL OR status=?1) ORDER BY score DESC, last_seen DESC LIMIT 5000", params![status.map(|s| s.as_str())])
    }

    fn json_rows<T: DeserializeOwned>(&self, q: &str, p: impl rusqlite::Params) -> Result<Vec<T>> {
        let sql = self.sql.lock();
        let mut st = sql.prepare_cached(q)?;
        let rows = st.query_map(p, |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    // --- applications and connections ------------------------------------
    pub fn replace_apps(&self, apps: &[Application]) -> Result<()> {
        let mut sql = self.sql.lock();
        let tx = sql.transaction()?;
        tx.execute("DELETE FROM apps", [])?;
        for a in apps {
            tx.execute("INSERT OR REPLACE INTO apps VALUES(?,?)", params![a.key, serde_json::to_string(a)?])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn apps(&self) -> Result<Vec<Application>> {
        self.json_rows("SELECT data FROM apps", [])
    }

    pub fn put_connections(&self, items: &[(String, Connection)]) -> Result<()> {
        let mut sql = self.sql.lock();
        let tx = sql.transaction()?;
        for (key, c) in items {
            tx.execute(
                "INSERT INTO connections VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET last_seen=excluded.last_seen,data=excluded.data",
                params![key, c.app_key, c.last_seen, serde_json::to_string(c)?],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn connection_history(&self, app_key: Option<&str>, limit: u32) -> Result<Vec<Connection>> {
        self.json_rows("SELECT data FROM connections WHERE (?1 IS NULL OR app_key=?1) ORDER BY last_seen DESC LIMIT ?2", params![app_key, limit])
    }

    // --- vulnerability cache ---------------------------------------------
    pub fn put_cves<T: Serialize>(&self, product: &str, from_version: &str, data: &T) -> Result<()> {
        self.sql.lock().execute("INSERT OR REPLACE INTO cve_cache VALUES(?,?,?,?)", params![product, now_ms(), from_version, serde_json::to_string(data)?])?;
        Ok(())
    }

    /// Cached records for a product, with the fetch time and the version the query started from.
    pub fn cves<T: DeserializeOwned>(&self, product: &str) -> Result<Option<(Millis, String, T)>> {
        let row: Option<(i64, String, String)> =
            self.sql.lock().query_row("SELECT fetched,from_version,data FROM cve_cache WHERE product=?", [product], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
        Ok(match row {
            Some((t, v, s)) => Some((t, v, serde_json::from_str(&s)?)),
            None => None,
        })
    }

    // --- storage ---------------------------------------------------------
    pub fn add_volumes(&self, ts: Millis, vols: &[VolumeInfo]) -> Result<()> {
        let sql = self.sql.lock();
        for v in vols {
            sql.execute("INSERT INTO volume_history VALUES(?,?,?,?)", params![ts, v.mount, v.total as i64, v.free as i64])?;
        }
        Ok(())
    }

    pub fn volume_history(&self, mount: &str) -> Result<Vec<SizePoint>> {
        let sql = self.sql.lock();
        let mut st = sql.prepare("SELECT ts,mount,total,total-free FROM volume_history WHERE mount=? ORDER BY ts DESC LIMIT 2000")?;
        let mut v: Vec<SizePoint> =
            st.query_map([mount], |r| Ok(SizePoint { ts: r.get(0)?, path: r.get(1)?, total: r.get::<_, i64>(2)? as u64, used: r.get::<_, i64>(3)? as u64 }))?.collect::<rusqlite::Result<_>>()?;
        v.reverse();
        Ok(v)
    }

    pub fn add_dirs(&self, ts: Millis, root: &str, dirs: &[(String, u64)]) -> Result<()> {
        let mut sql = self.sql.lock();
        let tx = sql.transaction()?;
        for (p, s) in dirs {
            tx.execute("INSERT INTO dir_history VALUES(?,?,?,?)", params![ts, root, p, *s as i64])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Sizes per directory at the oldest and newest scans of a root: `(path, first, last)`.
    pub fn dir_growth(&self, root: &str) -> Result<Vec<(String, u64, u64)>> {
        let sql = self.sql.lock();
        let mut st = sql.prepare(
            "SELECT a.path, a.size, b.size FROM dir_history a JOIN dir_history b ON a.path=b.path AND a.root=b.root
             WHERE a.root=?1 AND a.ts=(SELECT min(ts) FROM dir_history WHERE root=?1) AND b.ts=(SELECT max(ts) FROM dir_history WHERE root=?1) AND a.ts<b.ts
             ORDER BY b.size-a.size DESC LIMIT 25",
        )?;
        let rows = st.query_map([root], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn put_cleanup<T: Serialize>(&self, id: &str, ts: Millis, data: &T) -> Result<()> {
        self.sql.lock().execute("INSERT OR REPLACE INTO cleanup_history VALUES(?,?,?)", params![id, ts, serde_json::to_string(data)?])?;
        Ok(())
    }

    pub fn cleanups<T: DeserializeOwned>(&self) -> Result<Vec<T>> {
        self.json_rows("SELECT data FROM cleanup_history ORDER BY ts DESC LIMIT 500", [])
    }

    pub fn put_quarantine(&self, q: &QuarantineItem) -> Result<()> {
        self.sql.lock().execute("INSERT OR REPLACE INTO quarantine VALUES(?,?,?,?,?,?,?,?)", params![q.id, q.batch, q.ts, q.original, q.stored, q.size as i64, q.app, q.state])?;
        Ok(())
    }

    pub fn forget_quarantine(&self, id: &str) -> Result<()> {
        self.sql.lock().execute("DELETE FROM quarantine WHERE id=?", [id])?;
        Ok(())
    }

    pub fn quarantine(&self, state: Option<&str>) -> Result<Vec<QuarantineItem>> {
        let sql = self.sql.lock();
        let mut st = sql.prepare("SELECT id,batch,ts,original,stored,size,app,state FROM quarantine WHERE (?1 IS NULL OR state=?1) ORDER BY ts DESC, original")?;
        let rows = st.query_map([state], |r| {
            Ok(QuarantineItem { id: r.get(0)?, batch: r.get(1)?, ts: r.get(2)?, original: r.get(3)?, stored: r.get(4)?, size: r.get::<_, i64>(5)? as u64, app: r.get(6)?, state: r.get(7)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // --- notifications ---------------------------------------------------
    pub fn add_notification(&self, n: &Notification) -> Result<i64> {
        let sql = self.sql.lock();
        sql.execute("INSERT INTO notifications(ts,module,severity,title,body,finding_id) VALUES(?,?,?,?,?,?)", params![n.ts, n.module.as_str(), n.severity.as_str(), n.title, n.body, n.finding_id])?;
        Ok(sql.last_insert_rowid())
    }

    pub fn notifications(&self) -> Result<Vec<Notification>> {
        let sql = self.sql.lock();
        let mut st = sql.prepare("SELECT id,ts,module,severity,title,body,finding_id,read FROM notifications ORDER BY ts DESC, id DESC LIMIT 200")?;
        let rows = st.query_map([], |r| {
            Ok(Notification {
                id: r.get(0)?,
                ts: r.get(1)?,
                module: Module::parse(&r.get::<_, String>(2)?).unwrap_or(Module::Performance),
                severity: Severity::parse(&r.get::<_, String>(3)?).unwrap_or(Severity::Info),
                title: r.get(4)?,
                body: r.get(5)?,
                finding_id: r.get(6)?,
                read: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn mark_notifications_read(&self) -> Result<()> {
        self.sql.lock().execute("UPDATE notifications SET read=1", [])?;
        Ok(())
    }

    pub fn clear_notifications(&self) -> Result<()> {
        self.sql.lock().execute("DELETE FROM notifications", [])?;
        Ok(())
    }

    // --- retention -------------------------------------------------------
    pub fn prune(&self, retention_days: u32, max_events: u32) -> Result<usize> {
        let cutoff = now_ms() - i64::from(retention_days) * 86_400_000;
        let mut sql = self.sql.lock();
        let tx = sql.transaction()?;
        let mut n = 0;
        for t in ["system_samples", "process_samples", "events", "notifications"] {
            n += tx.execute(&format!("DELETE FROM {t} WHERE ts<?"), [cutoff])?;
        }
        n += tx.execute("DELETE FROM connections WHERE last_seen<?", [cutoff])?;
        n += tx.execute("DELETE FROM findings WHERE status='resolved' AND last_seen<?", [cutoff])?;
        n += tx.execute("DELETE FROM events WHERE id <= (SELECT max(id) FROM events) - ?", [max_events])?;
        // Storage trends are tiny and only useful over long periods: keep them for two years.
        let long = now_ms() - 730 * 86_400_000;
        n += tx.execute("DELETE FROM volume_history WHERE ts<?", [long])?;
        n += tx.execute("DELETE FROM dir_history WHERE ts<?", [long])?;
        // The record of what was changed on this computer is small and matters long after the event.
        for t in ["actions", "health_history", "changes"] {
            n += tx.execute(&format!("DELETE FROM {t} WHERE ts<?"), [long])?;
        }
        n += tx.execute("DELETE FROM endpoints WHERE last_seen<?", [now_ms() - 180 * 86_400_000])?;
        n += tx.execute("DELETE FROM endpoints WHERE rowid NOT IN (SELECT rowid FROM endpoints ORDER BY last_seen DESC LIMIT 20000)", [])?;
        tx.commit()?;
        Ok(n)
    }

    /// Erases monitoring history. Settings and the quarantine manifest are kept,
    /// because losing the manifest would make quarantined files unrestorable. The record of actions, snapshots and
    /// the known builds of Sentinel are kept as well: they show what was changed and make changes reversible.
    pub fn clear_history(&self) -> Result<()> {
        let sql = self.sql.lock();
        sql.execute_batch(
            "BEGIN; DELETE FROM system_samples; DELETE FROM process_samples; DELETE FROM events; DELETE FROM findings;
             DELETE FROM connections; DELETE FROM notifications; DELETE FROM volume_history; DELETE FROM dir_history;
             DELETE FROM cleanup_history; DELETE FROM cve_cache; DELETE FROM apps; DELETE FROM quarantine WHERE state IN ('restored','purged');
             DELETE FROM endpoints; DELETE FROM health_history; DELETE FROM changes;
             DELETE FROM kv WHERE key NOT IN ('settings','own_builds','rules'); COMMIT;",
        )?;
        sql.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic: writes what `days` of monitoring write, without waiting for them. It shows how the database grows and
    /// that old rows make room for new ones. It says nothing about memory or the processor over that time.
    fn simulate(days: i64, thin: i64) -> (u64, u64) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("s.db")).unwrap();
        let fill = |from: i64, to: i64| {
            let s = SystemSample { cores: vec![12.5; 16], cpu: 12.5, mem_total: 1 << 35, mem_used: 1 << 34, disk_read_bps: 123456.7, net_rx_bps: 65432.1, ..Default::default() };
            let mut ts = from;
            while ts < to {
                db.add_sample(&SystemSample { ts, ..s.clone() }).unwrap();
                if (ts - from) / (10_000 * thin) % 3 == 0 {
                    let pts: Vec<ProcessPoint> = (0..20)
                        .map(|i| ProcessPoint { ts, pid: 1000 + i, start_time: 1, app_key: format!("desktop:application {i}"), name: "application.exe".into(), cpu: 1.5, mem: 1 << 28, disk: 0.0 })
                        .collect();
                    db.add_process_points(&pts).unwrap();
                }
                ts += 10_000 * thin;
            }
        };
        let (now, day) = (now_ms(), 86_400_000);
        // The first period is old, the second is recent.
        fill(now - 2 * days * day, now - days * day);
        let first = db.sizes().unwrap().0;
        assert!(db.prune(days as u32, 50_000).unwrap() > 0);
        fill(now - days * day + 1000, now);
        assert!(db.integrity_ok().unwrap());
        (first, db.sizes().unwrap().0)
    }

    #[test]
    fn old_measurements_make_room_for_new_ones() {
        let (first, second) = simulate(7, 60);
        assert!(second as f64 <= first as f64 * 1.1, "{first} -> {second}");
    }

    /// cargo test -p sentinel-core --lib seven_simulated_days -- --ignored --nocapture
    #[test]
    #[ignore = "writes as much as two weeks of monitoring"]
    fn seven_simulated_days_at_full_density() {
        let t = std::time::Instant::now();
        let (first, second) = simulate(7, 1);
        println!("7 simulated days: {:.1} MB, after 7 more days: {:.1} MB ({:?})", first as f64 / 1e6, second as f64 / 1e6, t.elapsed());
        assert!(second as f64 <= first as f64 * 1.1);
    }

    #[test]
    fn times_without_measurements_are_found() {
        let db = Db::memory().unwrap();
        for ts in [1000, 2000, 90_000, 91_000] {
            db.add_sample(&SystemSample { ts, ..Default::default() }).unwrap();
        }
        assert_eq!(db.gaps(1000, 91_000, 10_000).unwrap(), [(2000, 90_000)]);
        assert_eq!(db.gaps(0, 200_000, 50_000).unwrap(), [(2000, 90_000), (91_000, 200_000)]);
        assert_eq!(db.gaps(0, 1500, 10_000).unwrap(), []);
    }

    #[test]
    fn a_database_of_version_1_1_keeps_its_data() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sentinel.db");
        let settings = serde_json::to_string(&Settings { theme: "light".into(), retention_days: 77, ..Default::default() }).unwrap();
        let event = Event::new(EventKind::ProcessStarted, Severity::Info, "old event", "");
        {
            let old = Sql::open(&p).unwrap();
            old.execute_batch(MIGRATIONS[0]).unwrap();
            old.execute_batch("PRAGMA user_version=1").unwrap();
            old.execute("INSERT INTO kv VALUES('settings',?)", [&settings]).unwrap();
            old.execute("INSERT INTO events(ts,kind,severity,title,detail) VALUES(?,'process_started','info',?,'')", params![event.ts, event.title]).unwrap();
            old.execute("INSERT INTO quarantine VALUES('q','b',1,'C:\\a','C:\\q',5,'App','held')", []).unwrap();
        }
        let db = Db::open(&p).unwrap();
        assert_eq!((db.settings().theme.as_str(), db.settings().retention_days), ("light", 77));
        assert_eq!(db.events(&EventQuery::default()).unwrap()[0].title, "old event");
        let tables = db.sizes().unwrap().1;
        assert!(tables.contains(&("quarantine".to_string(), 1)) && tables.contains(&("actions".to_string(), 0)));
    }

    #[test]
    fn migrations_run_once_and_data_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x/sentinel.db");
        {
            let db = Db::open(&p).unwrap();
            let s = Settings { theme: "light".into(), ..Default::default() };
            db.save_settings(&s).unwrap();
        }
        let db = Db::open(&p).unwrap();
        assert_eq!(db.settings().theme, "light");
        assert!(db.integrity_ok().unwrap());
    }

    #[test]
    fn invalid_settings_are_not_saved_and_damaged_ones_fall_back() {
        let db = Db::memory().unwrap();
        assert!(db.save_settings(&Settings { retention_days: 0, ..Default::default() }).is_err());
        db.set("settings", &serde_json::json!({"theme": 5})).unwrap();
        assert_eq!(db.settings(), Settings::default());
    }

    #[test]
    fn events_filter_by_kind_text_severity_and_app() {
        let db = Db::memory().unwrap();
        db.add_events(&[Event::new(EventKind::CpuSpike, Severity::Medium, "CPU at 100%", "x").at(10), Event::new(EventKind::ProcessStarted, Severity::Info, "foo_bar started", "").at(20).app("foo")])
            .unwrap();
        let q = |q: EventQuery| db.events(&q).unwrap().len();
        assert_eq!(q(EventQuery::default()), 2);
        assert_eq!(q(EventQuery { kinds: vec![EventKind::CpuSpike], ..Default::default() }), 1);
        assert_eq!(q(EventQuery { min_severity: Some(Severity::Low), ..Default::default() }), 1);
        assert_eq!(q(EventQuery { app_key: Some("foo".into()), ..Default::default() }), 1);
        assert_eq!(q(EventQuery { from: Some(15), ..Default::default() }), 1);
        assert_eq!(q(EventQuery { search: Some("0%".into()), ..Default::default() }), 1, "wildcards are literal");
        assert_eq!(q(EventQuery { search: Some("' OR 1=1 --".into()), ..Default::default() }), 0);
    }

    #[test]
    fn samples_are_thinned() {
        let db = Db::memory().unwrap();
        for i in 0..1000 {
            db.add_sample(&SystemSample { ts: i, ..Default::default() }).unwrap();
        }
        let s = db.samples(0, 999, 100).unwrap();
        assert_eq!(s.len(), 100);
        assert_eq!(s[1].ts, 10);
    }

    #[test]
    fn pruning_bounds_history_and_event_count() {
        let db = Db::memory().unwrap();
        db.add_sample(&SystemSample { ts: 1, ..Default::default() }).unwrap();
        let evs: Vec<_> = (0..1500).map(|_| Event::new(EventKind::CpuSpike, Severity::Info, "e", "")).collect();
        db.add_events(&evs).unwrap();
        db.prune(7, 1000).unwrap();
        assert!(db.samples(0, i64::MAX, 10).unwrap().is_empty());
        assert_eq!(db.events(&EventQuery { limit: Some(5000), ..Default::default() }).unwrap().len(), 1000);
    }

    #[test]
    fn clearing_history_keeps_settings_and_restorable_items() {
        let db = Db::memory().unwrap();
        db.save_settings(&Settings { theme: "light".into(), ..Default::default() }).unwrap();
        db.add_events(&[Event::new(EventKind::CpuSpike, Severity::Info, "e", "")]).unwrap();
        db.put_quarantine(&QuarantineItem { id: "q".into(), batch: "b".into(), ts: 1, original: "o".into(), stored: "s".into(), size: 1, app: "a".into(), state: "held".into() }).unwrap();
        db.clear_history().unwrap();
        assert!(db.events(&Default::default()).unwrap().is_empty());
        assert_eq!(db.settings().theme, "light");
        assert_eq!(db.quarantine(Some("held")).unwrap().len(), 1);
    }
}
