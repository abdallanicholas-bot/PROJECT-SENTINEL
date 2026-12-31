//! Cleanup in three steps: preview, confirmation of exactly that preview, and quarantine.
use super::{
    catalog::{self, Rule},
    safety::{self, KnownDirs},
};
use crate::{
    db::{Db, QuarantineItem},
    error::{Error, Result},
    model::*,
    settings::Settings,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

pub const PLAN_TTL_MS: i64 = 15 * 60_000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanItem {
    pub rule_id: String,
    pub app: String,
    pub path: String,
    pub size: u64,
    pub modified: Millis,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub id: String,
    pub created: Millis,
    pub items: Vec<PlanItem>,
    pub total_size: u64,
    pub file_count: usize,
    pub rules: Vec<Rule>,
    /// Set when the files do not fit in quarantine and would have to be deleted for good.
    pub permanent_reason: Option<String>,
}

/// What the user confirmed. It has to match the plan exactly.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Confirmation {
    pub plan_id: String,
    pub confirmed: bool,
    pub file_count: usize,
    pub total_size: u64,
    /// The separate, additional confirmation for deletion without quarantine.
    pub allow_permanent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupResult {
    pub id: String,
    pub ts: Millis,
    /// `quarantine`, `permanent`, `purge` or `restore`.
    pub action: String,
    pub files: usize,
    pub size: u64,
    pub apps: Vec<String>,
    pub skipped: Vec<Skipped>,
    pub skipped_count: usize,
}

fn ms(t: SystemTime) -> Millis {
    t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

pub struct Cleaner<'a> {
    pub db: &'a Db,
    pub dirs: &'a KnownDirs,
    pub quarantine: &'a Path,
}

impl Cleaner<'_> {
    /// Lists exactly what would be affected. Nothing is changed.
    pub fn plan(&self, rule_ids: &[String], s: &Settings, running: &[String]) -> Result<Plan> {
        self.plan_at(rule_ids, s, running, SystemTime::now())
    }

    fn plan_at(&self, rule_ids: &[String], s: &Settings, running: &[String], now: SystemTime) -> Result<Plan> {
        let all = catalog::rules(self.dirs, s);
        let mut rules = vec![];
        for id in rule_ids {
            let r = all.iter().find(|r| &r.id == id).ok_or_else(|| Error::NotFound(format!("cleanup category {id}")))?;
            if let Some(p) = catalog::blocked_by(r, running) {
                return Err(Error::Invalid(format!("{} is running. Close it first, then try again ({p}).", r.app)));
            }
            rules.push(r.clone());
        }
        let mut items: Vec<PlanItem> = rules
            .iter()
            .flat_map(|r| {
                let (e, _) = catalog::entries(r, self.dirs, now);
                e.into_iter().map(|e| PlanItem { rule_id: r.id.clone(), app: r.app.clone(), path: e.path.to_string_lossy().into_owned(), size: e.size, modified: ms(e.modified) })
            })
            .collect();
        items.sort_by_key(|i| std::cmp::Reverse(i.size));
        let total: u64 = items.iter().map(|i| i.size).sum();
        let held: u64 = self.db.quarantine(Some("held"))?.iter().map(|q| q.size).sum();
        let cap = u64::from(s.quarantine_max_gb) << 30;
        let permanent_reason =
            (total + held > cap).then(|| format!("These files do not fit in quarantine, which is limited to {} GB. They would be deleted permanently and could not be restored.", s.quarantine_max_gb));
        Ok(Plan { id: uuid::Uuid::new_v4().to_string(), created: now_ms(), file_count: items.len(), total_size: total, items, rules, permanent_reason })
    }

    pub fn execute(&self, plan: &Plan, c: &Confirmation, running: &[String]) -> Result<CleanupResult> {
        if !c.confirmed || c.plan_id != plan.id {
            return Err(Error::ConfirmationRequired("review the preview and confirm it before cleaning up".into()));
        }
        if c.file_count != plan.file_count || c.total_size != plan.total_size {
            return Err(Error::ConfirmationRequired("the confirmation does not match the preview. Create a new preview.".into()));
        }
        if now_ms() - plan.created > PLAN_TTL_MS {
            return Err(Error::ConfirmationRequired("the preview is older than 15 minutes. Create a new preview.".into()));
        }
        let permanent = plan.permanent_reason.is_some();
        if permanent && !c.allow_permanent {
            return Err(Error::ConfirmationRequired("these files cannot be quarantined, so permanent deletion needs its own confirmation".into()));
        }
        let batch = uuid::Uuid::new_v4().to_string();
        let mut res =
            CleanupResult { id: batch.clone(), ts: now_ms(), action: if permanent { "permanent" } else { "quarantine" }.into(), files: 0, size: 0, apps: vec![], skipped: vec![], skipped_count: 0 };
        for item in &plan.items {
            let r = plan.rules.iter().find(|r| r.id == item.rule_id);
            let done = match r {
                None => Err(Error::Unsafe("the category is not part of this preview".into())),
                Some(r) if catalog::blocked_by(r, running).is_some() => Err(Error::Invalid(format!("{} was started in the meantime", r.app))),
                Some(r) => self.process(item, r, &batch, permanent),
            };
            match done {
                Ok(()) => {
                    res.files += 1;
                    res.size += item.size;
                    if !res.apps.contains(&item.app) {
                        res.apps.push(item.app.clone());
                    }
                }
                Err(e) => {
                    res.skipped_count += 1;
                    if res.skipped.len() < 200 {
                        res.skipped.push(Skipped { path: item.path.clone(), reason: e.to_string() });
                    }
                }
            }
        }
        self.db.put_cleanup(&res.id, res.ts, &res)?;
        self.db.add_events(&[Event::new(
            EventKind::CleanupRun,
            Severity::Info,
            format!("Cleanup moved {} files", res.files).replace("moved", if permanent { "deleted" } else { "quarantined" }),
            format!("{} from {}. {} files were skipped.", crate::engines::performance::bytes(res.size as f64), res.apps.join(", "), res.skipped_count),
        )])?;
        Ok(res)
    }

    fn process(&self, item: &PlanItem, rule: &Rule, batch: &str, permanent: bool) -> Result<()> {
        let path = PathBuf::from(&item.path);
        // Checked again now, because the file may have been replaced since the preview.
        let now = safety::check_file(&path, &rule.root, self.dirs, rule.cache_owned)?;
        if now.size != item.size || ms(now.modified) != item.modified {
            return Err(Error::Invalid("the file changed after the preview".into()));
        }
        if permanent {
            return Ok(fs::remove_file(&path)?);
        }
        let id = uuid::Uuid::new_v4().to_string();
        let dir = self.quarantine.join(batch);
        fs::create_dir_all(&dir)?;
        // The stored name has no extension, so quarantined programs cannot be started by accident.
        let stored = dir.join(&id);
        let mut q = QuarantineItem {
            id: id.clone(),
            batch: batch.into(),
            ts: now_ms(),
            original: item.path.clone(),
            stored: stored.to_string_lossy().into_owned(),
            size: item.size,
            app: item.app.clone(),
            state: "pending".into(),
        };
        // Recorded before the move: if the computer stops halfway, `recover` can tell what happened.
        self.db.put_quarantine(&q)?;
        if let Err(e) = move_file(&path, &stored) {
            self.db.forget_quarantine(&id)?;
            return Err(e);
        }
        q.state = "held".into();
        self.db.put_quarantine(&q)
    }

    /// Settles moves that were interrupted. Called at startup.
    pub fn recover(&self) -> Result<usize> {
        let pending = self.db.quarantine(Some("pending"))?;
        for mut q in pending.clone() {
            if Path::new(&q.stored).is_file() {
                q.state = "held".into();
                self.db.put_quarantine(&q)?;
            } else {
                self.db.forget_quarantine(&q.id)?;
            }
        }
        Ok(pending.len())
    }

    fn stored(&self, q: &QuarantineItem) -> Result<PathBuf> {
        let p = PathBuf::from(&q.stored);
        safety::check_syntax(&p)?;
        if !safety::is_inside(&p, self.quarantine) {
            return Err(Error::Unsafe("the quarantine record points outside the quarantine folder".into()));
        }
        let m = fs::symlink_metadata(&p).map_err(|_| Error::NotFound(format!("the quarantined copy of {}", q.original)))?;
        if safety::is_link(&m) || !m.is_file() {
            return Err(Error::Unsafe("the quarantined item is not a regular file".into()));
        }
        Ok(p)
    }

    pub fn restore(&self, ids: &[String]) -> Result<CleanupResult> {
        self.each(ids, "restore", |q| {
            let from = self.stored(q)?;
            let to = PathBuf::from(&q.original);
            safety::check_syntax(&to)?;
            if fs::symlink_metadata(&to).is_ok() {
                return Err(Error::Invalid("a file with the same name exists at the original location. It was not replaced.".into()));
            }
            let parent = to.parent().ok_or_else(|| Error::Invalid("the original folder is unknown".into()))?;
            // The nearest folder that still exists must not have become a link.
            for a in parent.ancestors() {
                if let Ok(m) = fs::symlink_metadata(a) {
                    if safety::is_link(&m) && safety::is_inside(a, &self.dirs.profile) {
                        return Err(Error::Unsafe("the original folder is now a link to another place".into()));
                    }
                }
            }
            fs::create_dir_all(parent)?;
            move_file(&from, &to)
        })
    }

    /// Permanently deletes quarantined files. The number of files must be confirmed.
    pub fn purge(&self, ids: &[String], confirmed_count: usize) -> Result<CleanupResult> {
        if ids.is_empty() || confirmed_count != ids.len() {
            return Err(Error::ConfirmationRequired("confirm how many files to delete permanently".into()));
        }
        self.each(ids, "purge", |q| Ok(fs::remove_file(self.stored(q)?)?))
    }

    fn each(&self, ids: &[String], action: &str, f: impl Fn(&QuarantineItem) -> Result<()>) -> Result<CleanupResult> {
        let held = self.db.quarantine(Some("held"))?;
        let mut res = CleanupResult { id: uuid::Uuid::new_v4().to_string(), ts: now_ms(), action: action.into(), files: 0, size: 0, apps: vec![], skipped: vec![], skipped_count: 0 };
        for id in ids {
            let Some(q) = held.iter().find(|q| &q.id == id) else {
                res.skipped.push(Skipped { path: id.clone(), reason: "This item is not in quarantine.".into() });
                continue;
            };
            match f(q) {
                Ok(()) => {
                    self.db.put_quarantine(&QuarantineItem { state: if action == "purge" { "purged" } else { "restored" }.into(), ..q.clone() })?;
                    res.files += 1;
                    res.size += q.size;
                    if !res.apps.contains(&q.app) {
                        res.apps.push(q.app.clone());
                    }
                    // Only succeeds when the batch folder is empty.
                    if let Some(d) = Path::new(&q.stored).parent() {
                        let _ = fs::remove_dir(d);
                    }
                }
                Err(e) => res.skipped.push(Skipped { path: q.original.clone(), reason: e.to_string() }),
            }
        }
        res.skipped_count = res.skipped.len();
        self.db.put_cleanup(&res.id, res.ts, &res)?;
        Ok(res)
    }
}

/// "Another drive", and the reasons for which a file cannot be moved right now.
const OTHER_DRIVE: i32 = if cfg!(windows) { 17 } else { 18 };
const BUSY: &[i32] = if cfg!(windows) { &[5, 32, 33] } else { &[1, 13, 16, 26] };

/// Moves a file without ever overwriting. Across drives it copies, verifies, then removes.
fn move_file(from: &Path, to: &Path) -> Result<()> {
    if fs::symlink_metadata(to).is_ok() {
        return Err(Error::Invalid("the destination already exists".into()));
    }
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(OTHER_DRIVE) => {
            fs::copy(from, to)?;
            if hash(from)? != hash(to)? {
                fs::remove_file(to)?;
                return Err(Error::Invalid("the copy did not match the original".into()));
            }
            if let Err(e) = fs::remove_file(from) {
                fs::remove_file(to)?;
                return Err(e.into());
            }
            Ok(())
        }
        Err(e) if e.raw_os_error().is_some_and(|c| BUSY.contains(&c)) => Err(Error::Invalid("the file is in use or protected".into())),
        Err(e) => Err(e.into()),
    }
}

pub fn hash(p: &Path) -> Result<blake3::Hash> {
    let mut h = blake3::Hasher::new();
    std::io::copy(&mut fs::File::open(p)?, &mut h)?;
    Ok(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::{super::safety::tests::*, *};

    /// The Discord cache, and the name of its program.
    const CACHE: &str = if cfg!(windows) { "discord.exe:Cache" } else { "discord:Cache" };
    const PROGRAM: &str = if cfg!(windows) { "Discord.exe" } else { "Discord" };

    struct Env {
        _t: tempfile::TempDir,
        dirs: KnownDirs,
        db: Db,
        q: PathBuf,
    }
    impl Env {
        fn new() -> Self {
            let (t, dirs) = sandbox();
            Self { q: dirs.local.join(rel(r"Sentinel\quarantine")), db: Db::memory().unwrap(), dirs, _t: t }
        }
        fn c(&self) -> Cleaner<'_> {
            Cleaner { db: &self.db, dirs: &self.dirs, quarantine: &self.q }
        }
        fn cache(&self, name: &str, n: usize) -> PathBuf {
            file(&self.dirs.roaming.join(rel(r"discord\Cache")).join(rel(name)), n)
        }
        fn plan(&self) -> Plan {
            self.c().plan(&[CACHE.into()], &Settings::default(), &[]).unwrap()
        }
        fn count(&self, state: &str) -> usize {
            self.db.quarantine(Some(state)).unwrap().len()
        }
    }
    fn yes(p: &Plan) -> Confirmation {
        Confirmation { plan_id: p.id.clone(), confirmed: true, file_count: p.file_count, total_size: p.total_size, allow_permanent: false }
    }

    #[test]
    fn preview_changes_nothing_and_matches_what_is_cleaned() {
        let e = Env::new();
        let (a, b) = (e.cache("f_1", 100), e.cache(r"d\f_2", 50));
        let p = e.plan();
        assert_eq!((p.file_count, p.total_size), (2, 150));
        assert!(a.exists() && b.exists() && e.count("held") == 0);
        let r = e.c().execute(&p, &yes(&p), &[]).unwrap();
        assert_eq!((r.files, r.size, r.skipped_count), (2, 150, 0));
        assert!(!a.exists() && !b.exists() && e.count("held") == 2);
        assert_eq!(e.db.cleanups::<CleanupResult>().unwrap().len(), 1);
    }

    #[test]
    fn nothing_happens_without_an_exact_confirmation() {
        let e = Env::new();
        let a = e.cache("f_1", 100);
        let p = e.plan();
        for c in [
            Confirmation::default(),
            Confirmation { confirmed: false, ..yes(&p) },
            Confirmation { plan_id: "other".into(), ..yes(&p) },
            Confirmation { file_count: 5, ..yes(&p) },
            Confirmation { total_size: 1, ..yes(&p) },
        ] {
            assert!(matches!(e.c().execute(&p, &c, &[]), Err(Error::ConfirmationRequired(_))));
        }
        let mut old = p.clone();
        old.created -= PLAN_TTL_MS + 1;
        assert!(e.c().execute(&old, &yes(&old), &[]).is_err());
        assert!(a.exists());
    }

    #[test]
    fn quarantined_files_can_be_restored_unchanged() {
        let e = Env::new();
        let a = e.cache("f_1", 100);
        let p = e.plan();
        e.c().execute(&p, &yes(&p), &[]).unwrap();
        let ids: Vec<String> = e.db.quarantine(Some("held")).unwrap().into_iter().map(|q| q.id).collect();
        fs::remove_dir(a.parent().unwrap()).unwrap();
        assert_eq!(e.c().restore(&ids).unwrap().files, 1);
        assert_eq!(fs::read(&a).unwrap(), vec![7u8; 100]);
        assert_eq!(e.count("held"), 0);
        assert_eq!(e.c().restore(&ids).unwrap().files, 0, "restoring twice does nothing");
    }

    #[test]
    fn restore_never_overwrites_a_newer_file() {
        let e = Env::new();
        let a = e.cache("f_1", 100);
        let p = e.plan();
        e.c().execute(&p, &yes(&p), &[]).unwrap();
        fs::write(&a, "new").unwrap();
        let ids: Vec<String> = e.db.quarantine(Some("held")).unwrap().into_iter().map(|q| q.id).collect();
        let r = e.c().restore(&ids).unwrap();
        assert_eq!((r.files, r.skipped_count), (0, 1));
        assert_eq!(fs::read(&a).unwrap(), b"new");
        assert_eq!(e.count("held"), 1);
    }

    #[test]
    fn files_that_changed_or_became_links_are_skipped() {
        let e = Env::new();
        let (a, b, c) = (e.cache("a", 10), e.cache(r"dir\b", 10), e.cache("c", 10));
        let secret = file(&e.dirs.profile.join(rel(r"Documents\b")), 10);
        let p = e.plan();
        fs::write(&a, "changed").unwrap();
        // The folder is swapped for a junction between preview and confirmation.
        fs::remove_file(&b).unwrap();
        fs::remove_dir(b.parent().unwrap()).unwrap();
        junction(b.parent().unwrap(), secret.parent().unwrap());
        let r = e.c().execute(&p, &yes(&p), &[]).unwrap();
        assert_eq!((r.files, r.skipped_count), (1, 2));
        assert!(a.exists() && secret.exists() && !c.exists());
    }

    #[test]
    fn failures_leave_the_database_consistent() {
        let e = Env::new();
        let b = e.cache("b", 10);
        #[cfg(windows)]
        use std::os::windows::fs::OpenOptionsExt;
        #[cfg(windows)]
        let (a, p) = (e.cache("a", 10), e.plan());
        // A folder that may not be changed keeps its files, like a program that has them open does on Windows.
        #[cfg(unix)]
        let (a, p) = {
            use std::os::unix::fs::PermissionsExt;
            let locked = e.cache(r"locked\c", 10);
            let p = e.plan();
            fs::set_permissions(locked.parent().unwrap(), fs::Permissions::from_mode(0o555)).unwrap();
            (locked, p)
        };
        #[cfg(windows)]
        let lock = fs::OpenOptions::new().read(true).share_mode(1).open(&a).unwrap();
        let r = e.c().execute(&p, &yes(&p), &[]).unwrap();
        assert_eq!((r.files, r.skipped_count), (1, 1));
        assert!(r.skipped[0].reason.contains("in use"));
        #[cfg(windows)]
        drop(lock);
        #[cfg(unix)]
        fs::set_permissions(a.parent().unwrap(), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        assert!(a.exists() && !b.exists());
        assert_eq!((e.count("held"), e.count("pending")), (1, 0));
        assert!(e.db.integrity_ok().unwrap());
    }

    #[test]
    fn interrupted_moves_are_recovered() {
        let e = Env::new();
        let stored = file(&e.q.join(rel(r"b\1")), 5);
        let q = |id: &str, stored: &Path| QuarantineItem {
            id: id.into(),
            batch: "b".into(),
            ts: 1,
            original: r"C:\x".into(),
            stored: stored.to_string_lossy().into(),
            size: 5,
            app: "A".into(),
            state: "pending".into(),
        };
        e.db.put_quarantine(&q("moved", &stored)).unwrap();
        e.db.put_quarantine(&q("never", &e.q.join(rel(r"b\2")))).unwrap();
        assert_eq!(e.c().recover().unwrap(), 2);
        let all = e.db.quarantine(None).unwrap();
        assert_eq!((all.len(), all[0].id.as_str(), all[0].state.as_str()), (1, "moved", "held"));
    }

    #[test]
    fn purge_needs_a_matching_count_and_stays_in_quarantine() {
        let e = Env::new();
        e.cache("a", 10);
        let p = e.plan();
        e.c().execute(&p, &yes(&p), &[]).unwrap();
        let id = e.db.quarantine(Some("held")).unwrap()[0].id.clone();
        assert!(matches!(e.c().purge(std::slice::from_ref(&id), 0), Err(Error::ConfirmationRequired(_))));
        // A tampered record cannot be used to delete something else.
        let victim = file(&e.dirs.profile.join(rel(r"Documents\v")), 1);
        e.db.put_quarantine(&QuarantineItem {
            id: "evil".into(),
            batch: "b".into(),
            ts: 1,
            original: "x".into(),
            stored: victim.to_string_lossy().into(),
            size: 1,
            app: "A".into(),
            state: "held".into(),
        })
        .unwrap();
        let r = e.c().purge(&["evil".into(), id], 2).unwrap();
        assert_eq!((r.files, r.skipped_count), (1, 1));
        assert!(victim.exists());
    }

    #[test]
    fn oversized_cleanups_need_a_second_confirmation() {
        let e = Env::new();
        let a = e.cache("a", 10);
        e.db.put_quarantine(&QuarantineItem { id: "big".into(), batch: "b".into(), ts: 1, original: "x".into(), stored: "y".into(), size: 11 << 30, app: "A".into(), state: "held".into() }).unwrap();
        let p = e.plan();
        assert!(p.permanent_reason.is_some());
        assert!(matches!(e.c().execute(&p, &yes(&p), &[]), Err(Error::ConfirmationRequired(_))));
        assert!(a.exists());
        let r = e.c().execute(&p, &Confirmation { allow_permanent: true, ..yes(&p) }, &[]).unwrap();
        assert_eq!((r.action.as_str(), r.files), ("permanent", 1));
        assert!(!a.exists());
    }

    #[test]
    fn running_programs_block_their_cache() {
        let e = Env::new();
        let a = e.cache("a", 10);
        let ids = [CACHE.to_string()];
        assert!(e.c().plan(&ids, &Settings::default(), &[PROGRAM.into()]).is_err());
        let p = e.plan();
        let r = e.c().execute(&p, &yes(&p), &[PROGRAM.into()]).unwrap();
        assert_eq!((r.files, r.skipped_count), (0, 1));
        assert!(a.exists());
        assert!(e.c().plan(&["made-up".into()], &Settings::default(), &[]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn documents_are_never_part_of_a_plan() {
        let e = Env::new();
        for f in ["cv.pdf", "a.docx", "b.png", "c.sav", "d.zip"] {
            file(&e.dirs.temp.join(f), 10);
        }
        file(&e.dirs.temp.join("junk.tmp"), 10);
        file(&e.dirs.profile.join(r"Documents\old.tmp"), 10);
        file(&e.dirs.profile.join(r"Downloads\old.tmp"), 10);
        let p = e.c().plan_at(&["temp".into()], &Settings::default(), &[], SystemTime::now() + std::time::Duration::from_secs(900 * 86_400)).unwrap();
        assert_eq!(p.items.iter().map(|i| i.path.rsplit('\\').next().unwrap()).collect::<Vec<_>>(), ["junk.tmp"]);
    }
}
