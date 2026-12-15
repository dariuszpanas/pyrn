//! Multi-process ACID SQLite WAL Content-Addressed Test Result Cache (`feature = "cache"`).
//!
//! Design guarantees:
//! - Keyed strictly by 64-hex domain-separated BLAKE3 `pyrn.test-key.v3` keys (zero absolute paths),
//!   enabling verified cross-commit and cross-worktree cache hits across git worktrees and branches.
//! - Segregated by `(SlotRole::{Agent, Verify}, project_fp, env_fingerprint)` so interactive
//!   development runs never bleed into clean verification pools.
//! - `lookup_passing_hits` strictly serves ONLY `outcome == "passed"` rows (failed, errored,
//!   skipped, flaky, or tainted entries are never returned as cache hits).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rusqlite::{Connection, ErrorCode, OptionalExtension, params, types::Value};
use serde::{Deserialize, Serialize};

use crate::receipt::{MAX_CRASH_CAPSULE_BYTES, SlotRole, truncate_utf8_bytes};

/// Stored verification entry for one test node under a specific content-addressed key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedTestEntry {
    pub cache_key: String,
    pub role: SlotRole,
    pub project_fp: String,
    pub env_fingerprint: String,
    pub nodeid: String,
    pub outcome: String,
    pub duration_ms: f64,
    pub commit_sha: String,
    pub witness_128b: String,
    pub confidence_tier: String,
    pub created_at_epoch_s: i64,
    pub hit_count: i64,
}

/// Stored empty-collection certification for one test file under a specific selector/environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedEmptyCollectionEntry {
    pub cache_key: String,
    pub role: SlotRole,
    pub project_fp: String,
    pub collection_env_fp: String,
    pub file_path: String,
    pub deselected_count: usize,
    pub commit_sha: String,
    pub confidence_tier: String,
    pub created_at_epoch_s: i64,
    pub hit_count: i64,
}

/// Aggregate cache health statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub total_entries: i64,
    /// Sum of stored `test_cache.hit_count` values. `lookup_passing_hits` intentionally performs
    /// read-only lookups without updating `hit_count` to avoid serializing warm readers, so this
    /// remains `0` unless rows were populated with a non-zero count (`hits_tracked` is `false`).
    pub total_hits: i64,
    /// Whether `total_hits` is actively incremented on CAS test-result reads (`false` because
    /// `lookup_passing_hits` executes lock-free read-only queries without write-locking
    /// `test_cache.hit_count`; `empty_collection_hits` remains actively tracked).
    #[serde(default)]
    pub hits_tracked: bool,
    pub distinct_projects: i64,
    pub agent_entries: i64,
    pub verify_entries: i64,
    pub passed_entries: i64,
    pub failed_entries: i64,
    pub skipped_entries: i64,
    #[serde(default)]
    pub empty_collection_entries: i64,
    #[serde(default)]
    pub empty_collection_hits: i64,
}

/// SQLite WAL content-addressed test cache safe for concurrent multi-worktree access.
pub struct CasTestCache {
    conn: Connection,
}

impl CasTestCache {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create cache directory {}", parent.display())
            })?;
        }
        match Self::open_and_init(path) {
            Ok(cache) => Ok(cache),
            Err(err) if is_sqlite_corruption_error(&err) => {
                let quarantine_note = quarantine_corrupt_sqlite_files(path);
                eprintln!(
                    "pyrn warning: corrupt SQLite CAS cache at {} ({err}); {quarantine_note} and recreated cleanly",
                    path.display()
                );
                Self::open_and_init(path)
            }
            Err(err) => Err(err),
        }
    }

    fn open_and_init(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite cache {}", path.display()))?;
        // SQLite may silently fall back to a read-only handle. Let the
        // runner opt out before tests execute and try to persist results.
        anyhow::ensure!(!conn.is_readonly("main")?, "SQLite CAS cache is read-only");
        // CREATE TABLE IF NOT EXISTS silently accepts an incompatible table.
        // Refuse it before even changing the journal mode: the runner can
        // bypass an unavailable cache, but cannot undo a bad hit or a run
        // aborted by a failed insert after tests have already executed.
        validate_existing_tables(&conn)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        let cache = Self { conn };
        cache.init_schema()?;
        Ok(cache)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let cache = Self { conn };
        cache.init_schema()?;
        Ok(cache)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS test_cache (
                role TEXT NOT NULL,
                project_fp TEXT NOT NULL,
                env_fingerprint TEXT NOT NULL,
                cache_key TEXT NOT NULL,
                nodeid TEXT NOT NULL,
                outcome TEXT NOT NULL,
                duration_ms REAL NOT NULL,
                commit_sha TEXT NOT NULL,
                witness_128b TEXT NOT NULL,
                confidence_tier TEXT NOT NULL,
                created_at_epoch_s INTEGER NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (role, project_fp, env_fingerprint, cache_key)
            );
            CREATE INDEX IF NOT EXISTS idx_test_cache_nodeid
                ON test_cache (role, project_fp, nodeid);
            CREATE INDEX IF NOT EXISTS idx_test_cache_created
                ON test_cache (created_at_epoch_s);
            CREATE TABLE IF NOT EXISTS collection_empty_cache (
                role TEXT NOT NULL,
                project_fp TEXT NOT NULL,
                collection_env_fp TEXT NOT NULL,
                cache_key TEXT NOT NULL,
                file_path TEXT NOT NULL,
                deselected_count INTEGER NOT NULL DEFAULT 0,
                commit_sha TEXT NOT NULL,
                confidence_tier TEXT NOT NULL,
                created_at_epoch_s INTEGER NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (role, project_fp, collection_env_fp, cache_key)
            );
            CREATE INDEX IF NOT EXISTS idx_collection_empty_file
                ON collection_empty_cache (role, project_fp, file_path);
            CREATE INDEX IF NOT EXISTS idx_collection_empty_created
                ON collection_empty_cache (created_at_epoch_s);
            "#,
        )?;
        Ok(())
    }

    /// Insert or update a batch of verified test outcomes inside one ACID SQLite transaction.
    /// Callers must only seed non-tainted tests; `put_passing_batch` enforces `outcome == "passed"`.
    pub fn put_batch(&mut self, entries: &[CachedTestEntry]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let now = now_epoch_s();
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                r#"
                INSERT INTO test_cache (
                    role, project_fp, env_fingerprint, cache_key, nodeid,
                    outcome, duration_ms, commit_sha, witness_128b,
                    confidence_tier, created_at_epoch_s, hit_count
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(role, project_fp, env_fingerprint, cache_key) DO UPDATE SET
                    outcome = excluded.outcome,
                    duration_ms = excluded.duration_ms,
                    commit_sha = excluded.commit_sha,
                    witness_128b = excluded.witness_128b,
                    confidence_tier = excluded.confidence_tier,
                    created_at_epoch_s = excluded.created_at_epoch_s
                "#,
            )?;
            for e in entries {
                let witness = truncate_utf8_bytes(&e.witness_128b, MAX_CRASH_CAPSULE_BYTES);
                let ts = if e.created_at_epoch_s > 0 {
                    e.created_at_epoch_s
                } else {
                    now
                };
                stmt.execute(params![
                    e.role.as_str(),
                    e.project_fp,
                    e.env_fingerprint,
                    e.cache_key,
                    e.nodeid,
                    e.outcome,
                    e.duration_ms,
                    e.commit_sha,
                    witness,
                    e.confidence_tier,
                    ts,
                    e.hit_count,
                ])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    /// Insert ONLY entries with `outcome == "passed"`, silently ignoring failed/skipped/flaky rows.
    pub fn put_passing_batch(&mut self, entries: &[CachedTestEntry]) -> Result<usize> {
        let passing: Vec<CachedTestEntry> = entries
            .iter()
            .filter(|e| e.outcome == "passed")
            .cloned()
            .collect();
        self.put_batch(&passing)
    }

    /// Look up one test's cache entry under `(role, project_fp, env_fingerprint, cache_key)`.
    pub fn lookup(
        &self,
        role: SlotRole,
        project_fp: &str,
        env_fingerprint: &str,
        cache_key: &str,
    ) -> Result<Option<CachedTestEntry>> {
        let row = self
            .conn
            .query_row(
                r#"
                SELECT role, project_fp, env_fingerprint, cache_key, nodeid,
                       outcome, duration_ms, commit_sha, witness_128b,
                       confidence_tier, created_at_epoch_s, hit_count
                FROM test_cache
                WHERE role = ?1 AND project_fp = ?2 AND env_fingerprint = ?3 AND cache_key = ?4
                "#,
                params![role.as_str(), project_fp, env_fingerprint, cache_key],
                row_to_entry,
            )
            .optional()?;
        Ok(row)
    }

    /// Batch read-only lookup returning ONLY verified passing (`outcome = 'passed'`) cache hits.
    ///
    /// Executes lock-free chunked `SELECT ... IN (...)` queries without opening a SQLite write
    /// transaction (ignoring `record_hits` to avoid serializing warm readers on `UPDATE hit_count`).
    /// Failed, skipped, errored, or flaky rows are NEVER returned.
    pub fn lookup_passing_hits(
        &mut self,
        role: SlotRole,
        project_fp: &str,
        env_fingerprint: &str,
        keys: &[String],
        _record_hits: bool,
    ) -> Result<BTreeMap<String, CachedTestEntry>> {
        const CHUNK_SIZE: usize = 500;
        let mut found = BTreeMap::new();
        if keys.is_empty() {
            return Ok(found);
        }
        let role_str = role.as_str();
        for chunk in keys.chunks(CHUNK_SIZE) {
            let mut sql = String::from(
                "SELECT role, project_fp, env_fingerprint, cache_key, nodeid, \
                 outcome, duration_ms, commit_sha, witness_128b, \
                 confidence_tier, created_at_epoch_s, hit_count \
                 FROM test_cache \
                 WHERE role = ?1 AND project_fp = ?2 AND env_fingerprint = ?3 \
                   AND outcome = 'passed' AND cache_key IN (",
            );
            for idx in 0..chunk.len() {
                if idx > 0 {
                    sql.push(',');
                }
                sql.push('?');
                sql.push_str(&(idx + 4).to_string());
            }
            sql.push(')');

            let mut bind_vals: Vec<Value> = Vec::with_capacity(chunk.len() + 3);
            bind_vals.push(Value::Text(role_str.to_owned()));
            bind_vals.push(Value::Text(project_fp.to_owned()));
            bind_vals.push(Value::Text(env_fingerprint.to_owned()));
            for key in chunk {
                bind_vals.push(Value::Text(key.clone()));
            }

            let mut stmt = self.conn.prepare_cached(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(bind_vals), row_to_entry)?;
            for row in rows {
                let entry = row?;
                if entry.outcome == "passed" {
                    found.insert(entry.cache_key.clone(), entry);
                }
            }
        }
        Ok(found)
    }

    /// Find prior Verify passes for a single exact node. These are candidates,
    /// never hits. The caller must authenticate each witness against the current
    /// dependency projection and recheck its live inputs before reuse.
    pub fn item_check_candidates(
        &self,
        project_fp: &str,
        env_fingerprint: &str,
        nodeid: &str,
    ) -> Result<Vec<CachedTestEntry>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT role, project_fp, env_fingerprint, cache_key, nodeid,
                    outcome, duration_ms, commit_sha, witness_128b,
                    confidence_tier, created_at_epoch_s, hit_count
             FROM test_cache
             WHERE role='verify' AND project_fp=?1 AND nodeid=?2 AND env_fingerprint=?3
               AND outcome='passed' AND confidence_tier='strict_impacted'
               AND witness_128b GLOB 'input1:*'
             ORDER BY created_at_epoch_s DESC, rowid DESC LIMIT 8",
        )?;
        let rows = stmt.query_map(params![project_fp, nodeid, env_fingerprint], row_to_entry)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Insert or update a batch of verified empty-collection file entries inside one ACID transaction.
    pub fn put_empty_collection_batch(
        &mut self,
        entries: &[CachedEmptyCollectionEntry],
    ) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let now = now_epoch_s();
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                r#"
                INSERT INTO collection_empty_cache (
                    role, project_fp, collection_env_fp, cache_key, file_path,
                    deselected_count, commit_sha, confidence_tier, created_at_epoch_s, hit_count
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                ON CONFLICT(role, project_fp, collection_env_fp, cache_key) DO UPDATE SET
                    file_path = excluded.file_path,
                    deselected_count = excluded.deselected_count,
                    commit_sha = excluded.commit_sha,
                    confidence_tier = excluded.confidence_tier,
                    created_at_epoch_s = excluded.created_at_epoch_s
                "#,
            )?;
            for e in entries {
                let ts = if e.created_at_epoch_s > 0 {
                    e.created_at_epoch_s
                } else {
                    now
                };
                let deselected = i64::try_from(e.deselected_count).unwrap_or(i64::MAX);
                stmt.execute(params![
                    e.role.as_str(),
                    e.project_fp,
                    e.collection_env_fp,
                    e.cache_key,
                    e.file_path,
                    deselected,
                    e.commit_sha,
                    e.confidence_tier,
                    ts,
                    e.hit_count,
                ])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    /// Batch lookup returning verified empty-collection hits under
    /// `(role, project_fp, collection_env_fp, cache_key)` and optionally bumping `hit_count`.
    /// Performs lock-free reads first and only opens a write transaction when `record_hits` is
    /// requested and at least one hit was found.
    pub fn lookup_empty_collection_hits(
        &mut self,
        role: SlotRole,
        project_fp: &str,
        collection_env_fp: &str,
        keys: &[String],
        record_hits: bool,
    ) -> Result<BTreeMap<String, CachedEmptyCollectionEntry>> {
        let mut found = BTreeMap::new();
        if keys.is_empty() {
            return Ok(found);
        }
        {
            let mut select_stmt = self.conn.prepare_cached(
                r#"
                SELECT role, project_fp, collection_env_fp, cache_key, file_path,
                       deselected_count, commit_sha, confidence_tier, created_at_epoch_s, hit_count
                FROM collection_empty_cache
                WHERE role = ?1 AND project_fp = ?2 AND collection_env_fp = ?3 AND cache_key = ?4
                "#,
            )?;
            for key in keys {
                if let Some(entry) = select_stmt
                    .query_row(
                        params![role.as_str(), project_fp, collection_env_fp, key],
                        row_to_empty_collection_entry,
                    )
                    .optional()?
                {
                    found.insert(key.clone(), entry);
                }
            }
        }
        if record_hits && !found.is_empty() {
            let tx = self.conn.transaction()?;
            {
                let mut bump_stmt = tx.prepare_cached(
                    r#"
                    UPDATE collection_empty_cache
                    SET hit_count = hit_count + 1
                    WHERE role = ?1 AND project_fp = ?2 AND collection_env_fp = ?3 AND cache_key = ?4
                    "#,
                )?;
                for key in found.keys() {
                    bump_stmt.execute(params![
                        role.as_str(),
                        project_fp,
                        collection_env_fp,
                        key
                    ])?;
                }
            }
            tx.commit()?;
        }
        Ok(found)
    }

    /// Delete cache entries older than `max_age_days` days (or all entries if `max_age_days == 0`)
    /// across both `test_cache` and `collection_empty_cache`. Returns total rows pruned.
    pub fn prune_older_than_days(
        &mut self,
        max_age_days: u64,
        role_filter: Option<SlotRole>,
    ) -> Result<usize> {
        let cutoff = if max_age_days == 0 {
            i64::MAX
        } else {
            let delta = i64::try_from(max_age_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
            now_epoch_s().saturating_sub(delta)
        };
        let tx = self.conn.transaction()?;
        let removed = match role_filter {
            Some(role) => {
                let r1 = tx.execute(
                    "DELETE FROM test_cache WHERE created_at_epoch_s <= ?1 AND role = ?2",
                    params![cutoff, role.as_str()],
                )?;
                let r2 = tx.execute(
                    "DELETE FROM collection_empty_cache WHERE created_at_epoch_s <= ?1 AND role = ?2",
                    params![cutoff, role.as_str()],
                )?;
                r1 + r2
            }
            None => {
                let r1 = tx.execute(
                    "DELETE FROM test_cache WHERE created_at_epoch_s <= ?1",
                    params![cutoff],
                )?;
                let r2 = tx.execute(
                    "DELETE FROM collection_empty_cache WHERE created_at_epoch_s <= ?1",
                    params![cutoff],
                )?;
                r1 + r2
            }
        };
        tx.commit()?;
        Ok(removed)
    }

    /// Return aggregate health statistics for `pyrn cache status`.
    pub fn stats(&self) -> Result<CacheStats> {
        let (empty_entries, empty_hits): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(hit_count), 0) FROM collection_empty_cache",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let row = self.conn.query_row(
            r#"
            SELECT
                COUNT(*),
                COALESCE(SUM(hit_count), 0),
                COUNT(DISTINCT project_fp),
                COALESCE(SUM(CASE WHEN role = 'agent' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN role = 'verify' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN outcome = 'passed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN outcome = 'failed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN outcome = 'skipped' THEN 1 ELSE 0 END), 0)
            FROM test_cache
            "#,
            [],
            |r| {
                Ok(CacheStats {
                    total_entries: r.get(0)?,
                    total_hits: r.get(1)?,
                    hits_tracked: false,
                    distinct_projects: r.get(2)?,
                    agent_entries: r.get(3)?,
                    verify_entries: r.get(4)?,
                    passed_entries: r.get(5)?,
                    failed_entries: r.get(6)?,
                    skipped_entries: r.get(7)?,
                    empty_collection_entries: empty_entries,
                    empty_collection_hits: empty_hits,
                })
            },
        )?;
        Ok(row)
    }
}

fn validate_existing_tables(conn: &Connection) -> Result<()> {
    let mut columns = conn.prepare(
        r#"SELECT name, type, "notnull", pk, hidden FROM pragma_table_xinfo(?1) ORDER BY cid"#,
    )?;
    for (table, schema) in [
        (
            "test_cache",
            "role project_fp env_fingerprint cache_key nodeid outcome duration_ms \
             commit_sha witness_128b confidence_tier created_at_epoch_s hit_count",
        ),
        (
            "collection_empty_cache",
            "role project_fp collection_env_fp cache_key file_path deselected_count \
             commit_sha confidence_tier created_at_epoch_s hit_count",
        ),
    ] {
        let mut rows = columns.query([table])?;
        let mut expected = schema.split_ascii_whitespace();
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let ty = match name.as_str() {
                "duration_ms" => "REAL",
                "created_at_epoch_s" | "hit_count" | "deselected_count" => "INTEGER",
                _ => "TEXT",
            };
            // Both tables use their first four columns, in order, as the
            // composite key for partitioned reads and ON CONFLICT writes.
            let pk = if count < 4 { count + 1 } else { 0 };
            anyhow::ensure!(
                expected.next() == Some(name.as_str())
                    && row.get::<_, String>(1)?.eq_ignore_ascii_case(ty)
                    && row.get::<_, bool>(2)?
                    && row.get::<_, i32>(3)? == pk
                    && row.get::<_, i32>(4)? == 0,
                "incompatible SQLite CAS schema for {table}"
            );
            count += 1;
        }
        // A new cache, or one predating empty-collection caching, is
        // initialized additively by init_schema.
        anyhow::ensure!(
            count == 0 || expected.next().is_none(),
            "incomplete SQLite CAS schema for {table}"
        );
    }
    Ok(())
}

fn row_to_empty_collection_entry(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<CachedEmptyCollectionEntry> {
    let role_s: String = r.get(0)?;
    let role = SlotRole::parse(&role_s).unwrap_or(SlotRole::Agent);
    let deselected_raw: i64 = r.get(5)?;
    Ok(CachedEmptyCollectionEntry {
        role,
        project_fp: r.get(1)?,
        collection_env_fp: r.get(2)?,
        cache_key: r.get(3)?,
        file_path: r.get(4)?,
        deselected_count: usize::try_from(deselected_raw.max(0)).unwrap_or(0),
        commit_sha: r.get(6)?,
        confidence_tier: r.get(7)?,
        created_at_epoch_s: r.get(8)?,
        hit_count: r.get(9)?,
    })
}

fn row_to_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<CachedTestEntry> {
    let role_s: String = r.get(0)?;
    let role = SlotRole::parse(&role_s).unwrap_or(SlotRole::Agent);
    Ok(CachedTestEntry {
        role,
        project_fp: r.get(1)?,
        env_fingerprint: r.get(2)?,
        cache_key: r.get(3)?,
        nodeid: r.get(4)?,
        outcome: r.get(5)?,
        duration_ms: r.get(6)?,
        commit_sha: r.get(7)?,
        witness_128b: r.get(8)?,
        confidence_tier: r.get(9)?,
        created_at_epoch_s: r.get(10)?,
        hit_count: r.get(11)?,
    })
}

fn is_sqlite_corruption_error(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(rusqlite::Error::SqliteFailure(sqlite_err, _)) =
            cause.downcast_ref::<rusqlite::Error>()
            && matches!(
                sqlite_err.code,
                ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt
            )
        {
            return true;
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("not a database")
        || msg.contains("database disk image is malformed")
        || msg.contains("file is encrypted or is not a database")
}

fn append_os_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn quarantine_corrupt_sqlite_files(path: &Path) -> String {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let quarantine = append_os_suffix(path, &format!(".corrupt.{}.{ts_ms}", std::process::id()));
    for sidecar in ["-wal", "-shm"] {
        let side_path = append_os_suffix(path, sidecar);
        if side_path.exists() {
            let _ = std::fs::remove_file(&side_path);
        }
    }
    if path.exists() {
        if std::fs::rename(path, &quarantine).is_ok() {
            return format!("quarantined to {}", quarantine.display());
        }
        let _ = std::fs::remove_file(path);
        return "removed corrupt cache file".to_owned();
    }
    "cleared corrupt cache state".to_owned()
}

fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = "test_aliases.py::test_fields";

    fn candidate(id: i64) -> CachedTestEntry {
        CachedTestEntry {
            cache_key: format!("{id:064x}"),
            role: SlotRole::Verify,
            project_fp: "project".to_owned(),
            env_fingerprint: "env".to_owned(),
            nodeid: NODE.to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            commit_sha: "abc".to_owned(),
            witness_128b: format!("input1:{}:{}", "a".repeat(56), "b".repeat(64)),
            confidence_tier: "strict_impacted".to_owned(),
            created_at_epoch_s: id,
            hit_count: 0,
        }
    }

    #[test]
    fn readonly_cache_is_unavailable_before_any_results_are_written() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cas_cache.sqlite3");
        drop(CasTestCache::open(&path).unwrap());
        let original = std::fs::metadata(&path).unwrap().permissions();
        let mut readonly = original.clone();
        readonly.set_readonly(true);
        std::fs::set_permissions(&path, readonly).unwrap();
        // A privileged test process may still be able to write this file.
        let writable = std::fs::OpenOptions::new().write(true).open(&path).is_ok();
        let result = CasTestCache::open(&path);
        std::fs::set_permissions(&path, original).unwrap();
        if !writable {
            assert!(
                result.is_err(),
                "a read-only cache cannot accept new results"
            );
        }
        assert!(CasTestCache::open(&path).is_ok());
    }

    #[test]
    fn incompatible_cache_tables_are_rejected_without_modifying_the_database() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cas_cache.sqlite3");
        // Enough columns to create both indexes, but not enough for a lookup.
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE test_cache(role TEXT NOT NULL, project_fp TEXT NOT NULL,
                    nodeid TEXT NOT NULL, created_at_epoch_s INTEGER NOT NULL);
                 INSERT INTO test_cache VALUES ('agent', 'project', 'preserve', 1);",
            )
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let error = CasTestCache::open(&path).err().unwrap();
        assert!(
            error.to_string().contains("schema for test_cache"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn missing_empty_cache_is_created_but_wrong_partition_key_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cas_cache.sqlite3");
        let mut cache = CasTestCache::open(&path).unwrap();
        cache.put_passing_batch(&[candidate(1)]).unwrap();
        cache
            .conn
            .execute_batch("DROP TABLE collection_empty_cache")
            .unwrap();
        drop(cache);

        let cache = CasTestCache::open(&path).unwrap();
        let stats = cache.stats().unwrap();
        assert_eq!(stats.total_entries, 1);
        assert_eq!(stats.empty_collection_entries, 0);
        let ddl: String = cache
            .conn
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name='collection_empty_cache'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        cache
            .conn
            .execute_batch("DROP TABLE collection_empty_cache")
            .unwrap();
        cache
            .conn
            .execute_batch(&ddl.replace(
                "PRIMARY KEY (role, project_fp,",
                "PRIMARY KEY (project_fp, role,",
            ))
            .unwrap();
        drop(cache);
        let before = std::fs::read(&path).unwrap();
        let error = CasTestCache::open(&path).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("schema for collection_empty_cache"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn item_check_candidates_require_the_exact_verify_partition_and_passing_node() {
        let mut cache = CasTestCache::open_in_memory().unwrap();
        cache
            .put_batch(&[
                candidate(1),
                CachedTestEntry {
                    role: SlotRole::Agent,
                    ..candidate(2)
                },
                CachedTestEntry {
                    project_fp: "other".to_owned(),
                    ..candidate(3)
                },
                CachedTestEntry {
                    env_fingerprint: "other".to_owned(),
                    ..candidate(4)
                },
                CachedTestEntry {
                    nodeid: format!("{NODE}[case]"),
                    ..candidate(5)
                },
                CachedTestEntry {
                    outcome: "failed".to_owned(),
                    ..candidate(6)
                },
                CachedTestEntry {
                    confidence_tier: "full_verified".to_owned(),
                    ..candidate(7)
                },
                CachedTestEntry {
                    witness_128b: "pass".to_owned(),
                    ..candidate(8)
                },
                CachedTestEntry {
                    witness_128b: "input2:legacy".to_owned(),
                    ..candidate(9)
                },
            ])
            .unwrap();
        let rows = cache.item_check_candidates("project", "env", NODE).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].cache_key, candidate(1).cache_key);
        assert_eq!(cache.stats().unwrap().total_hits, 0);

        // A fresh ordinary pass replaces the old witness at the same raw key.
        let mut updated = candidate(1);
        updated.witness_128b = "pass".to_owned();
        cache.put_passing_batch(&[updated]).unwrap();
        assert!(
            cache
                .item_check_candidates("project", "env", NODE)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn item_check_candidates_bound_history_and_break_timestamp_ties_by_recency() {
        let mut cache = CasTestCache::open_in_memory().unwrap();
        let mut history: Vec<_> = (1..=10).map(candidate).collect();
        // Three entries in the same second, including two inserted before older rows.
        history[0].created_at_epoch_s = 10;
        history[1].created_at_epoch_s = 10;
        cache.put_passing_batch(&history).unwrap();
        let rows = cache.item_check_candidates("project", "env", NODE).unwrap();
        let ids: Vec<_> = rows.into_iter().map(|row| row.cache_key).collect();
        assert_eq!(
            ids,
            [10, 2, 1, 9, 8, 7, 6, 5].map(|id| format!("{id:064x}"))
        );
    }
}
