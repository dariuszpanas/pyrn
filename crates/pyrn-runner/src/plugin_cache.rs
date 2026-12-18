//! Content-verified on-disk + in-process cache (`pyrn.plugin-summary.v1`) for external `pytest11`
//! entry-point discovery and recursive `ConftestFixtureSummary` static plugin inspection (#194).
//!
//! # Soundness & Security Invariants
//! - **Fail-closed on every error**: missing, truncated, malformed, schema-mismatched,
//!   digest-mismatched, oversized (`> 16 MiB`), symlinked, foreign-owned, or
//!   group/world-accessible (`mode & 0o077 != 0` on Unix) cache files or directories (or
//!   unwritable/read-only cache directories) silently trigger a fresh recomputation without
//!   returning an error.
//! - **No mtime-only trust**: verify size, write time, change time and file identity
//!   outside a 2-second recency guard. On Windows, only local NTFS files
//!   with handle-based metadata qualify. All other cases fall back to BLAKE3.
//! - **Symlink & shadowing resistance**: every positive probe records its canonical path; every
//!   negative file probe is verified still absent (`NotFound`/`NotADirectory` or non-file) and
//!   every negative directory probe is verified still non-directory (`NotFound`/`NotADirectory`
//!   or non-dir), failing closed on `PermissionDenied`. Entry-point caches always re-list
//!   `.dist-info`/`.egg-info`/`.egg` children in each search dir (failing closed on mid-iteration
//!   I/O errors) so added, removed, or renamed distributions invalidate immediately.
//! - **Atomic writes**: cache files are persisted via exclusive CSPRNG-named temp files with
//!   owner-only `0600` permissions on Unix (`write_private_file_atomic`), refusing to follow or
//!   overwrite symlinked cache files.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::discovery::ConftestFixtureSummary;
use crate::isolation::clean_canonical_path;

/// Versioned schema identifier written into every plugin-summary cache envelope.
pub(crate) const PLUGIN_SUMMARY_SCHEMA: &str = "pyrn.plugin-summary.v1";

/// Subdirectory created beneath the resolved pyrn cache root.
pub(crate) const PLUGIN_CACHE_SUBDIR: &str = "plugin-summary-v1";

/// Bump whenever static plugin fixture analysis semantics change.
const ANALYZER_REVISION: u32 = 3;

/// Hard upper bound on serialized cache file size accepted from disk (16 MiB).
const MAX_CACHE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Hard upper bound on recorded proof entries per cache artifact.
const MAX_PROOF_ENTRIES: usize = 16_384;

/// Cap on in-process cached entry-point listings.
const MAX_MEM_EP_ENTRIES: usize = 64;

/// Cap on in-process cached external plugin summaries.
const MAX_MEM_PLUGIN_ENTRIES: usize = 256;

/// Minimum age (2 seconds) before Unix `(size, mtime_ns, ctime_ns, dev/ino)` may skip hashing.
const MTIME_RECENCY_GUARD_NS: i128 = 2_000_000_000;

/// Per-invocation cache hit/miss counters returned by test/diagnostic helpers (zero shared global
/// counter cross-talk across parallel tests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PluginCacheCounters {
    pub ep_hits: usize,
    pub ep_misses: usize,
    pub plugin_hits: usize,
    pub plugin_misses: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileProof {
    pub(crate) path: String,
    pub(crate) canon_path: String,
    pub(crate) size: u64,
    pub(crate) mtime_ns: i128,
    pub(crate) ctime_ns: i128,
    pub(crate) extra_id: u64,
    pub(crate) racily_clean: bool,
    pub(crate) blake3_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DistDirListing {
    pub(crate) dir: String,
    pub(crate) readable: bool,
    pub(crate) entries: Vec<(String, bool)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryPointsCachePayload {
    pub(crate) search_dirs: Vec<String>,
    pub(crate) dir_listings: Vec<DistDirListing>,
    pub(crate) ep_files: Vec<FileProof>,
    pub(crate) duplicate_ep_probes: Vec<(String, String)>,
    pub(crate) missing_ep_files: Vec<String>,
    pub(crate) entries: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PluginSummaryCachePayload {
    pub(crate) plug: String,
    pub(crate) is_ext_plugin: bool,
    pub(crate) target_path: String,
    pub(crate) target_canon: String,
    pub(crate) resolved_search_roots: Vec<String>,
    pub(crate) visited_files: Vec<FileProof>,
    pub(crate) resolved_probes: Vec<(String, String)>,
    pub(crate) negative_probes: Vec<String>,
    pub(crate) negative_dir_probes: Vec<String>,
    pub(crate) summary: ConftestFixtureSummary,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheEnvelope {
    schema: String,
    analyzer_fp: String,
    payload_blake3: String,
    payload_json: String,
}

/// Finalized probe proof lists returned by [`PluginProbeRecorder::into_parts`].
#[derive(Debug)]
pub(crate) struct RecordedPluginProbes {
    pub(crate) visited_files: Vec<FileProof>,
    pub(crate) resolved_probes: Vec<(String, String)>,
    pub(crate) negative_probes: Vec<String>,
    pub(crate) negative_dir_probes: Vec<String>,
}

/// Self-contained per-plugin probe recorder populated during a cache-miss plugin scan.
#[derive(Debug)]
pub(crate) struct PluginProbeRecorder {
    pub(crate) cacheable: bool,
    visited_by_path: BTreeMap<String, FileProof>,
    resolved_by_path: BTreeMap<String, String>,
    negative_paths: BTreeSet<String>,
    negative_dir_paths: BTreeSet<String>,
}

impl Default for PluginProbeRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginProbeRecorder {
    pub(crate) fn new() -> Self {
        Self {
            cacheable: true,
            visited_by_path: BTreeMap::new(),
            resolved_by_path: BTreeMap::new(),
            negative_paths: BTreeSet::new(),
            negative_dir_paths: BTreeSet::new(),
        }
    }

    pub(crate) fn mark_uncacheable(&mut self) {
        self.cacheable = false;
    }

    pub(crate) fn record_negative(&mut self, path: &Path) {
        if !self.cacheable {
            return;
        }
        let Some(s) = path.to_str() else {
            self.cacheable = false;
            return;
        };
        if self.negative_paths.len() >= MAX_PROOF_ENTRIES && !self.negative_paths.contains(s) {
            self.cacheable = false;
            return;
        }
        self.negative_paths.insert(s.to_owned());
    }

    pub(crate) fn record_negative_dir(&mut self, path: &Path) {
        if !self.cacheable {
            return;
        }
        let Some(s) = path.to_str() else {
            self.cacheable = false;
            return;
        };
        if self.negative_dir_paths.len() >= MAX_PROOF_ENTRIES
            && !self.negative_dir_paths.contains(s)
        {
            self.cacheable = false;
            return;
        }
        self.negative_dir_paths.insert(s.to_owned());
    }

    pub(crate) fn record_resolved(&mut self, path: &Path, canon: &Path) {
        if !self.cacheable {
            return;
        }
        let (Some(ps), Some(cs)) = (path.to_str(), canon.to_str()) else {
            self.cacheable = false;
            return;
        };
        if let Some(prev) = self.resolved_by_path.get(ps) {
            if prev != cs {
                self.cacheable = false;
            }
            return;
        }
        if self.resolved_by_path.len() >= MAX_PROOF_ENTRIES {
            self.cacheable = false;
            return;
        }
        self.resolved_by_path.insert(ps.to_owned(), cs.to_owned());
    }

    pub(crate) fn record_visited(&mut self, proof: FileProof) {
        if !self.cacheable {
            return;
        }
        if let Some(prev) = self.visited_by_path.get(&proof.path) {
            if prev.blake3_hex != proof.blake3_hex || prev.canon_path != proof.canon_path {
                self.cacheable = false;
            }
            return;
        }
        if self.visited_by_path.len() >= MAX_PROOF_ENTRIES {
            self.cacheable = false;
            return;
        }
        self.visited_by_path.insert(proof.path.clone(), proof);
    }

    pub(crate) fn into_parts(self) -> Option<RecordedPluginProbes> {
        if !self.cacheable {
            return None;
        }
        Some(RecordedPluginProbes {
            visited_files: self.visited_by_path.into_values().collect(),
            resolved_probes: self.resolved_by_path.into_iter().collect(),
            negative_probes: self.negative_paths.into_iter().collect(),
            negative_dir_probes: self.negative_dir_paths.into_iter().collect(),
        })
    }
}

struct MemSlot<T> {
    disk_stamp: Option<(u64, i128, i128, u64)>,
    payload: Arc<T>,
}

static MEM_EP_CACHE: OnceLock<Mutex<HashMap<PathBuf, MemSlot<EntryPointsCachePayload>>>> =
    OnceLock::new();
static MEM_PLUGIN_CACHE: OnceLock<Mutex<HashMap<PathBuf, MemSlot<PluginSummaryCachePayload>>>> =
    OnceLock::new();

pub(crate) fn analyzer_fingerprint() -> &'static str {
    static FP: OnceLock<String> = OnceLock::new();
    FP.get_or_init(|| {
        let mut h = blake3::Hasher::new();
        h.update(PLUGIN_SUMMARY_SCHEMA.as_bytes());
        h.update(b"\0rev=");
        h.update(&ANALYZER_REVISION.to_le_bytes());
        h.update(b"\0ver=");
        h.update(env!("CARGO_PKG_VERSION").as_bytes());
        h.update(b"\0os=");
        h.update(std::env::consts::OS.as_bytes());
        h.update(b"\0arch=");
        h.update(std::env::consts::ARCH.as_bytes());
        h.update(b"\0src=");
        h.update(env!("PYRN_DISCOVERY_SRC_SHA256").as_bytes());
        h.finalize().to_hex().to_string()
    })
}

fn env_flag_truthy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Resolve the plugin-summary cache directory, returning `None` when caching is explicitly
/// disabled (`disable_plugin_cache`, `PYRN_NO_CACHE`, or `PYRN_DISABLE_PLUGIN_CACHE`).
pub(crate) fn resolve_plugin_cache_dir(
    explicit_cache_dir: Option<&Path>,
    env_map: Option<&BTreeMap<String, String>>,
    disable_plugin_cache: bool,
) -> Option<PathBuf> {
    if disable_plugin_cache {
        return None;
    }
    for flag_key in ["PYRN_NO_CACHE", "PYRN_DISABLE_PLUGIN_CACHE"] {
        let is_off = match env_map {
            Some(map) => crate::env_fp::env_get(map, flag_key).is_some_and(env_flag_truthy),
            None => std::env::var(flag_key)
                .ok()
                .is_some_and(|v| env_flag_truthy(&v)),
        };
        if is_off {
            return None;
        }
    }
    if let Some(dir) = explicit_cache_dir {
        return Some(dir.join(PLUGIN_CACHE_SUBDIR));
    }
    let env_cache_dir = match env_map {
        Some(map) => crate::env_fp::env_get(map, "PYRN_CACHE_DIR")
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from),
        None => std::env::var_os("PYRN_CACHE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
    };
    let base = env_cache_dir.unwrap_or_else(crate::isolation::default_cache_root);
    Some(base.join(PLUGIN_CACHE_SUBDIR))
}

fn system_time_to_ns(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

pub(crate) fn current_time_ns() -> i128 {
    system_time_to_ns(SystemTime::now())
}

fn is_timestamp_cacheable(ts_ns: i128, now_ns: i128) -> bool {
    ts_ns <= now_ns && now_ns.saturating_sub(ts_ns) >= MTIME_RECENCY_GUARD_NS
}

fn stat_tuple(meta: &fs::Metadata) -> Option<(u64, i128, i128, u64)> {
    let mtime_ns = system_time_to_ns(meta.modified().ok()?);
    #[cfg(unix)]
    let (ctime_ns, extra_id) = {
        use std::os::unix::fs::MetadataExt;
        let ctime_ns = (meta.ctime() as i128)
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.ctime_nsec() as i128);
        let extra_id = meta.ino() ^ meta.dev().rotate_left(29);
        (ctime_ns, extra_id)
    };
    #[cfg(not(unix))]
    let (ctime_ns, extra_id) = (0i128, 0u64);
    Some((meta.len(), mtime_ns, ctime_ns, extra_id))
}

fn proof_stamp(path: &Path, meta: &fs::Metadata) -> Option<(u64, i128, i128, u64)> {
    #[cfg(windows)]
    if let Some(file) = crate::windows_stat::PinnedFile::for_plugin(path, meta.len())
        && let Some(st) = file.stamp()
        && st.modified == system_time_to_ns(meta.modified().ok()?)
    {
        return Some((st.size, st.modified, st.changed, st.identity));
    }
    #[cfg(not(windows))]
    let _ = path;
    stat_tuple(meta)
}

/// Read raw bytes of `path` and simultaneously capture a TOCTOU-checked [`FileProof`].
/// Returns `Some((bytes, Some(proof)))` on a clean UTF-8-path capture, `Some((bytes, None))` if
/// the file was readable but cannot be safely fingerprinted (non-UTF-8 path, concurrent edit
/// detected between pre/post `metadata`), or `None` if `path` could not be read.
pub(crate) fn read_file_with_proof(
    path: &Path,
    now_ns: i128,
) -> Option<(Vec<u8>, Option<FileProof>)> {
    let pre = fs::metadata(path).ok().filter(fs::Metadata::is_file);
    #[cfg(windows)]
    let pinned = pre.as_ref().and_then(|meta| {
        let file = crate::windows_stat::PinnedFile::for_plugin(path, meta.len())?;
        let st = file.stamp()?;
        let bytes = file.read_stable(|mut file| {
            let mut contents = Vec::new();
            file.read_to_end(&mut contents).ok()?;
            Some(contents)
        })?;
        Some(((st.size, st.modified, st.changed, st.identity), bytes))
    });
    #[cfg(not(windows))]
    let pinned = None;
    let (pre_stat, bytes) = match pinned {
        Some((stamp, bytes)) => (Some(stamp), bytes),
        None => (pre.as_ref().and_then(stat_tuple), fs::read(path).ok()?),
    };
    let proof = (|| -> Option<FileProof> {
        let path_str = path.to_str()?;
        let pre_stat = pre_stat?;
        let post = fs::metadata(path).ok()?;
        if !post.is_file() {
            return None;
        }
        let post_stat = proof_stamp(path, &post)?;
        if pre_stat != post_stat || pre_stat.0 != bytes.len() as u64 {
            return None;
        }
        let canon = clean_canonical_path(fs::canonicalize(path).ok()?);
        let canon_str = canon.to_str()?;
        let (size, mtime_ns, ctime_ns, extra_id) = post_stat;
        let racily_clean = ctime_ns == 0
            || !is_timestamp_cacheable(mtime_ns, now_ns)
            || !is_timestamp_cacheable(ctime_ns, now_ns);
        let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
        Some(FileProof {
            path: path_str.to_owned(),
            canon_path: canon_str.to_owned(),
            size,
            mtime_ns,
            ctime_ns,
            extra_id,
            racily_clean,
            blake3_hex,
        })
    })();
    Some((bytes, proof))
}

fn verify_file_proof(proof: &FileProof, now_ns: i128) -> bool {
    let path = Path::new(&proof.path);
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != proof.size {
        return false;
    }
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let canon = clean_canonical_path(canon);
    if canon.to_str() != Some(proof.canon_path.as_str()) {
        return false;
    }
    if !proof.racily_clean
        && let Some((size, mtime_ns, ctime_ns, extra_id)) = proof_stamp(path, &meta)
        && ctime_ns != 0
        && size == proof.size
        && mtime_ns == proof.mtime_ns
        && ctime_ns == proof.ctime_ns
        && extra_id == proof.extra_id
        && is_timestamp_cacheable(mtime_ns, now_ns)
        && is_timestamp_cacheable(ctime_ns, now_ns)
    {
        #[cfg(all(test, windows))]
        WINDOWS_PROOF_HITS.set(WINDOWS_PROOF_HITS.get() + 1);
        return true;
    }

    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    bytes.len() as u64 == proof.size
        && blake3::hash(&bytes).to_hex().as_str() == proof.blake3_hex.as_str()
}

#[cfg(all(test, windows))]
thread_local! {
    static WINDOWS_PROOF_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, windows))]
#[test]
fn windows_plugin_proofs_reject_same_size_edits_with_restored_mtime() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("plugin.py");
    let now = system_time_to_ns(std::time::SystemTime::now()) + 10_000_000_000;
    let ntfs = pyrn_win32::fixed_ntfs_volume(tmp.path()).is_some();
    for size in [64, 2048, 8192, 65535, 65536, 1048576] {
        fs::write(&path, vec![b'a'; size]).unwrap();
        // NTFS can retain stale directory-entry times on the original name
        // after an edit through a second hard link.
        let alias = tmp.path().join(format!("alias-{size}.py"));
        let edit_path = if ntfs && matches!(size, 8192 | 65536) {
            fs::hard_link(&path, &alias).unwrap();
            &alias
        } else {
            &path
        };
        let mtime = fs::metadata(&path).unwrap().modified().unwrap();
        let (_, proof) = read_file_with_proof(&path, now).unwrap();
        let proof = proof.unwrap();
        let eligible = ntfs && size >= 65536;
        assert_eq!(proof.racily_clean, !eligible);
        WINDOWS_PROOF_HITS.set(0);
        assert!(verify_file_proof(&proof, now));
        eprintln!(
            "warm plugin stat hits ({size} bytes): {}",
            WINDOWS_PROOF_HITS.get()
        );
        assert_eq!(WINDOWS_PROOF_HITS.get(), usize::from(eligible));
        assert!(verify_file_proof(&proof, system_time_to_ns(mtime)));
        assert_eq!(WINDOWS_PROOF_HITS.get(), usize::from(eligible));
        fs::write(edit_path, vec![b'b'; size]).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(edit_path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        assert!(!verify_file_proof(&proof, now));
    }
}

fn verify_resolved_probe(path: &str, expected_canon: &str) -> bool {
    let p = Path::new(path);
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(canon) = fs::canonicalize(p) else {
        return false;
    };
    clean_canonical_path(canon).to_str() == Some(expected_canon)
}

fn verify_negative_probe(raw: &str) -> bool {
    match fs::metadata(Path::new(raw)) {
        Ok(meta) => !meta.is_file(),
        Err(err) => matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

fn verify_negative_dir_probe(raw: &str) -> bool {
    match fs::metadata(Path::new(raw)) {
        Ok(meta) => !meta.is_dir(),
        Err(err) => matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

fn verify_file_proofs(proofs: &[FileProof], now_ns: i128) -> bool {
    if proofs.len() > MAX_PROOF_ENTRIES {
        return false;
    }
    if proofs.len() >= 8 {
        proofs.par_iter().all(|p| verify_file_proof(p, now_ns))
    } else {
        proofs.iter().all(|p| verify_file_proof(p, now_ns))
    }
}

fn verify_resolved_probes(probes: &[(String, String)]) -> bool {
    if probes.len() > MAX_PROOF_ENTRIES {
        return false;
    }
    if probes.len() >= 16 {
        probes.par_iter().all(|(p, c)| verify_resolved_probe(p, c))
    } else {
        probes.iter().all(|(p, c)| verify_resolved_probe(p, c))
    }
}

fn verify_negative_probes(probes: &[String]) -> bool {
    if probes.len() > MAX_PROOF_ENTRIES {
        return false;
    }
    if probes.len() >= 32 {
        probes.par_iter().all(|p| verify_negative_probe(p))
    } else {
        probes.iter().all(|p| verify_negative_probe(p))
    }
}

fn verify_negative_dir_probes(probes: &[String]) -> bool {
    if probes.len() > MAX_PROOF_ENTRIES {
        return false;
    }
    if probes.len() >= 32 {
        probes.par_iter().all(|p| verify_negative_dir_probe(p))
    } else {
        probes.iter().all(|p| verify_negative_dir_probe(p))
    }
}

fn verify_trusted_cache_parent(parent: &Path) -> bool {
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return false;
    };
    let is_real_dir = !parent_meta.file_type().is_symlink() && parent_meta.is_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        is_real_dir
            && crate::isolation::current_unix_uid()
                .is_some_and(|uid| parent_meta.uid() == uid && (parent_meta.mode() & 0o077) == 0)
    }
    #[cfg(not(unix))]
    {
        is_real_dir
    }
}

fn verify_trusted_cache_file_meta(cache_file: &Path) -> Option<fs::Metadata> {
    if !verify_trusted_cache_parent(cache_file.parent()?) {
        return None;
    }
    let meta = fs::symlink_metadata(cache_file).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::isolation::current_unix_uid()?;
        if meta.uid() != expected_uid || (meta.mode() & 0o077) != 0 {
            return None;
        }
    }
    Some(meta)
}

fn open_trusted_cache_file(cache_file: &Path) -> Option<(fs::File, fs::Metadata)> {
    let lstat = verify_trusted_cache_file_meta(cache_file)?;
    let file = fs::File::open(cache_file).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::isolation::current_unix_uid()?;
        if fmeta.uid() != expected_uid
            || (fmeta.mode() & 0o077) != 0
            || fmeta.dev() != lstat.dev()
            || fmeta.ino() != lstat.ino()
        {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = lstat;
    Some((file, fmeta))
}

fn disk_stamp_from_meta(meta: &fs::Metadata) -> (u64, i128, i128, u64) {
    stat_tuple(meta).unwrap_or((meta.len(), 0, 0, 0))
}

fn can_trust_mem_disk_stamp(stamp: (u64, i128, i128, u64), now_ns: i128) -> bool {
    let (_, mtime_ns, ctime_ns, _) = stamp;
    ctime_ns != 0
        && is_timestamp_cacheable(mtime_ns, now_ns)
        && is_timestamp_cacheable(ctime_ns, now_ns)
}

fn load_envelope_payload_from_file<T: for<'de> Deserialize<'de>>(
    file: fs::File,
    expected_len: u64,
) -> Option<T> {
    let cap = (expected_len.min(MAX_CACHE_FILE_BYTES) as usize).min(64 * 1024);
    let mut raw = Vec::with_capacity(cap);
    file.take(MAX_CACHE_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let env: CacheEnvelope = serde_json::from_slice(&raw).ok()?;
    if env.schema != PLUGIN_SUMMARY_SCHEMA || env.analyzer_fp != analyzer_fingerprint() {
        return None;
    }
    if blake3::hash(env.payload_json.as_bytes()).to_hex().as_str() != env.payload_blake3.as_str() {
        return None;
    }
    serde_json::from_str(&env.payload_json).ok()
}

fn write_envelope_payload<T: Serialize>(
    cache_file: &Path,
    payload: &T,
) -> Option<(u64, i128, i128, u64)> {
    let payload_json = serde_json::to_string(payload).ok()?;
    let payload_blake3 = blake3::hash(payload_json.as_bytes()).to_hex().to_string();
    let env = CacheEnvelope {
        schema: PLUGIN_SUMMARY_SCHEMA.to_owned(),
        analyzer_fp: analyzer_fingerprint().to_owned(),
        payload_blake3,
        payload_json,
    };
    let bytes = serde_json::to_vec(&env).ok()?;
    if bytes.len() as u64 > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let parent = cache_file.parent()?;
    if let Ok(pm) = fs::symlink_metadata(parent) {
        if pm.file_type().is_symlink() || !pm.is_dir() {
            return None;
        }
        #[cfg(unix)]
        if crate::isolation::ensure_private_user_dir(parent).is_err() {
            return None;
        }
    } else {
        #[cfg(unix)]
        {
            let default_root = crate::isolation::default_cache_root();
            if parent.starts_with(&default_root) {
                if let Some(root_parent) = default_root.parent()
                    && fs::create_dir_all(root_parent).is_err()
                {
                    return None;
                }
                if crate::isolation::ensure_private_user_dir(&default_root).is_err() {
                    return None;
                }
            }
            if crate::isolation::create_private_dir_recursive(parent).is_err() {
                return None;
            }
        }
        #[cfg(not(unix))]
        if fs::create_dir_all(parent).is_err() {
            return None;
        }
    }
    if fs::symlink_metadata(cache_file).is_ok_and(|m| m.file_type().is_symlink()) {
        return None;
    }
    crate::isolation::write_private_file_atomic(cache_file, &bytes).ok()?;
    let meta = verify_trusted_cache_file_meta(cache_file)?;
    Some(disk_stamp_from_meta(&meta))
}

fn load_cached_entry<T: for<'de> Deserialize<'de>>(
    mem_cell: &'static OnceLock<Mutex<HashMap<PathBuf, MemSlot<T>>>>,
    max_entries: usize,
    cache_file: &Path,
    now_ns: i128,
) -> Option<Arc<T>> {
    let parent_untrusted = cache_file
        .parent()
        .is_some_and(|p| fs::symlink_metadata(p).is_ok() && !verify_trusted_cache_parent(p));
    let trusted_meta = if parent_untrusted {
        None
    } else {
        verify_trusted_cache_file_meta(cache_file)
    };
    let untrusted_disk_present =
        parent_untrusted || (trusted_meta.is_none() && fs::symlink_metadata(cache_file).is_ok());
    if untrusted_disk_present {
        if let Ok(mut guard) = mem_cell.get_or_init(|| Mutex::new(HashMap::new())).lock() {
            guard.remove(cache_file);
        }
        return None;
    }
    let cur_stamp = trusted_meta.as_ref().map(disk_stamp_from_meta);
    let mem = mem_cell.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = mem.lock()
        && let Some(slot) = guard.get(cache_file)
        && slot.disk_stamp == cur_stamp
        && cur_stamp.is_none_or(|st| can_trust_mem_disk_stamp(st, now_ns))
    {
        return Some(Arc::clone(&slot.payload));
    }
    let _ = cur_stamp?;
    let (file, fmeta) = match open_trusted_cache_file(cache_file) {
        Some(pair) => pair,
        None => {
            if let Ok(mut guard) = mem.lock() {
                guard.remove(cache_file);
            }
            return None;
        }
    };
    let stamp = disk_stamp_from_meta(&fmeta);
    let parsed: T = match load_envelope_payload_from_file(file, fmeta.len()) {
        Some(v) => v,
        None => {
            if let Ok(mut guard) = mem.lock() {
                guard.remove(cache_file);
            }
            return None;
        }
    };
    let arc = Arc::new(parsed);
    if let Ok(mut guard) = mem.lock() {
        if guard.len() >= max_entries && !guard.contains_key(cache_file) {
            guard.clear();
        }
        guard.insert(
            cache_file.to_path_buf(),
            MemSlot {
                disk_stamp: Some(stamp),
                payload: Arc::clone(&arc),
            },
        );
    }
    Some(arc)
}

fn store_cached_entry<T: Serialize>(
    mem_cell: &'static OnceLock<Mutex<HashMap<PathBuf, MemSlot<T>>>>,
    max_entries: usize,
    cache_file: &Path,
    payload: T,
) {
    let disk_stamp = write_envelope_payload(cache_file, &payload);
    // If the parent directory or target path exists and is untrusted/symlinked, avoid populating
    // the in-memory cache with `disk_stamp: None` and evict any prior slot.
    let parent_untrusted = cache_file
        .parent()
        .is_some_and(|p| fs::symlink_metadata(p).is_ok() && !verify_trusted_cache_parent(p));
    let mem = mem_cell.get_or_init(|| Mutex::new(HashMap::new()));
    if disk_stamp.is_none() && (parent_untrusted || fs::symlink_metadata(cache_file).is_ok()) {
        if let Ok(mut guard) = mem.lock() {
            guard.remove(cache_file);
        }
        return;
    }
    if let Ok(mut guard) = mem.lock() {
        if guard.len() >= max_entries && !guard.contains_key(cache_file) {
            guard.clear();
        }
        guard.insert(
            cache_file.to_path_buf(),
            MemSlot {
                disk_stamp,
                payload: Arc::new(payload),
            },
        );
    }
}

pub(crate) fn scan_dist_dir_listing(dir: &Path) -> Option<DistDirListing> {
    let dir_str = dir.to_str()?.to_owned();
    let Ok(rd) = fs::read_dir(dir) else {
        return Some(DistDirListing {
            dir: dir_str,
            readable: false,
            entries: Vec::new(),
        });
    };
    let mut entries = Vec::new();
    for ent in rd {
        let Ok(ent) = ent else {
            return None;
        };
        let name_os = ent.file_name();
        let lower = name_os.to_string_lossy().to_ascii_lowercase();
        if !(lower.ends_with(".dist-info")
            || lower.ends_with(".egg-info")
            || lower.ends_with(".egg"))
        {
            continue;
        }
        let name = name_os.to_str()?.to_owned();
        let is_dir = match fs::metadata(ent.path()) {
            Ok(meta) => meta.is_dir(),
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                false
            }
            Err(_) => return None,
        };
        entries.push((name, is_dir));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Some(DistDirListing {
        dir: dir_str,
        readable: true,
        entries,
    })
}

pub(crate) fn entry_points_cache_file(
    cache_dir: &Path,
    search_dirs: &[PathBuf],
) -> Option<PathBuf> {
    let mut h = blake3::Hasher::new();
    h.update(b"ep\0");
    h.update(analyzer_fingerprint().as_bytes());
    for dir in search_dirs {
        let s = dir.to_str()?;
        h.update(b"\0");
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    }
    let hex = h.finalize().to_hex();
    Some(cache_dir.join(format!("ep-{}.json", &hex[..32])))
}

pub(crate) fn lookup_entry_points_cache(
    cache_file: &Path,
    search_dirs: &[PathBuf],
    now_ns: i128,
) -> Option<Vec<(String, String)>> {
    let expected_dirs: Vec<&str> = search_dirs
        .iter()
        .map(|d| d.to_str())
        .collect::<Option<Vec<_>>>()?;
    let payload = load_cached_entry(&MEM_EP_CACHE, MAX_MEM_EP_ENTRIES, cache_file, now_ns)?;
    if payload.search_dirs.len() != expected_dirs.len()
        || !payload
            .search_dirs
            .iter()
            .zip(expected_dirs.iter())
            .all(|(a, b)| a.as_str() == *b)
        || payload.dir_listings.len() != search_dirs.len()
    {
        return None;
    }
    for (dir, expected_listing) in search_dirs.iter().zip(payload.dir_listings.iter()) {
        let cur = scan_dist_dir_listing(dir)?;
        if &cur != expected_listing {
            return None;
        }
    }
    if !verify_negative_probes(&payload.missing_ep_files)
        || !verify_resolved_probes(&payload.duplicate_ep_probes)
        || !verify_file_proofs(&payload.ep_files, now_ns)
    {
        return None;
    }
    Some(payload.entries.clone())
}

pub(crate) fn store_entry_points_cache(cache_file: &Path, payload: EntryPointsCachePayload) {
    if payload.ep_files.len() > MAX_PROOF_ENTRIES
        || payload.duplicate_ep_probes.len() > MAX_PROOF_ENTRIES
        || payload.missing_ep_files.len() > MAX_PROOF_ENTRIES
    {
        return;
    }
    store_cached_entry(&MEM_EP_CACHE, MAX_MEM_EP_ENTRIES, cache_file, payload);
}

pub(crate) fn plugin_summary_cache_file(
    cache_dir: &Path,
    plug: &str,
    is_ext_plugin: bool,
    target_path: &Path,
    target_canon: &Path,
    resolved_search_roots: &[PathBuf],
) -> Option<PathBuf> {
    let tp = target_path.to_str()?;
    let tc = target_canon.to_str()?;
    let mut h = blake3::Hasher::new();
    h.update(b"plug\0");
    h.update(analyzer_fingerprint().as_bytes());
    h.update(b"\0");
    h.update(&(plug.len() as u64).to_le_bytes());
    h.update(plug.as_bytes());
    h.update(&[u8::from(is_ext_plugin)]);
    h.update(&(tp.len() as u64).to_le_bytes());
    h.update(tp.as_bytes());
    h.update(&(tc.len() as u64).to_le_bytes());
    h.update(tc.as_bytes());
    for root in resolved_search_roots {
        let s = root.to_str()?;
        h.update(b"\0");
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    }
    let hex = h.finalize().to_hex();
    Some(cache_dir.join(format!("plug-{}.json", &hex[..32])))
}

pub(crate) fn lookup_plugin_summary_cache(
    cache_file: &Path,
    plug: &str,
    is_ext_plugin: bool,
    target_path: &Path,
    target_canon: &Path,
    resolved_search_roots: &[PathBuf],
    now_ns: i128,
) -> Option<ConftestFixtureSummary> {
    let tp = target_path.to_str()?;
    let tc = target_canon.to_str()?;
    let expected_roots: Vec<&str> = resolved_search_roots
        .iter()
        .map(|r| r.to_str())
        .collect::<Option<Vec<_>>>()?;
    let payload = load_cached_entry(
        &MEM_PLUGIN_CACHE,
        MAX_MEM_PLUGIN_ENTRIES,
        cache_file,
        now_ns,
    )?;
    if payload.plug != plug
        || payload.is_ext_plugin != is_ext_plugin
        || payload.target_path != tp
        || payload.target_canon != tc
        || payload.resolved_search_roots.len() != expected_roots.len()
        || !payload
            .resolved_search_roots
            .iter()
            .zip(expected_roots.iter())
            .all(|(a, b)| a.as_str() == *b)
    {
        return None;
    }
    if !verify_file_proofs(&payload.visited_files, now_ns)
        || !verify_resolved_probes(&payload.resolved_probes)
        || !verify_negative_probes(&payload.negative_probes)
        || !verify_negative_dir_probes(&payload.negative_dir_probes)
    {
        return None;
    }
    Some(payload.summary.clone())
}

pub(crate) fn store_plugin_summary_cache(cache_file: &Path, payload: PluginSummaryCachePayload) {
    if payload.visited_files.len() > MAX_PROOF_ENTRIES
        || payload.resolved_probes.len() > MAX_PROOF_ENTRIES
        || payload.negative_probes.len() > MAX_PROOF_ENTRIES
        || payload.negative_dir_probes.len() > MAX_PROOF_ENTRIES
    {
        return;
    }
    store_cached_entry(
        &MEM_PLUGIN_CACHE,
        MAX_MEM_PLUGIN_ENTRIES,
        cache_file,
        payload,
    );
}
