//! Windows cache witnesses require a change time and file identity obtained
//! from the open file. CreationTime is unchanged by an in-place rewrite.
//! Limit this fast path to local NTFS and fall back to content on any error.

use std::ffi::OsStr;
use std::path::Path;

use fence_windows::{DirectoryEntry, DirectoryHandle, NodeHandle, NodeKind, RootHandle};
use rayon::prelude::*;

// Opening and enumerating a parent solely for a tiny file costs more than
// reading it. Amortize the handles across a directory or a large payload.
pub(crate) const LARGE_FILE: u64 = 1024 * 1024;
pub(crate) const BATCH_FILE: u64 = 64 * 1024;
pub(crate) const BATCH: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub size: u64,
    pub modified: i128,
    pub changed: i128,
    pub identity: u64,
}

fn unix_ns(ticks: i64) -> Option<i128> {
    // FILETIME uses 100 ns ticks since 1601. Reject absent timestamps.
    (ticks > 0).then(|| (i128::from(ticks) - 116_444_736_000_000_000) * 100)
}

fn open_local(parent: &Path) -> Option<DirectoryHandle> {
    let volume = winsafe::GetVolumePathName(parent.to_str()?).ok()?;
    if winsafe::GetDriveType(Some(&volume)) != winsafe::co::DRIVE::FIXED {
        return None;
    }
    let mut fs_name = String::new();
    let mut serial = 0;
    winsafe::GetVolumeInformation(
        Some(&volume),
        None,
        Some(&mut serial),
        None,
        None,
        Some(&mut fs_name),
    )
    .ok()?;
    if fs_name != "NTFS" {
        return None;
    }
    let dir = RootHandle::open(parent).ok()?.into_directory();
    // Reject paths that crossed onto a different volume during lookup.
    (dir.metadata().identity.volume_serial as u32 == serial).then_some(dir)
}

/// Only use the directory listing to locate files. A directory entry's own
/// cached times can be stale, particularly when another hard link was written.
pub(crate) fn visit<T: Send>(
    parent: &Path,
    wanted: impl Fn(&OsStr) -> bool,
    record: impl Fn(&OsStr, Stamp, &NodeHandle) -> Option<T> + Sync,
) -> Vec<T> {
    let Some(dir) = open_local(parent) else {
        return Vec::new();
    };
    let Ok(entries) = dir.entries() else {
        return Vec::new();
    };
    let matching: Vec<_> = entries.iter().filter(|e| wanted(&e.name)).collect();
    let check = |entry: &&DirectoryEntry| {
        let node = dir.open_child(entry).ok()?;
        let info = node.metadata();
        if info.kind != NodeKind::RegularFile || info.identity.file_id == [0; 16] {
            return None;
        }
        let modified = unix_ns(info.last_write_time)?;
        let changed = unix_ns(info.change_time)?;
        let mut hash = blake3::Hasher::new();
        hash.update(&info.identity.volume_serial.to_le_bytes());
        hash.update(&info.identity.file_id);
        let identity = u64::from_le_bytes(hash.finalize().as_bytes()[..8].try_into().unwrap());
        record(
            &entry.name,
            Stamp {
                size: info.size,
                modified,
                changed,
                identity,
            },
            &node,
        )
    };
    if matching.len() >= BATCH
        && let Some(pool) = crate::env_fp::hash_pool()
    {
        pool.install(|| matching.par_iter().filter_map(check).collect())
    } else {
        matching.iter().filter_map(check).collect()
    }
}

/// Read the same file that provided the identity. A second path lookup
/// could open a different file during an environment update.
pub(crate) fn read_stable<T>(
    node: &NodeHandle,
    read: impl FnOnce(std::fs::File) -> Option<T>,
) -> Option<T> {
    let value = read(node.try_clone_file().ok()?)?;
    if node.refresh_metadata().ok()? != node.metadata() {
        return None;
    }
    node.verify_path_identity().ok()?;
    Some(value)
}

pub(crate) fn with_large_file<T: Send>(
    path: &Path,
    size: u64,
    inspect: impl Fn(Stamp, &NodeHandle) -> Option<T> + Sync,
) -> Option<T> {
    if size < LARGE_FILE {
        return None;
    }
    let name = path.file_name()?;
    visit(
        path.parent()?,
        |n| n == name,
        |_, stamp, node| {
            if stamp.size == size {
                inspect(stamp, node)
            } else {
                None
            }
        },
    )
    .pop()
}

pub(crate) fn large_file(path: &Path, size: u64) -> Option<Stamp> {
    with_large_file(path, size, |stamp, _| Some(stamp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ntfs_batch_verifies_each_selected_handle() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let volume = winsafe::GetVolumePathName(dir.to_str().unwrap()).unwrap();
        let mut fs_name = String::new();
        winsafe::GetVolumeInformation(Some(&volume), None, None, None, None, Some(&mut fs_name))
            .unwrap();
        if fs_name != "NTFS" || winsafe::GetDriveType(Some(&volume)) != winsafe::co::DRIVE::FIXED {
            return;
        }
        for i in 0..=BATCH {
            std::fs::write(dir.join(format!("{i}.py")), b"x").unwrap();
        }
        let ids = visit(
            dir,
            |name| name != "0.py",
            |_, stamp, _| {
                assert_eq!(stamp.size, 1);
                assert!(stamp.modified > 0 && stamp.changed > 0);
                Some(stamp.identity)
            },
        );
        assert_eq!(
            ids.into_iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            BATCH
        );
        let path = dir.join("0.py");
        let result = visit(
            dir,
            |n| n == "0.py",
            |_, _, node| {
                read_stable(node, |_| {
                    std::fs::rename(&path, dir.join("moved.py")).unwrap();
                    std::fs::write(&path, b"y").unwrap();
                    Some(())
                })
            },
        );
        assert!(
            result.is_empty(),
            "must not publish a digest across a file replacement"
        );
    }
}
