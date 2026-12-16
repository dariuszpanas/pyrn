//! Windows cache witnesses require a change time and file identity obtained
//! from the open file. CreationTime is unchanged by an in-place rewrite.
//! Limit this fast path to local NTFS and fall back to content on any error.

use std::ffi::OsStr;
use std::path::Path;

use fence_windows::{DirectoryEntry, DirectoryHandle, NodeKind, RootHandle};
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
pub(crate) fn visit(
    parent: &Path,
    wanted: impl Fn(&OsStr) -> bool,
    mut record: impl FnMut(&OsStr, Stamp),
) {
    let Some(dir) = open_local(parent) else {
        return;
    };
    let Ok(entries) = dir.entries() else { return };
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
        Some(Stamp {
            size: info.size,
            modified,
            changed,
            identity,
        })
    };
    if matching.len() < BATCH {
        for entry in &matching {
            if let Some(stamp) = check(entry) {
                record(&entry.name, stamp);
            }
        }
    } else {
        let stamps: Vec<_> = matching.par_iter().map(check).collect();
        for (entry, stamp) in matching.iter().zip(stamps) {
            if let Some(stamp) = stamp {
                record(&entry.name, stamp);
            }
        }
    }
}

pub(crate) fn large_file(path: &Path, size: u64) -> Option<Stamp> {
    if size < LARGE_FILE {
        return None;
    }
    let mut result = None;
    let name = path.file_name()?;
    visit(
        path.parent()?,
        |n| n == name,
        |_, stamp| result = Some(stamp),
    );
    result.filter(|st| st.size == size)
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
        let mut ids = std::collections::HashSet::new();
        visit(
            dir,
            |name| name != "0.py",
            |_, stamp| {
                assert_eq!(stamp.size, 1);
                assert!(stamp.modified > 0 && stamp.changed > 0);
                assert!(ids.insert(stamp.identity));
            },
        );
        assert_eq!(ids.len(), BATCH);
    }
}
