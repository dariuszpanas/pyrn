//! A Windows fingerprint needs change time and file identity from the open
//! file. Never substitute CreationTime or trust a cached directory entry.

use std::fs::File;
use std::path::{Component, Path};
use std::sync::OnceLock;

// For small modules, reading and hashing cached pages is cheaper than
// resolving the mount and querying times and identity from a second handle.
pub(crate) const MIN_SIZE: u64 = 64 * 1024;

/// Share one volume lookup within a single directory scan. A drive letter
/// alone cannot identify a filesystem: a descendant may be a mount point.
pub(crate) struct ScanVolume<'a> {
    root: &'a Path,
    serial: OnceLock<Option<u32>>,
}

impl<'a> ScanVolume<'a> {
    pub(crate) fn new(root: &'a Path) -> Self {
        Self {
            root,
            serial: OnceLock::new(),
        }
    }

    pub(crate) fn for_directory(&self, directory: &Path) -> Option<u32> {
        let Ok(relative) = directory.strip_prefix(self.root) else {
            // Interpreter binaries can live outside the cache key's root.
            return pyrn_win32::fixed_ntfs_volume(directory);
        };
        let serial = (*self
            .serial
            .get_or_init(|| pyrn_win32::fixed_ntfs_volume(self.root)))?;
        let mut path = self.root.to_owned();
        for part in relative.components() {
            let Component::Normal(name) = part else {
                return None;
            };
            path.push(name);
            if !pyrn_win32::plain_directory(&path) {
                return None;
            }
        }
        // The file handle must independently confirm this volume serial.
        Some(serial)
    }
}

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

pub(crate) struct PinnedFile<'a> {
    path: &'a Path,
    file: File,
    raw: pyrn_win32::FileStamp,
}

impl<'a> PinnedFile<'a> {
    pub(crate) fn open(path: &'a Path, volume: u32) -> Option<Self> {
        let (file, raw) = pyrn_win32::open_stamped(path, volume)?;
        Some(Self { path, file, raw })
    }

    pub(crate) fn for_plugin(path: &'a Path, size: u64) -> Option<Self> {
        if size < MIN_SIZE {
            return None;
        }
        let volume = pyrn_win32::fixed_ntfs_volume(path.parent()?)?;
        let pinned = Self::open(path, volume)?;
        (pinned.raw.size == size).then_some(pinned)
    }

    pub(crate) fn stamp(&self) -> Option<Stamp> {
        let mut h = blake3::Hasher::new();
        h.update(&self.raw.volume.to_le_bytes());
        h.update(&self.raw.id);
        Some(Stamp {
            size: self.raw.size,
            modified: unix_ns(self.raw.modified)?,
            changed: unix_ns(self.raw.changed)?,
            identity: u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap()),
        })
    }

    /// Hash from the handle we checked, then verify the path still designates
    /// that same file. A replacement during a read must never seed the table.
    pub(crate) fn read_stable<T>(self, read: impl FnOnce(File) -> Option<T>) -> Option<T> {
        let value = read(self.file)?;
        let (_, after) = pyrn_win32::open_stamped(self.path, self.raw.volume as u32)?;
        (after == self.raw).then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ntfs_handles_reject_concurrent_writers_and_replacements() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let Some(volume) = pyrn_win32::fixed_ntfs_volume(dir) else {
            return;
        };
        let path = dir.join("module.py");
        std::fs::write(&path, b"x").unwrap();
        let writer = File::options().write(true).open(&path).unwrap();
        assert!(PinnedFile::open(&path, volume).is_none());
        drop(writer);
        assert!(PinnedFile::open(&path, volume ^ 1).is_none());
        let pinned = PinnedFile::open(&path, volume).unwrap();
        let stamp = pinned.stamp().unwrap();
        assert_eq!(stamp.size, 1);
        assert!(stamp.modified > 0 && stamp.changed > 0);
        let result = pinned.read_stable(|_| {
            std::fs::rename(&path, dir.join("moved.py")).unwrap();
            std::fs::write(&path, b"y").unwrap();
            Some(())
        });
        assert!(result.is_none());
        assert_ne!(
            PinnedFile::open(&path, volume)
                .unwrap()
                .stamp()
                .unwrap()
                .identity,
            stamp.identity
        );
    }

    #[test]
    fn local_ntfs_reparse_points_do_not_supply_stamps() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let Some(volume) = pyrn_win32::fixed_ntfs_volume(dir) else {
            return;
        };
        let path = dir.join("real.py");
        std::fs::write(&path, b"x").unwrap();
        let link = dir.join("alias.py");
        if std::os::windows::fs::symlink_file(&path, &link).is_ok() {
            assert!(PinnedFile::open(&link, volume).is_none());
        }
        let target = dir.join("package");
        std::fs::create_dir_all(target.join("nested")).unwrap();
        let scan = ScanVolume::new(dir);
        assert_eq!(scan.for_directory(&target.join("nested")), Some(volume));
        assert_eq!(scan.for_directory(&target.join("..")), None);
        assert_eq!(scan.for_directory(&target.join("missing")), None);
        let alias = dir.join("alias");
        if std::os::windows::fs::symlink_dir(&target, &alias).is_ok() {
            assert!(pyrn_win32::fixed_ntfs_volume(&alias).is_none());
            assert_eq!(scan.for_directory(&alias.join("nested")), None);
        }
    }
}
