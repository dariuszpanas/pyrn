//! Small Windows-only boundary for PyRN's cache and worker supervisor.
#![cfg(windows)]

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_STANDARD_INFO, FileBasicInfo, FileIdInfo,
    FileStandardInfo, GetDriveTypeW, GetFileInformationByHandleEx, GetVolumeInformationW,
    GetVolumePathNameW,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows_sys::Win32::UI::Shell::{FOLDERID_Documents, FOLDERID_Profile, SHGetKnownFolderPath};
use windows_sys::core::{GUID, PWSTR};

/// A directory without a mount point, junction or other reparse tag.
pub fn plain_directory(directory: &Path) -> bool {
    directory.symlink_metadata().is_ok_and(|meta| {
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    })
}

/// Serial of the fixed NTFS volume hosting this directory, for checking
/// against each open file. Skip directory junctions and symlinks.
pub fn fixed_ntfs_volume(directory: &Path) -> Option<u32> {
    if !plain_directory(directory) {
        return None;
    }
    let mut path: Vec<_> = directory.as_os_str().encode_wide().collect();
    if path.contains(&0) {
        return None;
    }
    path.push(0);
    let mut volume = vec![0u16; path.len().max(261) + 1];
    let mut fs = [0u16; 32];
    let mut serial = 0;
    // SAFETY: path is NUL-terminated. Each output buffer is writable for its
    // stated number of UTF-16 units. Only use the returned root on success.
    let ok = unsafe {
        GetVolumePathNameW(path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) != 0
            && GetDriveTypeW(volume.as_ptr()) == DRIVE_FIXED
            && GetVolumeInformationW(
                volume.as_ptr(),
                ptr::null_mut(),
                0,
                &mut serial,
                ptr::null_mut(),
                ptr::null_mut(),
                fs.as_mut_ptr(),
                fs.len() as u32,
            ) != 0
    };
    (ok && fs[..5].iter().copied().eq("NTFS\0".encode_utf16())).then_some(serial)
}

/// File times are in 100 ns ticks since 1601. The identity is scoped to a volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStamp {
    pub size: u64,
    pub modified: i64,
    pub changed: i64,
    pub volume: u64,
    pub id: [u8; 16],
}

/// Open a regular file without following a final reparse point. Omit write
/// sharing so an open writer with deferred timestamp updates forces a miss.
/// Read the actual file's times even if another hard link was used to edit it.
pub fn open_stamped(path: &Path, volume: u32) -> Option<(File, FileStamp)> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let handle = file.as_raw_handle();
    let mut basic = FILE_BASIC_INFO::default();
    let mut standard = FILE_STANDARD_INFO::default();
    let mut identity = FILE_ID_INFO::default();
    // SAFETY: file keeps the handle alive. Each synchronous query receives
    // writable, aligned storage of exactly the type and size for its class.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            ptr::from_mut(&mut basic).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        ) != 0
            && GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                ptr::from_mut(&mut standard).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            ) != 0
            && GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                ptr::from_mut(&mut identity).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            ) != 0
    };
    if !ok
        || basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || standard.Directory
        || standard.DeletePending
        || identity.VolumeSerialNumber as u32 != volume
        || identity.FileId.Identifier == [0; 16]
    {
        return None;
    }
    let stamp = FileStamp {
        size: standard.EndOfFile.try_into().ok()?,
        modified: basic.LastWriteTime,
        changed: basic.ChangeTime,
        volume: identity.VolumeSerialNumber,
        id: identity.FileId.Identifier,
    };
    Some((file, stamp))
}

/// Create a private, non-inheritable job. Closing the returned handle stops
/// the worker and its descendants even if the worker has already exited.
pub fn worker_job(child: &tokio::process::Child) -> io::Result<OwnedHandle> {
    let process = child.raw_handle().ok_or(io::ErrorKind::InvalidInput)?;
    // SAFETY: null arguments select an unnamed job and default security.
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful creation transferred the sole owned handle to us.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: job and borrowed child keep both handles live. limits matches
    // the specified class and remains valid until the synchronous call returns.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) != 0
            && AssignProcessToJobObject(job.as_raw_handle(), process) != 0
    };
    if ok {
        Ok(job)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn known_folder_path(folder_id: &GUID) -> Option<PathBuf> {
    let mut raw: PWSTR = ptr::null_mut();
    // SAFETY: `folder_id` points to a valid KNOWNFOLDERID GUID, flags=0 and null
    // token query the current user's known folder, and `raw` receives a
    // CoTaskMem-allocated NUL-terminated UTF-16 string.
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, ptr::null_mut(), &mut raw) };
    if hr != 0 || raw.is_null() {
        if !raw.is_null() {
            // SAFETY: Microsoft docs require freeing `raw` with `CoTaskMemFree`
            // whenever `SHGetKnownFolderPath` populates it, even on error.
            unsafe { CoTaskMemFree(raw.cast()) };
        }
        return None;
    }
    // SAFETY: On S_OK (`hr == 0`), `raw` is a valid NUL-terminated UTF-16 buffer
    // allocated by `SHGetKnownFolderPath` that remains valid until `CoTaskMemFree`.
    let path = unsafe {
        let mut len = 0usize;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let wide = std::slice::from_raw_parts(raw, len);
        let os = OsString::from_wide(wide);
        CoTaskMemFree(raw.cast());
        PathBuf::from(os)
    };
    (!path.as_os_str().is_empty()).then_some(path)
}

/// Resolve the current Windows user's Documents known folder (`FOLDERID_Documents`),
/// accounting for folder redirection such as OneDrive.
pub fn documents_dir() -> Option<PathBuf> {
    known_folder_path(&FOLDERID_Documents)
}

/// Resolve the current Windows user's profile known folder (`FOLDERID_Profile`).
pub fn user_profile_dir() -> Option<PathBuf> {
    known_folder_path(&FOLDERID_Profile)
}
