"""Verify root metadata absence across output writes and transient entries.

The runner still checks that the root contains no metadata candidates before
and after the interval. This helper does not change ordinary directory proofs.
"""

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import stat
import struct
import sys
import time


_FILE_ATTRIBUTE_DIRECTORY = 0x10
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_FILE_ATTRIBUTE_SPECIAL = _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
_USN_FILE_CREATE = 0x100
_USN_FILE_DELETE = 0x200
_USN_CLOSE = 0x80000000
_USN_NAMESPACE = _USN_FILE_CREATE | _USN_FILE_DELETE
_USN_FILE_DATA = 0x7  # data overwrite, extend, truncate
_USN_ORDINARY_FILE = _USN_NAMESPACE | _USN_CLOSE | _USN_FILE_DATA | 0x8000  # basic info
_NOTIFICATION_ACTIONS = {1: _USN_FILE_CREATE, 2: _USN_FILE_DELETE}
_NOTIFICATION_HEADER = struct.Struct("<II6qIIQQHBB")
_USN_RECORD_HEADER = struct.Struct("<IHH")
_USN_RECORD_FIELDS = struct.Struct("<qqIIIIHH")
_USN_QUERY_V2 = struct.Struct("<QqqqqQQHHIQQ")
_USN_READ = struct.Struct("<qIIQQQHH4x")
_FSCTL_QUERY_USN_JOURNAL = 0x900F4
_FSCTL_READ_UNPRIVILEGED_USN_JOURNAL = 0x903AB
_READ_DIRECTORY_NOTIFY_FULL_INFORMATION = 3
_FILE_ID_INFO_CLASS = 18
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_WAIT_OBJECT = 0
_WAIT_TIMEOUT = 258
_BUFFER_BYTES = 65536
_MAX_JOURNAL_BYTES = 4 * 1024 * 1024
_MAX_EVENTS = 512
_MAX_REQUEST_BYTES = 8192
_NOTIFICATION_DEADLINE_S = 1.0


class _Unverified(Exception):
    """The directory cannot supply a complete proof."""


def _require(condition):
    if not condition:
        raise _Unverified


class _Overlapped(ctypes.Structure):
    _fields_ = (
        ("internal", ctypes.c_size_t),
        ("internal_high", ctypes.c_size_t),
        ("offset", wintypes.DWORD),
        ("offset_high", wintypes.DWORD),
        ("event", wintypes.HANDLE),
    )


class _WinApi:
    def __init__(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        handle, word, boolean = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL
        ptr, text = ctypes.c_void_p, wintypes.LPCWSTR
        word_ptr = ctypes.POINTER(word)
        overlapped_ptr = ctypes.POINTER(_Overlapped)

        def bind(name, restype, *argtypes):
            function = getattr(kernel, name)
            function.restype, function.argtypes = restype, argtypes
            return function

        self.open = bind("CreateFileW", handle, text, word, word, ptr, word, word, handle)
        self.close = bind("CloseHandle", boolean, handle)
        self.event = bind("CreateEventW", handle, ptr, boolean, boolean, text)
        self.reset = bind("ResetEvent", boolean, handle)
        self.wait = bind("WaitForSingleObject", word, handle, word)
        self.cancel = bind("CancelIoEx", boolean, handle, overlapped_ptr)
        self.result = bind("GetOverlappedResult", boolean, handle, overlapped_ptr, word_ptr, boolean)
        self.notify = bind(
            "ReadDirectoryChangesExW", boolean,
            handle, ptr, word, boolean, word, word_ptr, overlapped_ptr, ptr, ctypes.c_int,
        )
        self.ioctl = bind("DeviceIoControl", boolean, handle, word, ptr, word, ptr, word, word_ptr, ptr)
        self.file_info = bind("GetFileInformationByHandleEx", boolean, handle, ctypes.c_int, ptr, word)
        self.drive_type = bind("GetDriveTypeW", word, text)
        self.volume_info = bind(
            "GetVolumeInformationW", boolean,
            text, wintypes.LPWSTR, word, word_ptr, word_ptr, word_ptr, wintypes.LPWSTR, word,
        )

    def local_ntfs(self, drive):
        filesystem = ctypes.create_unicode_buffer(16)
        return (
            self.drive_type(drive) == 3  # DRIVE_FIXED
            and self.volume_info(drive, None, 0, None, None, None, filesystem, len(filesystem))
            and filesystem.value == "NTFS"
        )

    def root_identity(self, handle):
        info = ctypes.create_string_buffer(24)
        _require(self.file_info(handle, _FILE_ID_INFO_CLASS, info, len(info)))
        volume, file_id, high = struct.unpack_from("<QQQ", info)
        _require(not high and file_id)
        return volume, file_id

    def control(self, volume, code, request=b"", capacity=_BUFFER_BYTES):
        output = ctypes.create_string_buffer(capacity)
        used = wintypes.DWORD()
        data = ctypes.create_string_buffer(request) if request else None
        _require(self.ioctl(volume, code, data, len(request), output, capacity, ctypes.byref(used), None))
        _require(used.value <= capacity)
        return output.raw[:used.value]

    def watermark(self, volume):
        data = self.control(volume, _FSCTL_QUERY_USN_JOURNAL, capacity=_USN_QUERY_V2.size)
        journal, first, next_usn, lowest_valid, _, _, _, minimum, maximum, flags, _, _ = _USN_QUERY_V2.unpack(data)
        # Nonzero flags include NTFS modified-range tracking, which can emit
        # V4 records. Keep this proof on the reviewed namespace record shapes.
        _require(2 <= minimum <= maximum <= 4 and not flags)
        return journal, first, next_usn, lowest_valid


class _Notifications:
    def __init__(self, api, root):
        self.api = api
        self.buffer = (wintypes.DWORD * (_BUFFER_BYTES // 4))()
        self.operation = None
        self.directory = api.open(str(root), 1, 7, None, 3, 0x42000000, None)
        # FILE_LIST_DIRECTORY, FILE_SHARE_READ|WRITE|DELETE, OPEN_EXISTING,
        # FILE_FLAG_OVERLAPPED|FILE_FLAG_BACKUP_SEMANTICS.
        _require(self.directory != _INVALID_HANDLE)
        self.event = api.event(None, True, False, None)
        if not self.event:
            api.close(self.directory)
            raise _Unverified

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        if self.operation is not None:
            self.api.cancel(self.directory, ctypes.byref(self.operation))
            if self.api.wait(self.event, 250) != _WAIT_OBJECT:
                # The kernel may still own the OVERLAPPED and buffer. The runner
                # interprets process exit without a final receipt as rejection.
                os._exit(1)
        self.api.close(self.event)
        self.api.close(self.directory)

    def arm(self):
        _require(self.operation is None and self.api.reset(self.event))
        operation = _Overlapped(event=self.event)
        _require(self.api.notify(
            self.directory, self.buffer, _BUFFER_BYTES, False,
            3, None, ctypes.byref(operation), None, _READ_DIRECTORY_NOTIFY_FULL_INFORMATION,
        ))
        self.operation = operation

    def read(self, timeout_ms):
        _require(self.operation is not None)
        status = self.api.wait(self.event, timeout_ms)
        if status == _WAIT_TIMEOUT:
            return None
        _require(status == _WAIT_OBJECT)
        used = wintypes.DWORD()
        completed = self.api.result(self.directory, ctypes.byref(self.operation), ctypes.byref(used), False)
        self.operation = None
        _require(completed and 0 < used.value <= _BUFFER_BYTES)
        return ctypes.string_at(self.buffer, used.value)


def _path_and_outputs(request):
    _require(type(request) is dict and set(request) == {"root", "outputs"})
    root, outputs = request["root"], request["outputs"]
    _require(type(root) is str and type(outputs) is list and 0 < len(outputs) <= 32)
    # Rust's canonical Windows paths can carry the extended-length prefix.
    root = root.removeprefix("\\\\?\\")
    path = Path(root)
    _require(
        path.is_absolute() and len(path.drive) == 2 and path.drive[0].isascii()
        and path.drive[0].isalpha() and path.drive[1] == ":" and len(path.parts) > 1
        and ".." not in path.parts
    )
    names = set()
    is_reserved = getattr(os.path, "isreserved", lambda name: Path(name).is_reserved())
    for name in outputs:
        _require(
            type(name) is str and 0 < len(name) <= 255 and name.isascii()
            and all(ch.isalnum() or ch in "._-" for ch in name)
            and not name.endswith(".") and not is_reserved(name)
            and not name.lower().endswith((".dist-info", ".egg-info")) and name.lower() != "egg-info"
        )
        names.add(name)
    _require(len({name.lower() for name in names}) == len(outputs))
    return path, names


def _ancestry(root, serial):
    ids = []
    for path in (root, *root.parents):
        entry = path.stat(follow_symlinks=False)
        _require(
            entry.st_dev == serial and 0 < entry.st_ino < (1 << 64)
            and stat.S_ISDIR(entry.st_mode) and not entry.st_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT
        )
        ids.append(entry.st_ino)
    return tuple(ids)


def _output_ids(root, names, serial):
    ids = {}
    for name in names:
        entry = (root / name).stat(follow_symlinks=False)
        _require(
            entry.st_dev == serial and 0 < entry.st_ino < (1 << 64) and entry.st_nlink == 1
            and stat.S_ISREG(entry.st_mode) and not entry.st_file_attributes & _FILE_ATTRIBUTE_SPECIAL
            and entry.st_ino not in ids
        )
        ids[entry.st_ino] = name
    return ids


def _journal_actions(api, volume, start, end, root_id, ancestor_ids):
    journal, _, cursor, _ = start
    end_journal, first, stop, lowest_valid = end
    _require(
        journal == end_journal and max(first, lowest_valid, 0) <= cursor <= stop
        and stop - cursor <= _MAX_JOURNAL_BYTES
    )
    outstanding_actions = set()
    closed_actions = set()
    remaining = _MAX_JOURNAL_BYTES

    while cursor < stop:
        # Request every supported record version. Selecting V2 alone could
        # let the kernel omit records before we can reject unsupported shapes.
        request = _USN_READ.pack(cursor, 0xFFFFFFFF, 0, 0, 0, journal, 2, 4)
        data = api.control(volume, _FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, request)
        remaining -= len(data)
        _require(len(data) >= 8 and remaining >= 0)
        next_cursor, = struct.unpack_from("<q", data)
        _require(cursor < next_cursor)
        offset, previous = 8, cursor - 1
        while offset < len(data):
            size, major, minor = _USN_RECORD_HEADER.unpack_from(data, offset)
            _require(major in (2, 3) and minor == 0 and size <= len(data) - offset and size % 8 == 0)
            refs = offset + _USN_RECORD_HEADER.size
            if major == 2:
                file_id, parent = struct.unpack_from("<QQ", data, refs)
                fields = refs + 16
            else:
                file_id, high, parent, parent_high = struct.unpack_from("<QQQQ", data, refs)
                _require(not high and not parent_high)  # NTFS references match the watcher's 64-bit IDs.
                fields = refs + 32
            _require(fields + _USN_RECORD_FIELDS.size <= offset + size)
            usn, _, reason, _, _, attrs, name_size, _ = _USN_RECORD_FIELDS.unpack_from(data, fields)
            _require(
                previous < usn < next_cursor and not name_size
            )
            previous, offset = usn, offset + size
            if usn >= stop:
                continue
            if file_id in ancestor_ids:
                _require(not reason & ~_USN_CLOSE)
            if parent != root_id:
                continue
            _require(not reason & ~_USN_ORDINARY_FILE)
            action = reason & _USN_NAMESPACE
            if not action:
                continue
            _require(
                action in _NOTIFICATION_ACTIONS.values() and file_id and not attrs & _FILE_ATTRIBUTE_REPARSE_POINT
            )
            is_dir = bool(attrs & _FILE_ATTRIBUTE_DIRECTORY)
            key = (file_id, action, is_dir)
            # CREATE may recur as flags accumulate before the first CLOSE for
            # the same open. Another occurrence after CLOSE is ambiguous.
            _require(key not in closed_actions)
            if action == _USN_FILE_CREATE:
                _require((file_id, _USN_FILE_DELETE, is_dir) not in outstanding_actions)
            outstanding_actions.add(key)
            _require(len(outstanding_actions) <= _MAX_EVENTS)
            if reason & _USN_CLOSE:
                closed_actions.add(key)
        cursor = next_cursor
    return outstanding_actions


def _named_actions(watch, root_id, names, first_ids, final_ids, obligations):
    live = first_ids.copy()
    directories = set()
    pending = obligations.copy()
    deadline = time.monotonic() + _NOTIFICATION_DEADLINE_S
    while True:
        timeout_ms = max(0, int((deadline - time.monotonic()) * 1000)) if pending else 0
        data = watch.read(timeout_ms)
        if data is None:
            return not pending and live == final_ids
        offset = 0
        while True:
            next_offset, action, *_times, attrs, _, file_id, parent, name_size, flags, reserved = (
                _NOTIFICATION_HEADER.unpack_from(data, offset)
            )
            name_start = offset + _NOTIFICATION_HEADER.size
            name_end = name_start + name_size
            _require(
                action in _NOTIFICATION_ACTIONS and file_id and parent == root_id
                and not attrs & _FILE_ATTRIBUTE_REPARSE_POINT and flags in (1, 3) and not reserved
                and 0 < name_size <= 510 and name_size % 2 == 0 and name_end <= len(data)
            )
            name = data[name_start:name_end].decode("utf-16-le")
            is_dir = bool(attrs & _FILE_ATTRIBUTE_DIRECTORY)
            key = (file_id, _NOTIFICATION_ACTIONS[action], is_dir)
            _require(key in pending)
            if name in names:
                _require(not is_dir)
            else:
                # A new non-candidate is harmless only if it also disappears
                # under the same file ID. The final live set checks the pair.
                _require(
                    name.isascii() and all(ch.isalnum() or ch in "._-" for ch in name)
                    and not name.endswith(".") and name.lower() != "egg-info"
                    and not name.lower().endswith((".dist-info", ".egg-info"))
                )
            if action == 1:
                _require(file_id not in live and name not in live.values())
                live[file_id] = name
                if is_dir:
                    directories.add(file_id)
            else:
                _require(live.get(file_id) == name and (file_id in directories) == is_dir)
                directories.discard(file_id)
                del live[file_id]
            pending.remove(key)
            if not next_offset:
                break
            _require(next_offset % 4 == 0 and name_end - offset <= next_offset < len(data) - offset)
            offset += next_offset
        if not pending:
            return live == final_ids
        _require(time.monotonic() < deadline)
        watch.arm()


def _emit(value):
    sys.stdout.buffer.write(value + b"\n")
    sys.stdout.buffer.flush()


def _verify():
    _require(os.name == "nt")
    line = sys.stdin.buffer.readline(_MAX_REQUEST_BYTES + 1)
    _require(len(line) <= _MAX_REQUEST_BYTES and line.endswith(b"\n"))
    root, names = _path_and_outputs(json.loads(line.decode("utf-8")))
    api = _WinApi()
    _require(api.local_ntfs(root.anchor))
    volume = api.open("\\\\.\\" + root.drive, 0x20, 3, None, 3, 0x80, None)  # FILE_TRAVERSE
    _require(volume != _INVALID_HANDLE)
    try:
        with _Notifications(api, root) as watch:
            watch.arm()
            serial, root_id = api.root_identity(watch.directory)
            start = api.watermark(volume)
            ancestors = _ancestry(root, serial)
            _require(ancestors[0] == root_id)
            initial = _output_ids(root, names, serial)
            _emit(b"ready")
            _require(sys.stdin.buffer.readline(8) == b"finish\n")
            final = _output_ids(root, names, serial)
            _require(_ancestry(root, serial) == ancestors)
            end = api.watermark(volume)
            obligations = _journal_actions(api, volume, start, end, root_id, frozenset(ancestors))
            _require(_named_actions(watch, root_id, names, initial, final, obligations))
            _require(api.root_identity(watch.directory) == (serial, root_id))
            _require(_ancestry(root, serial) == ancestors and _output_ids(root, names, serial) == final)
            current_journal, first, latest, lowest_valid = api.watermark(volume)
            _require(start[0] == current_journal and max(first, lowest_valid) <= start[2] <= end[2] <= latest)
    finally:
        api.close(volume)


if __name__ == "__main__":
    try:
        _verify()
    except (AttributeError, OSError, ValueError, struct.error, _Unverified):
        _emit(b"rejected")
    else:
        _emit(b"verified")
