"""Windows counterpart of openat() with O_NOFOLLOW, standard library only.

Python on Windows has neither ``dir_fd`` nor ``O_NOFOLLOW``. This module gives the same
guarantee through the Windows API:

* Each path component is opened relative to the open handle of its parent (``NtOpenFile`` with
  ``RootDirectory``), so renaming or replacing a folder during a check cannot redirect it.
* The open never follows a link. The attributes come from the handle that is read afterwards, so
  there is no gap between check and use. Symlinks, junctions and mounted folders are refused.
* The path Windows reports for the opened handle must be the parent's path plus the exact name
  that was asked for. That refuses wrong upper or lower case, 8.3 short names and any redirect.
* Names that Windows programs read as something else are refused before the open: alternate data
  streams, device names, and names that end in a dot or a space.

Every function returns an ordinary file descriptor. The caller reads and closes it with ``os``.
"""

from __future__ import annotations

import ctypes
import errno
import msvcrt
import os
import stat
import struct
from ctypes import wintypes

_SHARE_READ_WRITE_DELETE = 0x7
_SYNCHRONIZE = 0x00100000
_FILE_READ_DATA = 0x0001  # FILE_LIST_DIRECTORY on a directory
_FILE_TRAVERSE = 0x0020
_FILE_READ_ATTRIBUTES = 0x0080
_ACCESS_ATTRIBUTES = _SYNCHRONIZE | _FILE_READ_ATTRIBUTES
_ACCESS_FILE = _ACCESS_ATTRIBUTES | _FILE_READ_DATA
_ACCESS_DIRECTORY = _ACCESS_FILE | _FILE_TRAVERSE

_OPEN_EXISTING = 3
_FLAG_BACKUP_SEMANTICS = 0x02000000
_FLAG_OPEN_REPARSE_POINT = 0x00200000

_OPTION_DIRECTORY = 0x00000001
_OPTION_SYNCHRONOUS = 0x00000020
_OPTION_OPEN_REPARSE_POINT = 0x00200000
_OBJ_CASE_INSENSITIVE = 0x40

_INFO_FULL_DIRECTORY = 14
_INFO_FULL_DIRECTORY_RESTART = 15
_ERROR_NO_MORE_FILES = 18
_VOLUME_NAME_NT = 0x2
_MAX_PATH_CHARS = 32768
_MAX_NAME_BYTES = 255 * 2

_INVALID_NAME_CHARS = frozenset('<>:"/\\|?*')
_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"{port}{digit}" for port in ("COM", "LPT") for digit in "123456789\xb9\xb2\xb3"}
)


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("RootDirectory", wintypes.HANDLE),
        ("ObjectName", ctypes.POINTER(_UnicodeString)),
        ("Attributes", wintypes.ULONG),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p)]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll")

_CreateFileW = _kernel32.CreateFileW
_CreateFileW.restype = wintypes.HANDLE
_CreateFileW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]
_CloseHandle = _kernel32.CloseHandle
_CloseHandle.restype = wintypes.BOOL
_CloseHandle.argtypes = [wintypes.HANDLE]
_GetFileInformationByHandleEx = _kernel32.GetFileInformationByHandleEx
_GetFileInformationByHandleEx.restype = wintypes.BOOL
_GetFileInformationByHandleEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
]
_GetFinalPathNameByHandleW = _kernel32.GetFinalPathNameByHandleW
_GetFinalPathNameByHandleW.restype = wintypes.DWORD
_GetFinalPathNameByHandleW.argtypes = [
    wintypes.HANDLE,
    wintypes.LPWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
]
_NtOpenFile = _ntdll.NtOpenFile
_NtOpenFile.restype = wintypes.LONG
_NtOpenFile.argtypes = [
    ctypes.POINTER(wintypes.HANDLE),
    wintypes.DWORD,
    ctypes.POINTER(_ObjectAttributes),
    ctypes.POINTER(_IoStatusBlock),
    wintypes.ULONG,
    wintypes.ULONG,
]
_RtlNtStatusToDosError = _ntdll.RtlNtStatusToDosError
_RtlNtStatusToDosError.restype = wintypes.ULONG
_RtlNtStatusToDosError.argtypes = [wintypes.LONG]


def _last_error() -> OSError:
    return ctypes.WinError(ctypes.get_last_error())


def is_ambiguous_name(name: str) -> bool:
    """True when ordinary Windows programs would not read this name as a file in its folder."""
    return (
        name[-1:] in (".", " ", "")
        or any(char in _INVALID_NAME_CHARS or ord(char) < 32 for char in name)
        or name.split(".", 1)[0].rstrip(" ").upper() in _DEVICE_NAMES
    )


def _final_path(fd: int) -> str:
    handle = msvcrt.get_osfhandle(fd)
    buffer = ctypes.create_unicode_buffer(_MAX_PATH_CHARS)
    length = _GetFinalPathNameByHandleW(handle, buffer, _MAX_PATH_CHARS, _VOLUME_NAME_NT)
    if not 0 < length < _MAX_PATH_CHARS:
        raise _last_error()
    return buffer.value


def _to_fd(handle: int) -> int:
    """Give the handle to the C runtime; from then on os.close() closes it."""
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        _CloseHandle(handle)
        raise


def _is_link(info: os.stat_result) -> bool:
    return bool(info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _refuse_link(fd: int) -> None:
    if _is_link(os.fstat(fd)):
        raise OSError(errno.ELOOP, "symbolic link, junction or other reparse point")


def _open_fd_at(parent_fd: int, name: str, access: int, options: int) -> int:
    size = len(name.encode("utf-16-le", "surrogatepass"))
    if size > _MAX_NAME_BYTES:
        raise OSError(errno.ENAMETOOLONG, "file name is too long")
    text = ctypes.create_unicode_buffer(name)
    unicode_name = _UnicodeString(size, size, ctypes.addressof(text))
    attributes = _ObjectAttributes(
        ctypes.sizeof(_ObjectAttributes),
        msvcrt.get_osfhandle(parent_fd),
        ctypes.pointer(unicode_name),
        _OBJ_CASE_INSENSITIVE,
        None,
        None,
    )
    handle = wintypes.HANDLE()
    status = _NtOpenFile(
        ctypes.byref(handle),
        access,
        ctypes.byref(attributes),
        ctypes.byref(_IoStatusBlock()),
        _SHARE_READ_WRITE_DELETE,
        options | _OPTION_SYNCHRONOUS | _OPTION_OPEN_REPARSE_POINT,
    )
    if status < 0:
        raise ctypes.WinError(_RtlNtStatusToDosError(status))
    return _to_fd(handle.value)


def open_path(path: str | os.PathLike[str], *, directory: bool) -> int:
    """Open a path the user typed. Like O_NOFOLLOW, only its last component may not be a link."""
    full = os.path.abspath(path)
    if full.startswith("\\\\.\\") or ":" in os.path.splitdrive(full)[1]:
        raise OSError(errno.EINVAL, "device or alternate data stream")
    if not full.startswith("\\\\?\\"):  # no 260 character limit behind this prefix
        full = "\\\\?\\UNC" + full[1:] if full.startswith("\\\\") else "\\\\?\\" + full
    handle = _CreateFileW(
        full,
        _ACCESS_DIRECTORY if directory else _ACCESS_FILE,
        _SHARE_READ_WRITE_DELETE,
        None,
        _OPEN_EXISTING,
        _FLAG_BACKUP_SEMANTICS | _FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle in (None, wintypes.HANDLE(-1).value):
        raise _last_error()
    fd = _to_fd(handle)
    try:
        _refuse_link(fd)
        if directory and not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.ENOTDIR, "not a directory")
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_at(parent_fd: int, name: str, *, directory: bool) -> int:
    """Open one component below an open directory without following a link."""
    if is_ambiguous_name(name):
        raise OSError(errno.EINVAL, "name has a special meaning on Windows")
    fd = _open_fd_at(
        parent_fd,
        name,
        _ACCESS_DIRECTORY if directory else _ACCESS_FILE,
        _OPTION_DIRECTORY if directory else 0,
    )
    try:
        _refuse_link(fd)
        actual = _final_path(fd)
        if actual != _final_path(parent_fd).rstrip("\\") + "\\" + name:
            stored = actual.rpartition("\\")[2]
            raise OSError(errno.EINVAL, f"the file on disk is named {stored!r}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def lstat_at(parent_fd: int, name: str) -> os.stat_result:
    """os.lstat(name, dir_fd=parent_fd): any reparse point is reported as a symlink."""
    fd = _open_fd_at(parent_fd, name, _ACCESS_ATTRIBUTES, 0)
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    return os.stat_result((stat.S_IFLNK | 0o777, *info[1:])) if _is_link(info) else info


def list_names(directory_fd: int) -> list[str]:
    """Names in an open directory, read through its handle."""
    handle = msvcrt.get_osfhandle(directory_fd)
    buffer = ctypes.create_string_buffer(65536)
    names: list[str] = []
    info_class = _INFO_FULL_DIRECTORY_RESTART
    while _GetFileInformationByHandleEx(handle, info_class, buffer, len(buffer)):
        info_class = _INFO_FULL_DIRECTORY
        records = buffer.raw
        offset = 0
        step = 1
        while step:  # FILE_FULL_DIR_INFO: next offset at 0, name length at 60, name at 68
            (step,) = struct.unpack_from("<I", records, offset)
            (size,) = struct.unpack_from("<I", records, offset + 60)
            start = offset + 68
            names.append(records[start : start + size].decode("utf-16-le", "surrogatepass"))
            offset += step
    if ctypes.get_last_error() != _ERROR_NO_MORE_FILES:
        raise _last_error()
    return [name for name in names if name not in (".", "..")]
