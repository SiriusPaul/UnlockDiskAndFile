from __future__ import annotations
import ctypes
from ctypes import wintypes
import psutil
from typing import Callable, Dict, List, Optional
from .privileges import enable_debug_privilege
import threading

# --- Nt / Structures ---
ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

# SystemInformationClass value for SystemExtendedHandleInformation
SystemExtendedHandleInformation = 0x40

# NtQuerySystemInformation prototype
NtQuerySystemInformation = ntdll.NtQuerySystemInformation
NtQuerySystemInformation.argtypes = [wintypes.ULONG, wintypes.LPVOID, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
NtQuerySystemInformation.restype = wintypes.ULONG

# NtDuplicateObject
NtDuplicateObject = ntdll.NtDuplicateObject
NtDuplicateObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE), wintypes.ACCESS_MASK, wintypes.ULONG, wintypes.ULONG]
NtDuplicateObject.restype = wintypes.ULONG

# NtQueryObject
NtQueryObject = ntdll.NtQueryObject
NtQueryObject.argtypes = [wintypes.HANDLE, wintypes.ULONG, wintypes.LPVOID, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
NtQueryObject.restype = wintypes.ULONG

# OpenProcess
OpenProcess = kernel32.OpenProcess
OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
OpenProcess.restype = wintypes.HANDLE

CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

PROCESS_DUP_HANDLE = 0x40
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_ALL_ACCESS = 0x1F0FFF
DUPLICATE_SAME_ACCESS = 0x2
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004

# Structures based on public definitions
class SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX(ctypes.Structure):
    _fields_ = [
        ("Object", wintypes.PVOID),
        ("UniqueProcessId", wintypes.ULONG_PTR),
        ("HandleValue", wintypes.ULONG_PTR),
        ("GrantedAccess", wintypes.ULONG),
        ("CreatorBackTraceIndex", wintypes.USHORT),
        ("ObjectTypeIndex", wintypes.USHORT),
        ("HandleAttributes", wintypes.ULONG),
        ("Reserved", wintypes.ULONG),
    ]

class SYSTEM_HANDLE_INFORMATION_EX(ctypes.Structure):
    _fields_ = [
        ("NumberOfHandles", wintypes.ULONG_PTR),
        ("Reserved", wintypes.ULONG_PTR),
        # Followed by SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX[NumberOfHandles]
    ]

# UNICODE_STRING + OBJECT_NAME_INFORMATION for NtQueryObject(ObjectNameInformation=1)
class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", wintypes.LPWSTR)]

class OBJECT_NAME_INFORMATION(ctypes.Structure):
    _fields_ = [("Name", UNICODE_STRING)]

# QueryDosDevice
QueryDosDeviceW = kernel32.QueryDosDeviceW
QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
QueryDosDeviceW.restype = wintypes.DWORD


def _query_dos_device(letter: str) -> Optional[str]:
    if not letter or len(letter) < 1:
        return None
    if letter.endswith(':'):
        letter = letter[:-1]
    buf_size = 1024
    while True:
        buf = ctypes.create_unicode_buffer(buf_size)
        res = QueryDosDeviceW(f"{letter}:", buf, buf_size)
        if res == 0:
            err = ctypes.get_last_error()
            if err == 122:  # ERROR_INSUFFICIENT_BUFFER
                buf_size *= 2
                continue
            return None
        return buf.value.split('\x00')[0]


def _device_prefix_for_drive(drive_root: str) -> Optional[str]:
    # drive_root like 'E:\' or 'E:'
    if not drive_root:
        return None
    letter = drive_root[0]
    return _query_dos_device(letter)


def _get_object_name(handle: wintypes.HANDLE) -> Optional[str]:
    # ObjectNameInformation = 1
    length = wintypes.ULONG(0)
    # First call to get size
    status = NtQueryObject(handle, 1, None, 0, ctypes.byref(length))
    size = length.value
    if size == 0 or size > 1_000_000:
        return None
    buf = (ctypes.c_byte * size)()
    status = NtQueryObject(handle, 1, ctypes.byref(buf), size, ctypes.byref(length))
    if status != 0:
        return None
    oni = ctypes.cast(ctypes.byref(buf), ctypes.POINTER(OBJECT_NAME_INFORMATION)).contents
    if oni.Name.Length == 0 or not oni.Name.Buffer:
        return None
    return oni.Name.Buffer[: oni.Name.Length // 2]


def scan_drive_handles(drive_root: str, progress: Optional[Callable[[int, int], None]] = None, stop_flag: Optional[Callable[[], bool]] = None, max_handles: int | None = None) -> List[Dict]:
    """深度扫描：系统句柄枚举，定位匹配指定盘符(通过设备路径前缀)的文件对象。返回 [{pid, sample, appName, exe, source}]"""
    enable_debug_privilege()
    device_prefix = _device_prefix_for_drive(drive_root)
    if not device_prefix:
        return []
    # Normalize trailing backslash
    if not device_prefix.endswith('\\'):
        device_prefix += '\\'

    size = 0x10000
    while True:
        buf = ctypes.create_string_buffer(size)
        needed = wintypes.ULONG(0)
        status = NtQuerySystemInformation(SystemExtendedHandleInformation, buf, size, ctypes.byref(needed))
        if status == STATUS_INFO_LENGTH_MISMATCH:
            size = max(size * 2, needed.value + 0x1000)
            if size > 64 * 1024 * 1024:
                return []
            continue
        if status != 0:
            return []
        break

    # Interpret buffer
    # We manually read number of handles (ULONG_PTR) then skip reserved pointer
    # Use ctypes.c_size_t for portability
    class HEADER(ctypes.Structure):
        _fields_ = [("NumberOfHandles", ctypes.c_size_t), ("Reserved", ctypes.c_size_t)]
    header = HEADER.from_buffer_copy(buf)
    count = header.NumberOfHandles
    # The entries start after two pointers
    entry_type = SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
    entry_size = ctypes.sizeof(entry_type)
    entries_start = ctypes.addressof(buf) + ctypes.sizeof(HEADER)

    results: Dict[int, Dict] = {}

    def should_stop() -> bool:
        return stop_flag() if stop_flag else False

    for idx in range(count):
        if max_handles and idx >= max_handles:
            break
        if idx % 1024 == 0 and progress:
            progress(idx, count)
        if should_stop():
            break
        entry_ptr = entries_start + idx * entry_size
        entry = entry_type.from_address(entry_ptr)
        pid = int(entry.UniqueProcessId & 0xFFFFFFFF)
        # Skip System Idle (0) and System (4) typically
        if pid == 0:
            continue
        # Open process
        hProcess = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not hProcess:
            continue
        try:
            dup_handle = wintypes.HANDLE()
            status = NtDuplicateObject(hProcess, wintypes.HANDLE(int(entry.HandleValue)), kernel32.GetCurrentProcess(), ctypes.byref(dup_handle), 0, 0, DUPLICATE_SAME_ACCESS)
            if status != 0:
                continue
            try:
                name = _get_object_name(dup_handle)
                if not name:
                    continue
                # Match device prefix
                if not name.startswith(device_prefix):
                    continue
                # Convert to drive path
                rel = name[len(device_prefix):]
                sample_path = f"{drive_root[0].upper()}:\\{rel}" if rel else f"{drive_root[0].upper()}:\\"
                if pid not in results:
                    # process info
                    try:
                        p = psutil.Process(pid)
                        app_name = p.name() or ""
                        exe = p.exe() or ""
                    except Exception:
                        app_name = ""
                        exe = ""
                    results[pid] = {"pid": pid, "appName": app_name, "exe": exe, "sample": sample_path, "source": "handle"}
            finally:
                if dup_handle:
                    CloseHandle(dup_handle)
        finally:
            CloseHandle(hProcess)

    # Progress complete
    if progress:
        progress(count, count)
    return list(results.values())


# Convenience wrapper for merging with quick scan

def deep_scan_merge(drive_root: str, quick_items: List[Dict], progress: Optional[Callable[[int, int], None]] = None, stop_flag: Optional[Callable[[], bool]] = None, max_handles: int | None = None) -> List[Dict]:
    handle_items = scan_drive_handles(drive_root, progress=progress, stop_flag=stop_flag, max_handles=max_handles)
    by_pid: Dict[int, Dict] = {}
    for item in quick_items:
        cp = dict(item)
        cp.setdefault('source', 'rm')
        by_pid[item['pid']] = cp
    for h in handle_items:
        existing = by_pid.get(h['pid'])
        if existing:
            # Merge sample if not present
            if 'sample' not in existing or not existing['sample']:
                existing['sample'] = h.get('sample')
            existing['source'] = existing.get('source', '') + ('+handle' if 'handle' not in existing.get('source', '') else '')
        else:
            by_pid[h['pid']] = h
    return list(by_pid.values())
