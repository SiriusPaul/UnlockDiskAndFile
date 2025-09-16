from __future__ import annotations
import ctypes
from ctypes import wintypes
import psutil
from typing import Callable, Dict, List, Optional, Tuple
from .privileges import enable_debug_privilege
import time
import os

# ========== NTDLL / Kernel32 基础 ==========
ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

SystemExtendedHandleInformation = 0x40
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004

# NtQuerySystemInformation
NtQuerySystemInformation = ntdll.NtQuerySystemInformation
NtQuerySystemInformation.argtypes = [wintypes.ULONG, wintypes.LPVOID, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
NtQuerySystemInformation.restype = wintypes.ULONG

# NtQueryObject
NtQueryObject = ntdll.NtQueryObject
NtQueryObject.argtypes = [wintypes.HANDLE, wintypes.ULONG, wintypes.LPVOID, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
NtQueryObject.restype = wintypes.ULONG

# 进程/句柄相关 API
OpenProcess = kernel32.OpenProcess
OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
OpenProcess.restype = wintypes.HANDLE

CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

DuplicateHandle = kernel32.DuplicateHandle
DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
DuplicateHandle.restype = wintypes.BOOL

PROCESS_DUP_HANDLE = 0x40
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
DUPLICATE_SAME_ACCESS = 0x2

# ========== 结构 ==========
class SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX(ctypes.Structure):
    _fields_ = [
        ("Object", ctypes.c_void_p),
        ("UniqueProcessId", ctypes.c_size_t),
        ("HandleValue", ctypes.c_size_t),
        ("GrantedAccess", wintypes.ULONG),
        ("CreatorBackTraceIndex", wintypes.USHORT),
        ("ObjectTypeIndex", wintypes.USHORT),
        ("HandleAttributes", wintypes.ULONG),
        ("Reserved", wintypes.ULONG),
    ]

class SYSTEM_HANDLE_INFORMATION_EX_HEADER(ctypes.Structure):
    _fields_ = [("NumberOfHandles", ctypes.c_size_t), ("Reserved", ctypes.c_size_t)]

# Fallback 旧结构（简化，不严格使用）
class SYSTEM_HANDLE_TABLE_ENTRY_INFO_FALLBACK(ctypes.Structure):
    _fields_ = [
        ("UniqueProcessId", wintypes.USHORT),
        ("CreatorBackTraceIndex", wintypes.USHORT),
        ("ObjectTypeIndex", ctypes.c_ubyte),
        ("HandleAttributes", ctypes.c_ubyte),
        ("HandleValue", wintypes.USHORT),
        ("Object", ctypes.c_void_p),
        ("GrantedAccess", wintypes.ULONG),
    ]

class SYSTEM_HANDLE_INFORMATION_FALLBACK(ctypes.Structure):
    _fields_ = [("NumberOfHandles", wintypes.ULONG)]

# 对象名称结构
class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", wintypes.LPWSTR)]

class OBJECT_NAME_INFORMATION(ctypes.Structure):
    _fields_ = [("Name", UNICODE_STRING)]

# QueryDosDevice
QueryDosDeviceW = kernel32.QueryDosDeviceW
QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
QueryDosDeviceW.restype = wintypes.DWORD

MAX_OBJECT_NAME = 32768

# ========== 工具函数 ==========

def _query_dos_device(letter: str) -> Optional[str]:
    if not letter:
        return None
    if letter.endswith(':'):
        letter = letter[:-1]
    size = 512
    while size <= 1 << 15:
        buf = ctypes.create_unicode_buffer(size)
        res = QueryDosDeviceW(f"{letter}:", buf, size)
        if res == 0:
            err = ctypes.get_last_error()
            if err == 122:  # 需要更大缓冲
                size *= 2
                continue
            return None
        return buf.value.split('\x00')[0]
    return None

def _device_prefix_for_drive(drive_root: str) -> Optional[str]:
    if not drive_root:
        return None
    return _query_dos_device(drive_root[0])

def _safe_nt_query_system(info_class: int, initial: int = 0x10000, upper: int = 64 * 1024 * 1024) -> Tuple[Optional[ctypes.Array], int]:
    size = initial
    while size <= upper:
        buf = ctypes.create_string_buffer(size)
        needed = wintypes.ULONG(0)
        try:
            status = NtQuerySystemInformation(info_class, buf, size, ctypes.byref(needed))
        except Exception:
            return None, 0
        if status == STATUS_INFO_LENGTH_MISMATCH:
            size = max(size * 2, needed.value + 0x1000)
            continue
        if status != 0:
            return None, 0
        return buf, size
    return None, 0

def _get_object_name(handle: wintypes.HANDLE) -> Optional[str]:
    try:
        length = wintypes.ULONG(0)
        NtQueryObject(handle, 1, None, 0, ctypes.byref(length))
        size = length.value
        if size == 0 or size > MAX_OBJECT_NAME:
            return None
        buf = (ctypes.c_byte * size)()
        status = NtQueryObject(handle, 1, ctypes.byref(buf), size, ctypes.byref(length))
        if status != 0:
            return None
        oni = ctypes.cast(ctypes.byref(buf), ctypes.POINTER(OBJECT_NAME_INFORMATION)).contents
        if oni.Name.Length == 0 or not oni.Name.Buffer:
            return None
        return oni.Name.Buffer[: oni.Name.Length // 2]
    except Exception:
        return None

# ========== 核心扫描 ==========

def scan_drive_handles(drive_root: str, progress: Optional[Callable[[int, int, int], None]] = None, stop_flag: Optional[Callable[[], bool]] = None, max_handles: int | None = None, timeout_sec: int = 0, log_enabled: bool = False, log_path: str | None = None) -> tuple[List[Dict], Dict]:
    enable_debug_privilege()
    device_prefix = _device_prefix_for_drive(drive_root)
    if not device_prefix:
        return ([], {"total_iterated": 0, "matched": 0, "open_process_fail": 0, "duplicate_fail": 0, "name_query_fail": 0, "prefix_mismatch": 0, "canceled": False, "fatal_error": "no_device_prefix", "mode": None})
    if not device_prefix.endswith('\\'):
        device_prefix += '\\'

    start_ts = time.time()
    stats = {"total_iterated": 0, "matched": 0, "open_process_fail": 0, "duplicate_fail": 0, "name_query_fail": 0, "prefix_mismatch": 0, "canceled": False, "fatal_error": None, "mode": "extended", "duration_sec": 0.0, "last_pid": None, "proc_cache_size": 0, "proc_cache_hit": 0, "timeout": False}
    results: Dict[int, Dict] = {}
    proc_handle_cache: dict[int, wintypes.HANDLE] = {}
    proc_fail_streak: dict[int, int] = {}
    FAIL_SKIP_THRESHOLD = 8

    # 日志
    log_f = None
    if log_enabled:
        try:
            if not log_path:
                base = os.path.dirname(os.path.dirname(__file__))  # app/ 目录
                log_path = os.path.join(base, 'deep_scan.log')
            log_f = open(log_path, 'a', encoding='utf-8', buffering=1)
            log_f.write(f"\n==== DeepScan Start drive={drive_root} time={time.strftime('%Y-%m-%d %H:%M:%S')} max_handles={max_handles or 0} timeout={timeout_sec}\n")
        except Exception:
            log_f = None

    def log(msg: str):
        if log_f:
            try:
                log_f.write(msg + '\n')
            except Exception:
                pass

    def close_log(summary: bool = True):
        if log_f:
            try:
                if summary:
                    log_f.write(f"Summary iter={stats['total_iterated']} matched={stats['matched']} canceled={stats['canceled']} timeout={stats['timeout']} duration={stats['duration_sec']}s fatal={stats['fatal_error']}\n")
                log_f.flush()
                log_f.close()
            except Exception:
                pass

    def close_cache():
        for h in proc_handle_cache.values():
            try:
                if h:
                    CloseHandle(h)
            except Exception:
                pass
        proc_handle_cache.clear()

    def should_stop() -> bool:
        if stop_flag and stop_flag():
            return True
        if timeout_sec and (time.time() - start_ts) >= timeout_sec:
            stats['timeout'] = True
            return True
        return False

    def get_process_handle(pid: int):
        h = proc_handle_cache.get(pid)
        if h:
            stats["proc_cache_hit"] += 1
            return h
        hProc = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if hProc:
            proc_handle_cache[pid] = hProc
            if len(proc_handle_cache) > 1024:
                close_cache()
        return hProc

    # ----- 优先 Extended -----
    buf, size = _safe_nt_query_system(SystemExtendedHandleInformation)
    if buf and size:
        header = SYSTEM_HANDLE_INFORMATION_EX_HEADER.from_buffer_copy(buf)
        count = header.NumberOfHandles
        entry_size = ctypes.sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)
        start = ctypes.addressof(buf) + ctypes.sizeof(SYSTEM_HANDLE_INFORMATION_EX_HEADER)
        end = ctypes.addressof(buf) + size
        max_possible = (end - start) // entry_size
        if count > max_possible:
            count = max_possible
        for idx in range(count):
            if max_handles and idx >= max_handles:
                break
            if should_stop():
                stats["canceled"] = True
                break
            ptr = start + idx * entry_size
            if ptr + entry_size > end:
                break
            try:
                entry = SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.from_address(ptr)
            except Exception:
                break
            stats["total_iterated"] += 1
            if (stats["total_iterated"] - 1) % 256 == 0:
                if progress:
                    progress(stats["total_iterated"], count, stats["matched"])
                ctypes.windll.kernel32.Sleep(0)
                log(f"iter={stats['total_iterated']} matched={stats['matched']} pid={stats['last_pid']} cache_hit={stats['proc_cache_hit']}")
            pid = int(entry.UniqueProcessId & 0xFFFFFFFF)
            stats["last_pid"] = pid
            if pid == 0:
                continue
            if proc_fail_streak.get(pid, 0) >= FAIL_SKIP_THRESHOLD:
                continue
            hProc = get_process_handle(pid)
            if not hProc:
                stats["open_process_fail"] += 1
                continue
            dup = wintypes.HANDLE()
            if not DuplicateHandle(hProc, wintypes.HANDLE(int(entry.HandleValue)), kernel32.GetCurrentProcess(), ctypes.byref(dup), 0, False, DUPLICATE_SAME_ACCESS):
                stats["duplicate_fail"] += 1
                proc_fail_streak[pid] = proc_fail_streak.get(pid, 0) + 1
                continue
            try:
                name = _get_object_name(dup)
                if not name:
                    stats["name_query_fail"] += 1
                    proc_fail_streak[pid] = proc_fail_streak.get(pid, 0) + 1
                    continue
                if not name.startswith(device_prefix):
                    stats["prefix_mismatch"] += 1
                    continue
                rel = name[len(device_prefix):]
                sample = f"{drive_root[0].upper()}:\\{rel}" if rel else f"{drive_root[0].upper()}:\\"
                if pid not in results:
                    try:
                        p = psutil.Process(pid)
                        app = p.name() or ""
                        exe = p.exe() or ""
                    except Exception:
                        app = ""
                        exe = ""
                    results[pid] = {"pid": pid, "appName": app, "exe": exe, "sample": sample, "source": "handle"}
                    stats["matched"] += 1
                    log(f"MATCH pid={pid} sample={sample}")
            finally:
                if dup:
                    CloseHandle(dup)
        stats["proc_cache_size"] = len(proc_handle_cache)
        stats["duration_sec"] = round(time.time() - start_ts, 3)
        if progress:
            progress(stats["total_iterated"], count, stats["matched"])
        if stats.get("canceled"):
            close_cache(); close_log()
            return (list(results.values()), stats)
        close_cache(); close_log()
        return (list(results.values()), stats)
    else:
        stats["fatal_error"] = "extended_query_failed"

    # ----- 回退模式 -----
    stats["mode"] = "fallback"
    fb_buf, fb_size = _safe_nt_query_system(0x10)  # SystemHandleInformation
    if not (fb_buf and fb_size):
        stats["duration_sec"] = round(time.time() - start_ts, 3)
        close_cache(); close_log()
        return (list(results.values()), stats)
    header_fb = SYSTEM_HANDLE_INFORMATION_FALLBACK.from_buffer_copy(fb_buf)
    fb_count = header_fb.NumberOfHandles
    entry_fb_size = ctypes.sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_FALLBACK)
    fb_start = ctypes.addressof(fb_buf) + ctypes.sizeof(SYSTEM_HANDLE_INFORMATION_FALLBACK)
    fb_end = ctypes.addressof(fb_buf) + fb_size
    fb_max = (fb_end - fb_start) // entry_fb_size
    if fb_count > fb_max:
        fb_count = fb_max
    for idx in range(fb_count):
        if max_handles and idx >= max_handles:
            break
        if should_stop():
            stats["canceled"] = True
            break
        ptr = fb_start + idx * entry_fb_size
        if ptr + entry_fb_size > fb_end:
            break
        try:
            entry = SYSTEM_HANDLE_TABLE_ENTRY_INFO_FALLBACK.from_address(ptr)
        except Exception:
            break
        stats["total_iterated"] += 1
        if (stats["total_iterated"] - 1) % 256 == 0:
            if progress:
                progress(stats["total_iterated"], fb_count, stats["matched"])
            ctypes.windll.kernel32.Sleep(0)
            log(f"[FB] iter={stats['total_iterated']} matched={stats['matched']} pid={stats['last_pid']}")
        pid = int(entry.UniqueProcessId)
        stats["last_pid"] = pid
        if pid == 0:
            continue
        if proc_fail_streak.get(pid, 0) >= FAIL_SKIP_THRESHOLD:
            continue
        hProc = get_process_handle(pid)
        if not hProc:
            stats["open_process_fail"] += 1
            continue
        dup = wintypes.HANDLE()
        if not DuplicateHandle(hProc, wintypes.HANDLE(int(entry.HandleValue)), kernel32.GetCurrentProcess(), ctypes.byref(dup), 0, False, DUPLICATE_SAME_ACCESS):
            stats["duplicate_fail"] += 1
            proc_fail_streak[pid] = proc_fail_streak.get(pid, 0) + 1
            continue
        try:
            name = _get_object_name(dup)
            if not name:
                stats["name_query_fail"] += 1
                proc_fail_streak[pid] = proc_fail_streak.get(pid, 0) + 1
                continue
            if not name.startswith(device_prefix):
                stats["prefix_mismatch"] += 1
                continue
            rel = name[len(device_prefix):]
            sample = f"{drive_root[0].upper()}:\\{rel}" if rel else f"{drive_root[0].upper()}:\\"
            if pid not in results:
                try:
                    p = psutil.Process(pid)
                    app = p.name() or ""
                    exe = p.exe() or ""
                except Exception:
                    app = ""
                    exe = ""
                results[pid] = {"pid": pid, "appName": app, "exe": exe, "sample": sample, "source": "handle"}
                stats["matched"] += 1
                log(f"[FB] MATCH pid={pid} sample={sample}")
        finally:
            if dup:
                CloseHandle(dup)
    stats["proc_cache_size"] = len(proc_handle_cache)
    stats["duration_sec"] = round(time.time() - start_ts, 3)
    if progress:
        progress(stats["total_iterated"], fb_count, stats["matched"])
    if stats.get("canceled"):
        close_cache(); close_log()
        return (list(results.values()), stats)
    close_cache(); close_log()
    return (list(results.values()), stats)

# ========== 合并快速扫描结果 ==========

def deep_scan_merge(drive_root: str, quick_items: List[Dict], progress: Optional[Callable[[int, int, int], None]] = None, stop_flag: Optional[Callable[[], bool]] = None, max_handles: int | None = None, timeout_sec: int = 0, log_enabled: bool = False) -> tuple[List[Dict], Dict]:
    handle_items, stats = scan_drive_handles(drive_root, progress=progress, stop_flag=stop_flag, max_handles=max_handles, timeout_sec=timeout_sec, log_enabled=log_enabled)
    by_pid: Dict[int, Dict] = {}
    for item in quick_items:
        cp = dict(item)
        cp.setdefault('source', 'rm')
        by_pid[item['pid']] = cp
    for h in handle_items:
        existing = by_pid.get(h['pid'])
        if existing:
            if not existing.get('sample') and h.get('sample'):
                existing['sample'] = h.get('sample')
            if 'handle' not in existing.get('source', ''):
                existing['source'] = existing.get('source', '') + '+handle'
        else:
            by_pid[h['pid']] = h
    return (list(by_pid.values()), stats)
