from __future__ import annotations
import ctypes
from ctypes import wintypes
from typing import List, Dict, Set
import logging

# 新增：使用 psutil 作为补充来源
try:
    import psutil  # type: ignore
except Exception:  # 若失败保持最小功能
    psutil = None  # type: ignore

# Drive types
DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6

_DRIVE_TYPE_NAME = {
    DRIVE_UNKNOWN: "未知",
    DRIVE_NO_ROOT_DIR: "无根目录",
    DRIVE_REMOVABLE: "可移动",
    DRIVE_FIXED: "本地磁盘",
    DRIVE_REMOTE: "网络",
    DRIVE_CDROM: "光驱",
    DRIVE_RAMDISK: "RAM 磁盘",
}

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
GetLogicalDriveStringsW = kernel32.GetLogicalDriveStringsW
GetLogicalDriveStringsW.argtypes = [wintypes.DWORD, ctypes.c_wchar_p]
GetLogicalDriveStringsW.restype = wintypes.DWORD
GetDriveTypeW = kernel32.GetDriveTypeW
GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
GetDriveTypeW.restype = wintypes.UINT


def _enum_winapi_drives() -> List[str]:
    size = GetLogicalDriveStringsW(0, None)
    if size == 0:
        return []
    buf = ctypes.create_unicode_buffer(size)
    res = GetLogicalDriveStringsW(size, buf)
    if res == 0:
        return []
    return [d for d in buf.value.split('\x00') if d]


def _enum_psutil_drives() -> List[str]:
    if not psutil:
        return []
    roots: Set[str] = set()
    try:
        for part in psutil.disk_partitions(all=False):
            mp = part.mountpoint
            # 统一成形如 'D:\\'
            if len(mp) == 2 and mp[1] == ':':
                mp = mp + '\\'
            if mp.endswith('\\') and len(mp) >= 3:
                roots.add(mp)
    except Exception:
        pass
    return sorted(roots)


def _build_drive_entry(root: str) -> Dict:
    try:
        dtype = int(GetDriveTypeW(root))
    except Exception:
        dtype = DRIVE_UNKNOWN
    return {
        'root': root,
        'type': dtype,
        'typeName': _DRIVE_TYPE_NAME.get(dtype, str(dtype))
    }


def get_drives_info(include_types: List[int] | None = None) -> List[Dict]:
    """返回盘符信息列表；增加 psutil 枚举补充，解决部分盘符 WinAPI 未及时刷新或被过滤的问题。"""
    win_list = _enum_winapi_drives()
    ps_list = _enum_psutil_drives()
    merged = []
    seen: Set[str] = set()
    for lst in (win_list, ps_list):
        for r in lst:
            if r not in seen:
                seen.add(r)
                merged.append(r)
    entries: List[Dict] = []
    for root in merged:
        entry = _build_drive_entry(root)
        if include_types is not None and entry['type'] not in include_types:
            continue
        entries.append(entry)
    logging.debug("驱动器枚举: raw=%s", entries)
    return entries


essential_types = [DRIVE_REMOVABLE, DRIVE_FIXED]


def get_preferred_removable_and_fixed() -> List[Dict]:
    items = get_drives_info(include_types=essential_types)
    # 如果结果太少（例如只有 C:），自动再补全部类型
    if len(items) <= 1:
        full = get_drives_info(include_types=None)
        existing = {i['root'] for i in items}
        for e in full:
            if e['root'] not in existing:
                items.append(e)
    items.sort(key=lambda x: (0 if x['type'] == DRIVE_REMOVABLE else 1, x['root']))
    return items
