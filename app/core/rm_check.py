from __future__ import annotations
import ctypes
from ctypes import wintypes
from typing import List, Dict
import psutil
import os, getpass

# 常量
RM_SESSION_KEY_LEN = 16
CCH_RM_SESSION_KEY = RM_SESSION_KEY_LEN + 1
RM_APP_TYPE = {
    0: "未知/不可用",
    1: "主机应用",
    2: "服务",
    3: "Explorer 插件",
    4: "控制台",
    5: "Windows 服务器",
    1000: "未知"
}


class RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwProcessId", wintypes.DWORD),
        ("ProcessStartTime", wintypes.FILETIME),
    ]


class RM_PROCESS_INFO_APP_TYPE(ctypes.c_int):
    pass


class RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [
        ("Process", RM_UNIQUE_PROCESS),
        ("strAppName", wintypes.WCHAR * 256),
        ("strServiceShortName", wintypes.WCHAR * 64),
        ("ApplicationType", RM_PROCESS_INFO_APP_TYPE),
        ("AppStatus", wintypes.ULONG),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL),
    ]


# 加载 Restart Manager
rstrtmgr = ctypes.WinDLL('Rstrtmgr', use_last_error=True)

RmStartSession = rstrtmgr.RmStartSession
RmStartSession.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.WCHAR * CCH_RM_SESSION_KEY]
RmStartSession.restype = wintypes.DWORD

RmRegisterResources = rstrtmgr.RmRegisterResources
RmRegisterResources.argtypes = [
    wintypes.DWORD,
    wintypes.UINT,
    ctypes.POINTER(ctypes.c_wchar_p),
    wintypes.UINT,
    ctypes.POINTER(RM_UNIQUE_PROCESS),
    wintypes.UINT,
    ctypes.POINTER(ctypes.c_wchar_p)
]
RmRegisterResources.restype = wintypes.DWORD

RmGetList = rstrtmgr.RmGetList
RmGetList.argtypes = [
    wintypes.DWORD,
    ctypes.POINTER(wintypes.UINT),
    ctypes.POINTER(wintypes.UINT),
    ctypes.POINTER(RM_PROCESS_INFO),
    ctypes.POINTER(wintypes.DWORD)
]
RmGetList.restype = wintypes.DWORD

RmEndSession = rstrtmgr.RmEndSession
RmEndSession.argtypes = [wintypes.DWORD]
RmEndSession.restype = wintypes.DWORD


# 加入错误消息格式化工具
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
FormatMessageW = kernel32.FormatMessageW
FormatMessageW.argtypes = [wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD, wintypes.LPVOID]
FORMAT_MESSAGE_FROM_SYSTEM = 0x00001000


def _get_proc_extra(pid: int) -> Dict[str, str]:
    try:
        p = psutil.Process(pid)
        return {"name": p.name() or "", "exe": p.exe() or ""}
    except Exception:
        return {"name": "", "exe": ""}


def _format_err(code: int) -> str:
    if code == 0:
        return 'SUCCESS'
    buf = ctypes.create_unicode_buffer(1024)
    n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM, None, code, 0, buf, len(buf), None)
    if n:
        return buf.value.strip()
    return f'Unknown error {code}'


def scan_paths(paths: List[str]) -> List[Dict[str, str]]:
    """对一组文件/文件夹/盘符路径进行占用快速扫描。返回列表：[{pid, appName, exe, appType, serviceName}]"""
    if not paths:
        return []

    session = wintypes.DWORD(0)
    key_buf = (wintypes.WCHAR * CCH_RM_SESSION_KEY)()

    err = RmStartSession(ctypes.byref(session), 0, key_buf)
    if err != 0:
        raise RuntimeError(f"RmStartSession 失败: code={err} msg={_format_err(err)}")

    try:
        arr = (ctypes.c_wchar_p * len(paths))()
        for i, p in enumerate(paths):
            arr[i] = p
        err = RmRegisterResources(session, len(paths), ctypes.cast(arr, ctypes.POINTER(ctypes.c_wchar_p)), 0, None, 0, None)
        if err != 0:
            raise RuntimeError(f"RmRegisterResources 失败: code={err} msg={_format_err(err)}")

        n_needed = wintypes.UINT(0)
        n_returned = wintypes.UINT(0)
        reasons = wintypes.DWORD(0)

        err = RmGetList(session, ctypes.byref(n_needed), ctypes.byref(n_returned), None, ctypes.byref(reasons))
        if err == 234:  # ERROR_MORE_DATA -> 有数据
            count = n_needed.value
            if count <= 0:
                return []
            infos = (RM_PROCESS_INFO * count)()
            n_returned = wintypes.UINT(count)
            err = RmGetList(session, ctypes.byref(n_needed), ctypes.byref(n_returned), infos, ctypes.byref(reasons))
            if err != 0:
                raise RuntimeError(f"RmGetList(第二次) 失败: code={err} msg={_format_err(err)}")
            results = []
            for i in range(n_returned.value):
                inf = infos[i]
                pid = int(inf.Process.dwProcessId)
                extra = _get_proc_extra(pid)
                results.append({
                    "pid": pid,
                    "appName": inf.strAppName.strip() or extra.get("name", ""),
                    "exe": extra.get("exe", ""),
                    "appType": RM_APP_TYPE.get(int(inf.ApplicationType.value), str(int(inf.ApplicationType.value))),
                    "serviceName": inf.strServiceShortName.strip(),
                })
            # 去重
            uniq = []
            seen = set()
            for r in results:
                if r["pid"] in seen:
                    continue
                seen.add(r["pid"])
                uniq.append(r)
            return uniq
        elif err == 0:
            # 没有任何占用
            return []
        else:
            raise RuntimeError(f"RmGetList 失败: code={err} msg={_format_err(err)}")
    finally:
        RmEndSession(session)


def scan_drive_root(drive_root: str) -> List[Dict[str, str]]:
    if not drive_root:
        return []
    if len(drive_root) == 2 and drive_root.endswith(':'):
        drive_root = drive_root + "\\"
    return scan_paths([drive_root])


# 增强：构建系统盘热点目录
_DEF_HOT_DIRS = [
    'Windows', 'Program Files', 'Program Files (x86)', 'Users', 'ProgramData'
]


def _build_hotspot_paths(drive_root: str, max_count: int = 32) -> list[str]:
    paths: list[str] = []
    root = drive_root.rstrip('\\') + '\\'
    for rel in _DEF_HOT_DIRS:
        p = os.path.join(root, rel)
        if os.path.exists(p):
            paths.append(p)
    # 当前用户目录 & Public
    try:
        user = getpass.getuser()
        udir = os.path.join(root, 'Users', user)
        if os.path.exists(udir):
            paths.append(udir)
        pub = os.path.join(root, 'Users', 'Public')
        if os.path.exists(pub):
            paths.append(pub)
    except Exception:
        pass
    # 去重 & 截断
    uniq = []
    seen = set()
    for p in paths:
        q = os.path.normpath(p)
        if q not in seen:
            seen.add(q)
            uniq.append(q)
    return uniq[:max_count]


def _psutil_open_files_scan(prefix: str) -> list[dict]:
    prefix_norm = os.path.normcase(prefix.rstrip('\\') + '\\')
    rows: list[dict] = []
    if not psutil:
        return rows
    for p in psutil.process_iter(['pid', 'name', 'exe']):
        try:
            flist = p.open_files()  # 可能需要管理员权限
        except Exception:
            continue
        hit = False
        for f in flist:
            try:
                fp = os.path.normcase(f.path)
            except Exception:
                continue
            if fp.startswith(prefix_norm):
                hit = True
                break
        if hit:
            rows.append({
                'pid': p.pid,
                'appName': p.info.get('name') or '',
                'exe': p.info.get('exe') or '',
                'appType': 'open_files',
                'serviceName': '',
                'source': 'open_files'
            })
    # 去重
    out = []
    seen = set()
    for r in rows:
        if r['pid'] in seen:
            continue
        seen.add(r['pid'])
        out.append(r)
    return out


def enhanced_drive_scan(drive_root: str) -> list[dict]:
    """增强模式：
    1. 根目录 RM 扫描
    2. 热点目录集合 RM 扫描（合并资源）
    3. psutil open_files() 过滤
    返回去重合并结果，并增加 source 字段标识。
    """
    if not drive_root:
        return []
    root = drive_root
    if len(root) == 2 and root.endswith(':'):
        root += '\\'
    all_rows: list[dict] = []

    def _mark(rows, src):
        for r in rows:
            r.setdefault('source', src)
        return rows

    # 1 根目录
    try:
        base = scan_paths([root])
        _mark(base, 'rm_root')
        all_rows.extend(base)
    except Exception:
        pass

    # 2 热点目录批量（合并注册一次，避免多次开销）
    hot = _build_hotspot_paths(root)
    if hot:
        try:
            hot_rows = scan_paths(hot)
            _mark(hot_rows, 'rm_hotspots')
            all_rows.extend(hot_rows)
        except Exception:
            pass

    # 3 open_files
    try:
        of_rows = _psutil_open_files_scan(root)
        all_rows.extend(of_rows)
    except Exception:
        pass

    # 去重（按 pid）合并 source 汇总
    merged: dict[int, dict] = {}
    for r in all_rows:
        pid = int(r.get('pid', -1))
        if pid <= 0:
            continue
        if pid not in merged:
            merged[pid] = dict(r)
        else:
            # 合并来源
            old = merged[pid]
            ss = set(filter(None, [old.get('source',''), r.get('source','')]))
            old['source'] = '+'.join(sorted(ss))
    return list(merged.values())
