from __future__ import annotations
import os
import subprocess
import psutil
from typing import Tuple


def terminate_process(pid: int) -> Tuple[bool, str]:
    try:
        p = psutil.Process(pid)
        p.terminate()
        try:
            p.wait(timeout=3)
            return True, "已结束"
        except psutil.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)
            return True, "已强制结束"
    except Exception as e:
        return False, str(e)


def open_process_location(pid: int) -> Tuple[bool, str]:
    try:
        p = psutil.Process(pid)
        exe = p.exe()
        if not exe or not os.path.exists(exe):
            return False, "未能获取可执行路径"
        # 使用资源管理器选中该可执行文件
        subprocess.Popen(["explorer", f"/select,{exe}"])
        return True, "已打开"
    except Exception as e:
        return False, str(e)

