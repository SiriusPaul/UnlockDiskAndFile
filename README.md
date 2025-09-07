# Drive Occupancy Inspector / 磁盘占用检测工具

## English
### 1. Overview
A Windows 11 focused utility (Python + PySide6) to quickly identify which processes are locking a drive, file or folder, and (optionally) perform a deeper kernel handle scan to locate specific open objects preventing safe removal (e.g. USB / external drives).

### 2. Main Features
- Quick Scan (Restart Manager API):
  - Detects processes using a selected drive root, file or folder.
- Deep Scan (Handle Enumeration):
  - Enumerates system handles (NtQuerySystemInformation) and maps device paths (QueryDosDevice) back to drive paths.
  - Merges results with quick scan (source column: rm / handle / rm+handle).
- Per‑path scan (single file or directory).
- Process actions: terminate process, open executable location, copy PID.
- Adjustable maximum handle count (Settings dialog).
- Asynchronous scanning (non‑blocking UI) + progress / cancel for deep scan.

### 3. Requirements
- OS: Windows 10/11 (recommended Windows 11).
- Python: 3.10+ (project tested with 3.12 in virtual environment).
- Packages: PySide6, psutil (declared in requirements.txt).
- Administrator privileges recommended for deeper / more complete handle results (SeDebugPrivilege attempt is automatic but may fail without elevation).

### 4. Installation
```bash
python -m venv .venv
.venv\\Scripts\\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```
(If in China mainland, you may use a mirror: `-i https://pypi.tuna.tsinghua.edu.cn/simple --no-cache-dir`)

### 5. Run
```bash
python -m app.main
```
Optional debug mode (Qt plugin diagnostics):
```bash
python -m app.main --debug
```

### 6. Usage Flow
1. Start application.
2. Select a drive (tick "Show all types" if a drive letter is missing) or pick a specific file / folder.
3. Click "Scan Drive" for quick detection or "Deep Scan (Handle)" for thorough enumeration.
4. Inspect results (columns: PID, Name, Executable, Type, Service, Sample Object, Source).
5. Right‑click a row to terminate process or open location.
6. Use Settings to adjust the maximum handle enumeration limit (0 = unlimited; large unlimited scans can be slow / memory heavy).

### 7. Deep Scan Notes
- Deep scan duplicates foreign process handles and queries object names. This is inherently slower.
- Limiting handle count improves responsiveness (start with 200,000 if unsure).
- Some system / security / antivirus processes cannot be accessed; they may silently be skipped.

### 8. Settings Dialog
- Max Handle Count: Hard cap for enumeration loop; 0 disables the cap.

### 9. Troubleshooting
| Symptom | Possible Cause | Mitigation |
| ------- | -------------- | ---------- |
| Only C: drive visible | Drive type filtered / not mounted yet | Enable "Show all types" or refresh; verify the drive is mounted. |
| Deep scan very slow | Too many handles / unlimited | Reduce max handle limit in Settings. |
| Few or no deep handles | Missing SeDebugPrivilege | Run as Administrator. |
| Window not opening | Environment mismatch | Ensure correct virtual env; minimal PySide6 test script. |
| Terminate fails | Protected/system process | Not supported; avoid force killing. |

### 10. Packaging (Optional)
Example (adjust spec as needed):
```bash
pyinstaller -F -w app/main.py -n DriveOccupancyInspector
```
If relative imports fail, create a custom spec ensuring `app` is on sys.path.

### 11. Roadmap (Planned Enhancements)
- Export results (CSV / JSON)
- Process whitelist and confirmation dialogs
- Tray integration & auto re‑scan
- Volume eject helper
- Logging to file

---

## 中文
### 1. 简介
一个面向 Windows 11 的实用工具（Python + PySide6），用于快速识别占用某个盘符、文件或文件夹的进程，并可进行更深层的系统句柄扫描，定位阻止安全弹出的具体对象（如移动/外接硬盘）。

### 2. 主要功能
- 快速扫描（Restart Manager API）：
  - 识别使用指定盘符根目录、文件或文件夹的进程。
- 深度扫描（句柄枚举）：
  - 枚��系统句柄 (NtQuerySystemInformation) + 设备路径映射 (QueryDosDevice) 还原真实路径。
  - 与快速扫描结果合并（来源列：rm / handle / rm+handle）。
- 单路径扫描：支持单个文件或目录。
- 进程操作：结束进程、打开可执行文件所在位置、复制 PID。
- 可配置最大句柄数（设置对话框）。
- 异步扫描（不阻塞 UI），深度扫描支持进度与取消。

### 3. 环境要求
- 操作系统：Windows 10/11（推荐 Windows 11）。
- Python：3.10+（示例环境 3.12）。
- 依赖：PySide6, psutil（见 requirements.txt）。
- 建议以管理员权限运行，以获取更多句柄（尝试启用 SeDebugPrivilege）。

### 4. 安装
```bash
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```
国内网络可添加：`-i https://pypi.tuna.tsinghua.edu.cn/simple --no-cache-dir`

### 5. 启动
```bash
python -m app.main
```
调试模式（Qt 插件诊断）：
```bash
python -m app.main --debug
```

### 6. 使用流程
1. 启动程序。
2. 选择盘符（若缺少请勾选“显示全部类型”再刷新）或选择文件/文件夹。
3. 点击“扫描盘符占用”执行快速扫描，或点“深度扫描(句柄)”执行深入枚举。
4. 查看结果（PID、名称、可执行路径、类型、服务名、示例对象、来源）。
5. 右键行可结束进程或打开所在路径。
6. 打开“设置”调整最大句柄限制（0=不限制；不限制可能耗时与内存较大）。

### 7. 深度扫描说明
- 通过复制进程句柄并查询对象名完成，速度较慢。
- 建议初始保守限制（如 200000）。
- 部分系统/安全/杀软进程不可访问，会被跳过。

### 8. 设置对话框
- 最大句柄数：限制枚举循环数量；0 表示不限制。

### 9. 常见问题
| 现象 | 可能原因 | 解决建议 |
| ---- | -------- | -------- |
| 只显示 C 盘 | 其它盘未挂载/被过滤 | 勾选“显示全部类型”并刷新，确认盘已挂载。 |
| 深度扫描很慢 | 枚举句柄过多/无上限 | 在设置中降低最大句柄。 |
| 深度结果很少 | 无 SeDebugPrivilege | 用管理员权限运行。 |
| 窗口未显示 | 环境不匹配 | 确认使用正确虚拟环境并测试 PySide6。 |
| 结束失败 | 系统/受保护进程 | 不支持强制结束或需提升权限。 |

### 10. 打包（可选）
```bash
pyinstaller -F -w app/main.py -n DriveOccupancyInspector
```
若导入失败，检查 spec 中是否包含项目根目录到 sys.path。

### 11. 路线图（规划）
- 导出结果（CSV / JSON）
- 结束前白名单与二次确认
- 托盘与自动重新扫描
- 卷弹出助手
- 日志文件输出

---

### Disclaimer / 免责声明
This tool should be used carefully; terminating critical or system processes may cause instability or data loss.
使用本工具需谨慎；结束关键/系统进程可能导致系统不稳定或数据丢失。
