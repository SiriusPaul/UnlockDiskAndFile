from __future__ import annotations
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QComboBox, QLineEdit, QFileDialog, QTableWidget, QTableWidgetItem,
    QMessageBox, QMenu, QCheckBox, QDialog, QListWidget, QListWidgetItem, QDialogButtonBox
)
from PySide6.QtCore import Qt, QThread, Signal, QPoint
from PySide6.QtGui import QGuiApplication

from app.core.drives import get_preferred_removable_and_fixed
from app.core.rm_check import scan_paths, scan_drive_root, enhanced_drive_scan
from app.core.processes import terminate_process, open_process_location
from app.ui.settings_dialog import SettingsDialog
from app.core.handle_scan import deep_scan_merge  # 深度扫描合并
from app.core.config import load_config, save_config


class ScanThread(QThread):
    finished = Signal(list)
    failed = Signal(str)

    def __init__(self, target, *args):
        super().__init__()
        self._target = target
        self._args = args

    def run(self):
        try:
            rows = self._target(*self._args)
            self.finished.emit(rows or [])
        except Exception as e:
            self.failed.emit(str(e))


class DeepScanThread(QThread):
    finished = Signal(list)
    failed = Signal(str)
    progress = Signal(int, int)  # current, total

    def __init__(self, drive_root: str, max_handles: int | None = None, timeout_sec: int = 0, log_enabled: bool = False):
        super().__init__()
        self.drive_root = drive_root
        self._stop = False
        self._max_handles = max_handles
        self._timeout = timeout_sec
        self._log_enabled = log_enabled
        self.stats: dict | None = None

    def stop(self):
        self._stop = True

    def run(self):
        try:
            quick = scan_drive_root(self.drive_root)
            def prog(cur, total, matched):
                self.progress.emit(cur, total)
            def stop_flag():
                return self._stop
            merged, stats = deep_scan_merge(
                self.drive_root,
                quick,
                progress=prog,
                stop_flag=stop_flag,
                max_handles=self._max_handles,
                timeout_sec=self._timeout,
                log_enabled=self._log_enabled,
            )
            self.stats = stats
            self.finished.emit(merged)
        except Exception as e:
            self.failed.emit(str(e))


class MainWindow(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("占用检测助手 - 快速扫描")
        self.resize(1000, 600)

        # 配置与状态
        self._config = load_config()
        self._max_handles_limit = int(self._config.get("max_handles", 200000))
        self._deep_timeout = int(self._config.get("deep_timeout_sec", 0))
        self._deep_log_enabled = bool(self._config.get("deep_log_enabled", False))
        self._whitelist = {str(x).lower() for x in (self._config.get("whitelist") or [])}
        self._all_rows: list[dict] = []  # 原始结果

        self._scan_thread: ScanThread | None = None
        self._deep_thread: DeepScanThread | None = None

        root_layout = QVBoxLayout(self)

        # Drive row
        drive_row = QHBoxLayout()
        drive_row.addWidget(QLabel("选择盘符:"))
        self.drive_combo = QComboBox()
        drive_row.addWidget(self.drive_combo, 1)
        self.chk_all_types = QCheckBox("显示全部类型")
        drive_row.addWidget(self.chk_all_types)
        self.chk_enhanced = QCheckBox("增强模式")
        self.chk_enhanced.setToolTip("启用后：根目录 + 热点目录批量 + open_files() 组合，结果更丰富但稍慢")
        drive_row.addWidget(self.chk_enhanced)
        self.btn_refresh_drives = QPushButton("刷新")
        drive_row.addWidget(self.btn_refresh_drives)
        self.btn_scan_drive = QPushButton("扫描盘符占用")
        drive_row.addWidget(self.btn_scan_drive)
        self.btn_deep_scan = QPushButton("深度扫描(句柄)")
        drive_row.addWidget(self.btn_deep_scan)
        root_layout.addLayout(drive_row)

        # Path row
        path_row = QHBoxLayout()
        path_row.addWidget(QLabel("文件/文件夹路径:"))
        self.path_edit = QLineEdit()
        path_row.addWidget(self.path_edit, 1)
        self.btn_browse_file = QPushButton("浏览文件")
        path_row.addWidget(self.btn_browse_file)
        self.btn_browse_dir = QPushButton("浏览文件夹")
        path_row.addWidget(self.btn_browse_dir)
        self.btn_scan_path = QPushButton("扫描该路径")
        path_row.addWidget(self.btn_scan_path)
        root_layout.addLayout(path_row)

        # 过滤与白名单
        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("过滤:"))
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("输入关键字，支持进程名、PID、路径等")
        filter_row.addWidget(self.filter_edit, 1)
        self.chk_hide_whitelist = QCheckBox("隐藏白名单")
        filter_row.addWidget(self.chk_hide_whitelist)
        root_layout.addLayout(filter_row)

        # Table
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["PID", "名称", "可执行路径", "类型", "服务名", "示例对象", "来源"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        root_layout.addWidget(self.table, 1)

        # Status（进度与详情）
        self.status_label = QLabel()
        self.stats_detail = QLabel()
        self.stats_detail.setTextInteractionFlags(Qt.TextSelectableByMouse)

        # Top buttons
        top_buttons = QHBoxLayout()
        self.btn_settings = QPushButton("设置")
        self.btn_settings.clicked.connect(self.on_open_settings)
        self.btn_show_whitelist = QPushButton("白名单…")
        self.btn_show_whitelist.clicked.connect(self.on_show_whitelist)
        top_buttons.addStretch(1)
        top_buttons.addWidget(self.btn_show_whitelist)
        top_buttons.addWidget(self.btn_settings)
        root_layout.addLayout(top_buttons)

        # Cancel button + status row
        self.btn_cancel = QPushButton("取消扫描")
        self.btn_cancel.setVisible(False)
        self.btn_cancel.clicked.connect(self.on_cancel_scan)
        cancel_row = QHBoxLayout()
        cancel_row.addWidget(self.status_label, 1)
        cancel_row.addWidget(self.btn_cancel)
        self.layout().addLayout(cancel_row)
        # Stats row
        stats_row = QHBoxLayout()
        stats_row.addWidget(self.stats_detail, 1)
        self.layout().addLayout(stats_row)

        # Bind events
        self.btn_refresh_drives.clicked.connect(self.load_drives)
        self.btn_scan_drive.clicked.connect(self.on_scan_drive)
        self.btn_browse_file.clicked.connect(self.on_browse_file)
        self.btn_browse_dir.clicked.connect(self.on_browse_dir)
        self.btn_scan_path.clicked.connect(self.on_scan_path)
        self.table.customContextMenuRequested.connect(self.on_table_menu)
        self.chk_all_types.stateChanged.connect(self.load_drives)
        self.btn_deep_scan.clicked.connect(self.on_deep_scan)
        self.filter_edit.textChanged.connect(self.on_filter_changed)
        self.chk_hide_whitelist.stateChanged.connect(self.on_filter_changed)

        # Initial data
        self.load_drives()

    # UI helpers
    def set_busy(self, busy: bool, text: str = ""):
        for w in [self.btn_refresh_drives, self.btn_scan_drive, self.btn_browse_file, self.btn_browse_dir, self.btn_scan_path, self.drive_combo, self.path_edit, self.filter_edit, self.chk_hide_whitelist]:
            w.setDisabled(busy)
        if text is not None:
            self.status_label.setText(text)

    def load_drives(self):
        from app.core.drives import get_preferred_removable_and_fixed, get_drives_info
        self.drive_combo.clear()
        if self.chk_all_types.isChecked():
            drives = get_drives_info(include_types=None)
        else:
            drives = get_preferred_removable_and_fixed()
            # 如果只有一个（比如只看到 C:），尝试回退列出全部类型
            if len(drives) <= 1:
                all_list = get_drives_info(include_types=None)
                # 过滤掉已在列表中的重复
                existing = {d['root'] for d in drives}
                for d in all_list:
                    if d['root'] not in existing:
                        drives.append(d)
        for d in drives:
            self.drive_combo.addItem(f"{d['root']} ({d['typeName']})", d)
        if self.drive_combo.count() == 0:
            self.drive_combo.addItem("未发现磁盘", None)

    def is_whitelisted(self, row: dict) -> bool:
        name = (row.get("appName") or "").lower()
        exe = (row.get("exe") or "").lower()
        base = exe.split("\\")[-1] if exe else ""
        return (name in self._whitelist) or (base in self._whitelist)

    def refresh_filtered(self):
        rows = self._all_rows or []
        q = (self.filter_edit.text() or "").strip().lower()
        terms = [t for t in q.split() if t]
        hide_wl = self.chk_hide_whitelist.isChecked()
        filtered = []
        for item in rows:
            if hide_wl and self.is_whitelisted(item):
                continue
            if terms:
                blob = " \t ".join([
                    str(item.get("pid", "")),
                    item.get("appName", "") or "",
                    item.get("exe", "") or "",
                    item.get("appType", "") or "",
                    item.get("serviceName", "") or "",
                    item.get("sample", "") or "",
                    item.get("source", "") or "",
                ]).lower()
                ok = True
                for t in terms:
                    if t not in blob:
                        ok = False
                        break
                if not ok:
                    continue
            filtered.append(item)
        # 展示
        self.table.setRowCount(0)
        if not filtered:
            return
        self.table.setRowCount(len(filtered))
        for r, item in enumerate(filtered):
            pid = str(item.get("pid", ""))
            name = item.get("appName", "")
            exe = item.get("exe", "")
            app_type = item.get("appType", "")
            svc = item.get("serviceName", "")
            sample = item.get("sample", "")
            source = item.get("source", "")
            self.table.setItem(r, 0, QTableWidgetItem(pid))
            self.table.setItem(r, 1, QTableWidgetItem(name))
            self.table.setItem(r, 2, QTableWidgetItem(exe))
            self.table.setItem(r, 3, QTableWidgetItem(app_type))
            self.table.setItem(r, 4, QTableWidgetItem(svc))
            self.table.setItem(r, 5, QTableWidgetItem(sample))
            self.table.setItem(r, 6, QTableWidgetItem(source))
        self.table.resizeColumnsToContents()

    def show_results(self, rows):
        # 存储原始结果并按过滤条件显示
        self._all_rows = rows or []
        self.refresh_filtered()

    # Context menu
    def on_table_menu(self, pos: QPoint):
        row = self.table.currentRow()
        if row < 0:
            return
        pid_item = self.table.item(row, 0)
        if not pid_item:
            return
        pid_text = pid_item.text().strip()
        if not pid_text.isdigit():
            return
        pid = int(pid_text)

        # 找到该行对应的原始记录（用于白名单检查和确认提示）
        rec: dict | None = None
        for item in (self._all_rows or []):
            if int(item.get("pid", -1)) == pid:
                rec = item
                break

        menu = QMenu(self)
        act_kill = menu.addAction("结束进程")
        act_open = menu.addAction("打开进程所在位置")
        act_copy = menu.addAction("复制PID")
        action = menu.exec(self.table.viewport().mapToGlobal(pos))
        if not action:
            return
        if action == act_copy:
            QGuiApplication.clipboard().setText(str(pid))
            return
        if action == act_open:
            ok, msg = open_process_location(pid)
            if not ok:
                QMessageBox.warning(self, "操作结果", msg)
            return
        if action == act_kill:
            name = rec.get("appName", "") if rec else ""
            exe = rec.get("exe", "") if rec else ""
            is_wl = self.is_whitelisted(rec) if rec else False
            title = "确认结束进程"
            text = f"确定要结束该进程吗？\nPID: {pid}\n名称: {name}\n路径: {exe}"
            if is_wl:
                text = "该进程在白名单中！建议不要结束。\n\n" + text
            ret = QMessageBox.question(self, title, text, QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if ret != QMessageBox.Yes:
                return
            ok, msg = terminate_process(pid)
            QMessageBox.information(self, "操作结果", msg if ok else f"失败：{msg}")

    # Slots
    def on_scan_drive(self):
        data = self.drive_combo.currentData()
        if not data or not isinstance(data, dict):
            QMessageBox.warning(self, "提示", "没有可扫描的盘符。")
            return
        root = data.get('root')
        if self.chk_enhanced.isChecked():
            self.start_scan(enhanced_drive_scan, root)
        else:
            self.start_scan(scan_drive_root, root)

    def on_browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择文件")
        if path:
            self.path_edit.setText(path)

    def on_browse_dir(self):
        path = QFileDialog.getExistingDirectory(self, "选择文件夹")
        if path:
            self.path_edit.setText(path)

    def on_scan_path(self):
        p = self.path_edit.text().strip()
        if not p:
            QMessageBox.information(self, "提示", "请先选择或输入路径。")
            return
        self.start_scan(lambda x: scan_paths([x]), p)

    def start_scan(self, target, *args):
        if self._scan_thread and self._scan_thread.isRunning():
            QMessageBox.information(self, "提示", "扫描正在进行，请稍候…")
            return
        self.set_busy(True, "扫描中…")
        self.stats_detail.setText("")
        self._scan_thread = ScanThread(target, *args)
        self._scan_thread.finished.connect(self._on_scan_ok)
        self._scan_thread.failed.connect(self._on_scan_err)
        # 结束后释放控件，但不覆盖状态文本
        self._scan_thread.finished.connect(lambda *_: self.set_busy(False, None))
        self._scan_thread.failed.connect(lambda *_: self.set_busy(False, None))
        self._scan_thread.start()

    def _on_scan_ok(self, rows):
        count = len(rows or [])
        self.show_results(rows)
        if count == 0:
            self.status_label.setText("扫描完成：未检测到占用进程。")
        else:
            self.status_label.setText(f"扫描完成：发现 {count} 个相关进程。")

    def _on_scan_err(self, msg: str):
        self.status_label.setText(f"扫描失败: {msg}")
        QMessageBox.critical(self, "错误", f"扫描失败: {msg}")

    def on_deep_scan(self):
        data = self.drive_combo.currentData()
        if not data or not isinstance(data, dict):
            QMessageBox.warning(self, "提示", "没有可扫描的盘符。")
            return
        if self._deep_thread and self._deep_thread.isRunning():
            QMessageBox.information(self, "提示", "深度扫描已在进行。")
            return
        if self._scan_thread and self._scan_thread.isRunning():
            QMessageBox.information(self, "提示", "请等待当前快速扫描结束。")
            return
        root = data.get('root')
        self.status_label.setText("深度扫描初始化…")
        self.stats_detail.setText("")
        self.set_busy(True, "")
        self.btn_cancel.setVisible(True)
        self._deep_thread = DeepScanThread(
            root,
            max_handles=self._max_handles_limit if self._max_handles_limit else None,
            timeout_sec=self._deep_timeout,
            log_enabled=self._deep_log_enabled,
        )
        self._deep_thread.progress.connect(self._on_deep_progress)
        self._deep_thread.finished.connect(self._on_deep_ok)
        self._deep_thread.failed.connect(self._on_deep_err)
        self._deep_thread.finished.connect(lambda *_: self._after_deep_done())
        self._deep_thread.failed.connect(lambda *_: self._after_deep_done())
        self._deep_thread.start()

    def _on_deep_progress(self, cur: int, total: int):
        if total <= 0:
            self.status_label.setText(f"深度扫描进行中… {cur}")
        else:
            self.status_label.setText(f"深度扫描: {cur}/{total}")

    def _on_deep_ok(self, rows):
        stats = getattr(self._deep_thread, 'stats', None)
        canceled = bool(stats and stats.get('canceled'))
        timeout = bool(stats and stats.get('timeout'))
        if not canceled and not timeout:
            self.show_results(rows)
        if stats:
            base_state = '已取消' if canceled else ('超时' if timeout else '完成')
            base = f"深度扫描{base_state} (限制 {self._max_handles_limit if self._max_handles_limit else '无限制'} 句柄)"
            extra = f" | 匹配 {stats.get('matched',0)} / 迭代 {stats.get('total_iterated',0)}"
            self.status_label.setText(base + extra)
            detail = (
                f"open_process_fail={stats.get('open_process_fail',0)}  "
                f"duplicate_fail={stats.get('duplicate_fail',0)}  "
                f"name_query_fail={stats.get('name_query_fail',0)}  "
                f"prefix_mismatch={stats.get('prefix_mismatch',0)}  "
                f"mode={stats.get('mode','')}  "
                f"fatal_error={stats.get('fatal_error','') or 'None'}  "
                f"cache_hit={stats.get('proc_cache_hit',0)}  cache_size={stats.get('proc_cache_size',0)}  "
                f"duration={stats.get('duration_sec','')}s  last_pid={stats.get('last_pid','')}  timeout={stats.get('timeout', False)}"
            )
            self.stats_detail.setText(detail)
        else:
            self.status_label.setText(f"深度扫描完成 (限制 {self._max_handles_limit if self._max_handles_limit else '无限制'} 句柄)")
            self.stats_detail.setText("")

    def _on_deep_err(self, msg: str):
        QMessageBox.critical(self, "错误", f"深度扫描失败: {msg}")

    def _after_deep_done(self):
        # 不改写现有文本（保留完成/取消摘要）
        self.set_busy(False, None)
        self.btn_cancel.setVisible(False)

    def on_cancel_scan(self):
        if self._deep_thread and self._deep_thread.isRunning():
            self._deep_thread.stop()
            # 立即释放 UI
            self.set_busy(False, None)
            self.btn_cancel.setVisible(False)
            self.status_label.setText("已请求取消，正在收尾…")
        if self._scan_thread and self._scan_thread.isRunning():
            QMessageBox.information(self, "提示", "快速扫描无法即时取消，将尽快结束。")

    def on_open_settings(self):
        dlg = SettingsDialog(
            self,
            max_handles=self._max_handles_limit,
            whitelist=sorted(self._whitelist),
            deep_timeout=self._deep_timeout,
            deep_log_enabled=self._deep_log_enabled,
        )
        if dlg.exec() == SettingsDialog.Accepted:
            self._max_handles_limit = dlg.max_handles()
            self._deep_timeout = dlg.deep_timeout()
            self._deep_log_enabled = dlg.deep_log_enabled()
            wl = [w.strip() for w in dlg.whitelist() if w and w.strip()]
            self._whitelist = {w.lower() for w in wl}
            cfg = dict(self._config)
            cfg["max_handles"] = int(self._max_handles_limit)
            cfg["whitelist"] = sorted(self._whitelist)
            cfg["deep_timeout_sec"] = int(self._deep_timeout)
            cfg["deep_log_enabled"] = bool(self._deep_log_enabled)
            save_config(cfg)
            self._config = cfg
            self.refresh_filtered()
            self.status_label.setText(
                f"设置已更新。句柄限制: {self._max_handles_limit if self._max_handles_limit else '不限制'} | 白名单: {len(self._whitelist)} | 超时: {self._deep_timeout or '不限'}s | 日志: {'开' if self._deep_log_enabled else '关'}"
            )

    def on_show_whitelist(self):
        # 简单只读列表窗口
        dlg = QDialog(self)
        dlg.setWindowTitle("当前白名单")
        v = QVBoxLayout(dlg)
        lst = QListWidget()
        wl = sorted(self._whitelist)
        if not wl:
            item = QListWidgetItem("(空)")
            item.setFlags(item.flags() & ~Qt.ItemIsSelectable)
            lst.addItem(item)
        else:
            for name in wl:
                lst.addItem(QListWidgetItem(name))
        v.addWidget(lst)
        btns = QDialogButtonBox(QDialogButtonBox.Close)
        btns.rejected.connect(dlg.reject)
        btns.accepted.connect(dlg.accept)
        v.addWidget(btns)
        dlg.resize(300, 400)
        dlg.exec()

    def on_filter_changed(self, *_):
        self.refresh_filtered()
