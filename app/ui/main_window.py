from __future__ import annotations
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QComboBox, QLineEdit, QFileDialog, QTableWidget, QTableWidgetItem,
    QMessageBox, QMenu, QCheckBox
)
from PySide6.QtCore import Qt, QThread, Signal, QPoint

from app.core.drives import get_preferred_removable_and_fixed
from app.core.rm_check import scan_paths, scan_drive_root
from app.core.processes import terminate_process, open_process_location
from app.ui.settings_dialog import SettingsDialog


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


class MainWindow(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("占用检测助手 - 快速扫描")
        self.resize(900, 560)

        self._scan_thread: ScanThread | None = None
        self._max_handles_limit = 200000  # 默认最大句柄扫描数

        root_layout = QVBoxLayout(self)

        # Drive row
        drive_row = QHBoxLayout()
        drive_row.addWidget(QLabel("选择盘符:"))
        self.drive_combo = QComboBox()
        drive_row.addWidget(self.drive_combo, 1)
        self.chk_all_types = QCheckBox("显示全部类型")
        drive_row.addWidget(self.chk_all_types)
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
        self.btn_scan_path = QPushButton("扫描该��径")
        path_row.addWidget(self.btn_scan_path)
        root_layout.addLayout(path_row)

        # Table
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["PID", "名称", "可执行路径", "类型", "服务名"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        root_layout.addWidget(self.table, 1)

        # Status
        self.status_label = QLabel()
        root_layout.addWidget(self.status_label)

        # Top buttons
        top_buttons = QHBoxLayout()
        self.btn_settings = QPushButton("设置")
        self.btn_settings.clicked.connect(self.on_open_settings)
        top_buttons.addStretch(1)
        top_buttons.addWidget(self.btn_settings)
        root_layout.addLayout(top_buttons)

        # Bind events
        self.btn_refresh_drives.clicked.connect(self.load_drives)
        self.btn_scan_drive.clicked.connect(self.on_scan_drive)
        self.btn_browse_file.clicked.connect(self.on_browse_file)
        self.btn_browse_dir.clicked.connect(self.on_browse_dir)
        self.btn_scan_path.clicked.connect(self.on_scan_path)
        self.table.customContextMenuRequested.connect(self.on_table_menu)
        self.chk_all_types.stateChanged.connect(self.load_drives)
        self.btn_deep_scan.clicked.connect(self.on_deep_scan)

        # Initial data
        self.load_drives()

    # UI helpers
    def set_busy(self, busy: bool, text: str = ""):
        for w in [self.btn_refresh_drives, self.btn_scan_drive, self.btn_browse_file, self.btn_browse_dir, self.btn_scan_path, self.drive_combo, self.path_edit]:
            w.setDisabled(busy)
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

    def show_results(self, rows):
        self.table.setRowCount(0)
        if not rows:
            QMessageBox.information(self, "结果", "未检测到占用进程。")
            return
        self.table.setRowCount(len(rows))
        for r, item in enumerate(rows):
            pid = str(item.get("pid", ""))
            name = item.get("appName", "")
            exe = item.get("exe", "")
            app_type = item.get("appType", "")
            svc = item.get("serviceName", "")
            self.table.setItem(r, 0, QTableWidgetItem(pid))
            self.table.setItem(r, 1, QTableWidgetItem(name))
            self.table.setItem(r, 2, QTableWidgetItem(exe))
            self.table.setItem(r, 3, QTableWidgetItem(app_type))
            self.table.setItem(r, 4, QTableWidgetItem(svc))
        self.table.resizeColumnsToContents()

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

        menu = QMenu(self)
        act_kill = menu.addAction("结束进程")
        act_open = menu.addAction("打开进程所在位置")
        act_copy = menu.addAction("复制PID")
        action = menu.exec(self.table.viewport().mapToGlobal(pos))
        if not action:
            return
        if action == act_copy:
            self.table.clipboard().setText(str(pid))
            return
        if action == act_open:
            ok, msg = open_process_location(pid)
            if not ok:
                QMessageBox.warning(self, "操作结果", msg)
            return
        if action == act_kill:
            ok, msg = terminate_process(pid)
            QMessageBox.information(self, "操作结果", msg if ok else f"失败：{msg}")

    # Slots
    def on_scan_drive(self):
        data = self.drive_combo.currentData()
        if not data or not isinstance(data, dict):
            QMessageBox.warning(self, "提示", "没有可扫描的盘符。")
            return
        root = data.get('root')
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
        self._scan_thread = ScanThread(target, *args)
        self._scan_thread.finished.connect(self._on_scan_ok)
        self._scan_thread.failed.connect(self._on_scan_err)
        self._scan_thread.finished.connect(lambda *_: self.set_busy(False, ""))
        self._scan_thread.failed.connect(lambda *_: self.set_busy(False, ""))
        self._scan_thread.start()

    def _on_scan_ok(self, rows):
        self.show_results(rows)

    def _on_scan_err(self, msg: str):
        QMessageBox.critical(self, "错误", f"扫描失败: {msg}")

    def on_deep_scan(self):
        data = self.drive_combo.currentData()
        if not data or not isinstance(data, dict):
            QMessageBox.warning(self, "提示", "没有可扫描的盘符。")
            return
        root = data.get('root')
        self.set_busy(True, "深度扫描中…")
        # 启动深度扫描线程
        self._deep_thread = DeepScanThread(root)
        # 将最大句柄限制透传：修改 DeepScanThread 使用 global 变量不优雅，此处直接 monkey patch 属性
        self._deep_thread._max_handles = self._max_handles_limit
        self._deep_thread.finished.connect(self._on_deep_ok)
        self._deep_thread.failed.connect(self._on_scan_err)
        self._deep_thread.finished.connect(lambda *_: self.set_busy(False, ""))
        self._deep_thread.failed.connect(lambda *_: self.set_busy(False, ""))
        self._deep_thread.start()

    def _on_deep_ok(self, rows):
        self.show_results(rows)
        self.status_label.setText(f"深度扫描完成 (限定 {self._max_handles_limit if self._max_handles_limit else '无限制'} 句柄)")

    def on_open_settings(self):
        dlg = SettingsDialog(self, max_handles=self._max_handles_limit)
        if dlg.exec() == SettingsDialog.Accepted:
            self._max_handles_limit = dlg.max_handles()
            self.status_label.setText(f"已更新最大句柄限制: {self._max_handles_limit if self._max_handles_limit else '不限制'}")
