from __future__ import annotations
from PySide6.QtWidgets import QDialog, QVBoxLayout, QHBoxLayout, QLabel, QSpinBox, QPushButton, QPlainTextEdit, QCheckBox
from PySide6.QtCore import Qt

class SettingsDialog(QDialog):
    def __init__(self, parent=None, max_handles: int = 200000, whitelist: list[str] | None = None, deep_timeout: int = 0, deep_log_enabled: bool = False):
        super().__init__(parent)
        self.setWindowTitle("设置")
        layout = QVBoxLayout(self)

        # 句柄上限
        row = QHBoxLayout()
        row.addWidget(QLabel("深度扫描最大句柄数 (0=不限制):"))
        self.spin_max = QSpinBox()
        self.spin_max.setRange(0, 5_000_000)
        self.spin_max.setSingleStep(10000)
        self.spin_max.setValue(int(max_handles or 0))
        row.addWidget(self.spin_max, 1)
        layout.addLayout(row)

        # 超时
        row_to = QHBoxLayout()
        row_to.addWidget(QLabel("深度扫描软超时秒数 (0=不限制):"))
        self.spin_timeout = QSpinBox()
        self.spin_timeout.setRange(0, 7200)
        self.spin_timeout.setSingleStep(10)
        self.spin_timeout.setValue(int(deep_timeout or 0))
        row_to.addWidget(self.spin_timeout, 1)
        layout.addLayout(row_to)

        # 日志开关
        self.chk_log = QCheckBox("启用深度扫描日志 (deep_scan.log)")
        self.chk_log.setChecked(bool(deep_log_enabled))
        layout.addWidget(self.chk_log)

        # 白名单
        layout.addWidget(QLabel("白名单（每行一个，支持进程名或可执行文件名，如: explorer.exe）:"))
        self.txt_whitelist = QPlainTextEdit()
        self.txt_whitelist.setPlaceholderText("例如:\nexplorer.exe\noneDrive.exe\nvmware-tray.exe")
        wl = whitelist or []
        self.txt_whitelist.setPlainText("\n".join(wl))
        self.txt_whitelist.setTabChangesFocus(True)
        self.txt_whitelist.setMaximumHeight(180)
        layout.addWidget(self.txt_whitelist)

        # 按钮
        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self.btn_ok = QPushButton("保存")
        self.btn_cancel = QPushButton("取消")
        btn_row.addWidget(self.btn_ok)
        btn_row.addWidget(self.btn_cancel)
        layout.addLayout(btn_row)

        self.btn_ok.clicked.connect(self.accept)
        self.btn_cancel.clicked.connect(self.reject)

    def max_handles(self) -> int:
        return int(self.spin_max.value())

    def whitelist(self) -> list[str]:
        text = self.txt_whitelist.toPlainText() or ""
        items = [x.strip() for x in text.splitlines()]
        return [x for x in items if x]

    def deep_timeout(self) -> int:
        return int(self.spin_timeout.value())

    def deep_log_enabled(self) -> bool:
        return self.chk_log.isChecked()
