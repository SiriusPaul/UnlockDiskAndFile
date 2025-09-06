import sys, os, logging, traceback
from PySide6.QtWidgets import QApplication, QMessageBox
from app.ui.main_window import MainWindow


def main():
    debug = "--debug" in sys.argv
    if debug:
        os.environ["QT_DEBUG_PLUGINS"] = "1"
    # 日志初始化
    logging.basicConfig(level=logging.DEBUG if debug else logging.INFO,
                        format='[%(asctime)s] %(levelname)s %(message)s')
    logging.info("程序启动")
    try:
        app = QApplication([a for a in sys.argv if a != "--debug"])  # 过滤自定义参数
        w = MainWindow()
        w.show()
        r = app.exec()
        logging.info("程序正常退出，code=%s", r)
        sys.exit(r)
    except Exception as e:
        err = traceback.format_exc()
        logging.exception("启动失败")
        try:
            QMessageBox.critical(None, "启动错误", err)
        except Exception:
            pass
        print(err, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

