"""SpywareGuard integration for the separately installed Angerona Mini Scanner."""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time

from PySide6.QtCore import QProcess, QSettings, QTimer, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QApplication, QFileDialog, QGridLayout, QLabel, QPlainTextEdit,
                               QProgressBar, QPushButton, QVBoxLayout, QWidget)

from angerona.gui.theme_interaction import bind_hover, describe, install_hover_descriptions, interaction_qss

NAMES = {
    "zero": "Zero Breach", "miner": "Crypto Miner Guard", "defender": "Microsoft Defender",
    "posture": "System Posture", "startup": "Startup Audit", "network": "Network Exposure",
}
CORE_SCANNERS = frozenset(NAMES)
NAMES.update({"yara": "YARA-X", "gitleaks": "Gitleaks", "clam": "ClamAV",
              "osv": "OSV-Scanner", "osquery": "osquery", "hayabusa": "Hayabusa", "lynis": "Lynis"})
STATES = {
    "waiting": "Ready", "running": "Scanning", "clear": "Complete", "unavailable": "Unavailable",
    "review": "Review", "error": "Failed", "limited": "Limited", "cancelled": "Cancelled",
}
RELEASES = "https://github.com/Ag3nt47/Angerona-Mini-Scanner/releases/latest"


def elevated():
    return (bool(ctypes.windll.shell32.IsUserAnAdmin()) if sys.platform == "win32"
            else os.geteuid() == 0)


def candidate(path: Path) -> Path | None:
    if path.suffix.lower() == ".app":
        path = path / "Contents/MacOS/Angerona Mini Scanner"
    expected = ({"AngeronaMiniScanner.exe", "Angerona-Mini-Scanner-windows-x64.exe"} if sys.platform == "win32" else
                {"Angerona Mini Scanner"} if sys.platform == "darwin" else {"AngeronaMiniScanner"})
    try:
        if path.is_absolute() and path.name in expected and path.is_file() and os.access(path, os.X_OK):
            return path.resolve(strict=True)
    except OSError:
        pass
    return None


def scanner_executable(settings: QSettings) -> Path | None:
    configured = settings.value("executable", "", type=str)
    candidates = [Path(configured)] if configured else []
    if sys.platform == "darwin":
        candidates += [base / "Angerona Mini Scanner.app"
                       for base in (Path("/Applications"), Path.home() / "Applications")]
    elif sys.platform == "win32":
        for variable in ("LOCALAPPDATA", "ProgramFiles"):
            if os.environ.get(variable):
                base = Path(os.environ[variable])
                candidates += [base / "Angerona Mini Scanner/AngeronaMiniScanner.exe",
                               base / "Programs/Angerona Mini Scanner/AngeronaMiniScanner.exe"]
    else:
        candidates += [Path.home() / ".local/bin/AngeronaMiniScanner",
                       Path("/opt/Angerona Mini Scanner/AngeronaMiniScanner")]
    on_path = shutil.which("AngeronaMiniScanner")
    if on_path:
        candidates.append(Path(on_path))
    return next((binary for path in candidates if (binary := candidate(path)) is not None), None)


def report_rows(path: Path):
    try:
        with path.open("rb") as stream:
            data = stream.read(32769)
        if len(data) > 32768:
            return None
        document = json.loads(data)
        rows = document["scanners"]
        if (type(document["schema"]) is not int or document["schema"] != 1
                or type(document["finished"]) is not bool or type(rows) is not list
                or not 1 <= len(rows) <= 40):
            return None
        seen = set()
        for row in rows:
            key, state, overall, current, findings = (row[field] for field in
                                                      ("id", "state", "overall", "current", "findings"))
            if (not isinstance(key, str) or (key not in NAMES and
                    (not key.startswith("pack-") or len(key) != 21
                     or any(char not in "0123456789abcdef" for char in key[5:])))
                    or key in seen or state not in STATES or type(overall) is not int
                    or not 0 <= overall <= 100 or (current is not None and
                    (type(current) is not int or not 0 <= current <= 100))
                    or type(findings) is not int or not 0 <= findings <= 4000):
                return None
            seen.add(key)
        if not CORE_SCANNERS.issubset(seen):
            return None
        if document["finished"] and any(row["state"] in {"running", "waiting"} for row in rows):
            return None
        return document["finished"], rows
    except (OSError, ValueError, TypeError, KeyError):
        return None


class MiniScannerPanel(QWidget):
    """Launch the companion UI or run its engines headlessly with summary-only IPC."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet(interaction_qss())
        self.settings = QSettings("Angerona", "Mini Scanner integration")
        self.job = None
        self.cancelled_at = None
        self.started_at = None
        self.process = QProcess(self)
        self.process.setStandardOutputFile(QProcess.nullDevice())
        self.process.setStandardErrorFile(QProcess.nullDevice())
        self.process.finished.connect(self._finished)
        self.process.errorOccurred.connect(self._failed)
        self.timer = QTimer(self, interval=240)
        self.timer.timeout.connect(self._poll)
        QApplication.instance().aboutToQuit.connect(self.shutdown)

        root = QVBoxLayout(self)
        title = QLabel("Angerona Mini Scanner")
        title.setObjectName("SectionTitle")
        root.addWidget(title)
        description = QLabel(
            "Run the standalone companion’s local scanners inside SpywareGuard, or open Mini Scanner "
            "for finding details, miner controls, GitHub tools, and Signal."
        )
        description.setWordWrap(True)
        root.addWidget(description)
        actions = QGridLayout()
        self.run_button = QPushButton("Run Mini Scan")
        self.open_button = QPushButton("Open Mini Scanner")
        self.stop_button = QPushButton("Stop scan")
        self.stop_button.setEnabled(False)
        locate = QPushButton("Locate Mini Scanner…")
        download = QPushButton("Get Mini Scanner")
        for index, (button, slot, description) in enumerate((
            (self.run_button, self._run, "Run the installed companion scanners inside Angerona."),
            (self.open_button, self._open, "Open the standalone Mini Scanner app and its latest review."),
            (locate, self._locate, "Select a separately installed Mini Scanner app or executable."),
            (download, lambda: QDesktopServices.openUrl(QUrl(RELEASES)), "Open the official Mini Scanner downloads."),
            (self.stop_button, self._cancel, "Ask the companion to cancel the current scan."),
        )):
            actions.addWidget(bind_hover(button, description), index // 2, index % 2)
            button.clicked.connect(slot)
        root.addLayout(actions)
        self.status = QLabel("Ready · install or locate Mini Scanner to start.")
        self.status.setWordWrap(True)
        root.addWidget(self.status)
        self.overall = QProgressBar()
        self.overall.setRange(0, 100)
        describe(self.overall, "Overall progress across scanners available on this platform.")
        root.addWidget(self.overall)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setMinimumHeight(165)
        self.details.setAccessibleName("Mini Scanner per-scanner progress")
        describe(self.details, "Scanner status, overall progress, current task percentage and review counts.")
        root.addWidget(self.details, 1)
        install_hover_descriptions(self)

    def _locate(self):
        binary, _ = QFileDialog.getOpenFileName(self, "Choose the installed Mini Scanner app or executable")
        if not binary:
            return
        resolved = candidate(Path(binary))
        if resolved is None:
            self.status.setText("Choose the installed Angerona Mini Scanner app or executable.")
            return
        self.settings.setValue("executable", str(resolved))
        self.status.setText("Mini Scanner linked.")

    def _resolve(self):
        if elevated():
            self.status.setText("Open Angerona as an ordinary user to launch Mini Scanner.")
            return None
        binary = scanner_executable(self.settings)
        if binary is None:
            self.status.setText("Install Mini Scanner, then use Locate Mini Scanner to select it.")
        return binary

    def _open(self):
        binary = self._resolve()
        if not binary:
            return
        bundle = binary.parents[2] if sys.platform == "darwin" else None
        if bundle and bundle.suffix == ".app":
            opened = QDesktopServices.openUrl(QUrl.fromLocalFile(str(bundle)))
        else:
            opened, _ = QProcess.startDetached(str(binary), [])
        self.status.setText("Opened Mini Scanner." if opened else "Mini Scanner could not be opened.")

    def _run(self):
        if self.job is not None:
            return
        binary = self._resolve()
        if binary is None:
            return
        try:
            self.job = tempfile.TemporaryDirectory(prefix="angerona-mini-scan-")
        except OSError:
            self.status.setText("Could not create the private scan results directory.")
            return
        self.cancelled_at = None
        self.started_at = time.monotonic()
        self.details.clear()
        self.overall.setValue(0)
        self.run_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.status.setText("Starting Mini Scanner…")
        self.process.start(str(binary), ["--headless-scan", self.job.name])
        self.timer.start()

    def _poll(self):
        if self.job is None:
            return None
        result = report_rows(Path(self.job.name) / "progress.json")
        if result:
            finished, rows = result
            applicable = [row for row in rows if row["state"] != "unavailable"]
            self.overall.setValue(sum(row["overall"] for row in applicable) // max(1, len(applicable)))
            lines = []
            for row in rows:
                current = "—" if row["current"] is None else f"{row['current']}%"
                overall = "—" if row["state"] == "unavailable" else f"{row['overall']}%"
                lines.append(f"{NAMES.get(row['id'], 'GitHub scanner pack')}  ·  {STATES[row['state']]}  "
                             f"·  Overall {overall}  ·  Task {current}  ·  {row['findings']} to review")
            text = "\n".join(lines)
            if self.details.toPlainText() != text:
                self.details.setPlainText(text)
            if finished:
                return rows
            if self.cancelled_at is None:
                self.status.setText("Mini Scan running…")
        now = time.monotonic()
        if self.cancelled_at is not None and now - self.cancelled_at > 15:
            self.process.kill()
        elif self.started_at is not None and now - self.started_at > 35 * 60:
            self._cancel()
        return None

    def _cancel(self):
        if self.job is None or self.cancelled_at is not None:
            return
        self.cancelled_at = time.monotonic()
        try:
            (Path(self.job.name) / "cancel").touch()
        except OSError:
            self.process.terminate()
        self.stop_button.setEnabled(False)
        self.status.setText("Stopping Mini Scan…")

    def _finish(self, message):
        self.timer.stop()
        self.started_at = None
        self.stop_button.setEnabled(False)
        self.run_button.setEnabled(True)
        self.status.setText(message)
        if self.job is not None:
            self.job.cleanup()
            self.job = None

    def _finished(self, code, exit_status):
        if self.job is None:
            return
        rows = self._poll()
        if self.cancelled_at is not None:
            self._finish("Mini Scan stopped." if code == 2 and rows else
                         "Mini Scan stopped before all scanner results were confirmed.")
        elif code != 0 or exit_status != QProcess.ExitStatus.NormalExit or not rows:
            self._finish("Mini Scan ended before returning a complete report.")
        else:
            findings = sum(row["findings"] for row in rows)
            gaps = sum(row["state"] in {"limited", "error", "cancelled"} for row in rows)
            self._finish(f"Mini Scan finished · {findings} to review · {gaps} scanner(s) with coverage gaps.")

    def _failed(self, error):
        if error == QProcess.ProcessError.FailedToStart:
            self._finish("Mini Scanner could not start. Check the linked installation.")

    def shutdown(self):
        if self.job is not None:
            self._cancel()
            if not self.process.waitForFinished(1800):
                self.process.kill()
                self.process.waitForFinished(1200)
