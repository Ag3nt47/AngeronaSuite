"""
gui/flow_window.py — the World View, redesigned as a live system-architecture
flowchart rendered natively in Qt (no browser / Chromium).

Shows how the whole suite connects and operates over the host:
    Sensors → Telemetry Bus → Dynamic Patch Engine → GPU Offload →
    AI Guardrail → Ollama LLM → Self-Hardening Core → (back to the bus)

Nodes are fed live, in-process, from core.flow_metrics.build_metrics() — so there
is no file:// fetch, no local web server, and no CORS problem. A node turns RED
when it reports an error/stopped state; click a node to see its live metrics.
Pan by dragging, zoom with the mouse wheel.
"""
from __future__ import annotations

from angerona.core.breach_state import network_containment_snapshot
from angerona.gui.async_snapshot import AsyncSnapshot
from angerona.gui.presentation_timer import PresentationTimer

import math

from PySide6.QtCore import Qt, QTimer, QPointF, Signal, QThread
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPen, QPolygonF, QPainterPath
from PySide6.QtWidgets import (
    QDialog, QFrame, QGraphicsItem, QGraphicsPathItem, QGraphicsPolygonItem,
    QGraphicsRectItem, QGraphicsScene, QGraphicsTextItem, QGraphicsView, QGroupBox,
    QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget,
)

try:
    from angerona.telemetry.worldview import WorldViewEngine as _WorldViewEngine
except Exception:
    _WorldViewEngine = None  # type: ignore

from angerona.gui.animations import begin_loading, finish_loading


class _OllamaWorker(QThread):
    """Runs ollama_diagnostics() off the GUI thread and emits the result."""
    result = Signal(dict)

    def __init__(self, engine):
        super().__init__()
        self._engine = engine

    def run(self):
        try:
            data = self._engine.ollama_diagnostics()
        except Exception as exc:
            data = {"available": False, "reason": str(exc)}
        self.result.emit(data)

# Six-step architecture loop  —  id, label, group, x, y, description
# Label format: "STEP · TITLE\nsubline"  (split on first \n in _NodeItem)
_NW, _NH = 240, 120

_NODES = [
    ("capture", "① CAPTURE\nETW · FIM · ProcMon · Sniffer · MTM",
     "capture", 0, 0,
     "ETW 4688 pulls process-creation and logon events from the Windows Security channel; "
     "sensors sample processes/connections; MTM strips duplicate strings (>80% token cut). "
     "All events are published to the EventBus."),
    ("detect", "② DETECT\nYARA · NDRD · APID · PROV · Deception",
     "detect", 270, 0,
     "Detection modules evaluate every event: File Integrity, Process, Network, DNS entropy "
     "(NDRD), YARA, Deception, and APID (sensor-hook check). Findings are written to the "
     "tamper-evident FlightRecorder (SQLite WAL), mirrored to MEMC and mapped into the "
     "PROV blast-radius graph."),
    ("triage", "③ AI TRIAGE\nSPEC pre-warm · Ollama LLM · scoring",
     "triage", 540, 0,
     "SPEC pre-warms the local model on high-risk early markers. Ollama AI (local loopback "
     "only, zero egress) explains and scores each event. Threat calibration keeps the level "
     "honest — only real detections raise the gauge."),
    ("respond", "④ RESPOND\nSOAR · AUTH · HMAC · Review-gate",
     "respond", 540, 195,
     "Response depends on policy, evidence and installed authority. Review the "
     "case and Action history for specific actions and their scope."),
    ("attack", "⑤ ATTACK\nAI red team · mutation · detection-score",
     "attack", 270, 195,
     "Press F9: a decoupled AI red team launches four randomised techniques, mutating stealthier "
     "variants when blocked. A detection bridge scores each round BLOCKED or SUCCESS and writes "
     "an honest after-action report."),
    ("harden", "⑥ SELF-HARDEN\nJudgment Gate · Evolution · Playbook · MTTR",
     "harden", 0, 195,
     "Posture Hardening logs the weakness; the Judgment gate re-attacks. On SUCCESS the Evolution "
     "Engine auto-writes a YARA rule and the Playbook Tuner arms a SOAR containment block, then "
     "re-verifies until CERTIFIED — BLOCKED. MTTR tracks how fast that happens. INTL feeds the "
     "same gate: a CISA-KEV match is promoted only after an operator confirms and interception "
     "is proven."),
]

_EDGES = [
    ("capture", "detect"),
    ("detect",  "triage"),
    ("triage",  "respond"),
    ("respond", "attack"),
    ("attack",  "harden"),
    ("harden",  "capture", True),   # loop-back: dashed — self-hardening feeds next cycle
]

_GROUP = {
    "capture": "#1d4ed8",   # blue-700    — defensive / capture
    "detect":  "#0e7490",   # teal-700    — defensive / detect
    "triage":  "#7c3aed",   # purple-700  — AI triage (local)
    "respond": "#1e40af",   # blue-800    — defensive / respond
    "attack":  "#991b1b",   # red-800     — adversarial red team
    "harden":  "#166534",   # green-800   — self-hardening
}

# Short annotation shown when hovering an arrow
_EDGE_LABELS: dict[tuple[str, str], str] = {
    ("capture", "detect"):  "events",
    ("detect",  "triage"):  "alerts",
    ("triage",  "respond"): "score",
    ("respond", "attack"):  "gate",
    ("attack",  "harden"):  "weakness",
    ("harden",  "capture"): "fixed ↺",
}


class _NodeItem(QGraphicsRectItem):
    def __init__(self, nid, label, group, win):
        super().__init__(0, 0, _NW, _NH)
        self.nid, self.win, self.group = nid, win, group
        self.setFlag(QGraphicsItem.ItemIsSelectable, True)
        self.setZValue(2)

        # Coloured header band (top 40 px)
        self._band = QGraphicsRectItem(0, 0, _NW, 42, self)
        self._band.setPen(QPen(Qt.NoPen))

        # Split "① TITLE\nsubline"
        parts = label.split("\n", 1)
        title_text = parts[0]
        sub_text = parts[1] if len(parts) > 1 else ""

        # Keep the Python wrappers alive alongside the badge. PySide may
        # otherwise collect the two text items while the node is still visible.
        self._title = t = QGraphicsTextItem(title_text, self)
        t.setDefaultTextColor(QColor("#ffffff"))
        t.setFont(QFont("Segoe UI", 12, QFont.Bold))
        t.setTextWidth(_NW - 10)
        t.setPos(5, 6)

        # Subtitle — module list, visible on body area
        if sub_text:
            self._subtitle = s = QGraphicsTextItem(sub_text, self)
            s.setDefaultTextColor(QColor("#cbd5e1"))
            s.setFont(QFont("Segoe UI", 8))
            s.setTextWidth(_NW - 10)
            s.setPos(5, 52)

        # Live metric badge — bottom of node, updated each refresh
        self._metric = QGraphicsTextItem("", self)
        self._metric.setDefaultTextColor(QColor("#4ade80"))
        self._metric.setFont(QFont("Consolas", 8))
        self._metric.setTextWidth(_NW - 10)
        self._metric.setPos(5, 97)

        self.set_state("ok")

    def set_state(self, state: str) -> None:
        err = state == "err"
        base = QColor("#7f1d1d" if err else _GROUP.get(self.group, "#334155"))
        self.setBrush(QBrush(base.darker(135)))
        self.setPen(QPen(QColor("#ef4444" if err else "#475569"), 1.5))
        self._band.setBrush(QBrush(base))

    def set_metric(self, val: str, color: str = "#4ade80") -> None:
        self._metric.setPlainText(val)
        self._metric.setDefaultTextColor(QColor(color))

    def mousePressEvent(self, e):
        self.win._select(self.nid)
        super().mousePressEvent(e)


class _FlowView(QGraphicsView):
    def __init__(self, scene):
        super().__init__(scene)
        self.setRenderHint(QPainter.Antialiasing)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setBackgroundBrush(QColor("#0b0e14"))

    def wheelEvent(self, e):
        f = 1.15 if e.angleDelta().y() > 0 else 1 / 1.15
        self.scale(f, f)


class FlowWindow(QDialog):
    """Live architecture flowchart (the redesigned World View)."""

    def __init__(self, bus, storage, manager, config, parent=None):
        super().__init__(parent)
        self._closing = False
        self.setAttribute(Qt.WA_DeleteOnClose, True)
        self.bus, self.storage, self.manager, self.config = bus, storage, manager, config
        self.setWindowTitle("World View — System Flow (live)")
        self.setMinimumSize(1040, 640)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        self._items: dict = {}
        self._meta = {n[0]: {"label": n[1], "desc": n[5]} for n in _NODES}
        self._selected = None

        root = QVBoxLayout(self)
        head = QLabel("World View — how Angerona connects & operates over the host (live)")
        head.setObjectName("PageTitle")
        root.addWidget(head)

        self.scene = QGraphicsScene(self)
        self._build_scene()
        self.view = _FlowView(self.scene)
        root.addWidget(self.view, 1)

        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setMaximumHeight(150)
        self.detail.setPlaceholderText("Click a node to see its live metrics. Drag to pan, wheel to zoom.")
        self.detail.setStyleSheet("background:#0b0d12; color:#cbd5e1; border:1px solid #232a36;")
        root.addWidget(self.detail)

        # ── inline host-telemetry panel (replaces the old popup) ────────────────
        self._tele_panel = self._build_tele_panel()
        root.addWidget(self._tele_panel)

        row = QHBoxLayout()
        self.status = QLabel("")
        self.status.setStyleSheet("color:#9aa4b2;")
        row.addWidget(self.status)
        row.addStretch(1)
        tele_toggle = QPushButton("Host telemetry ▲")
        tele_toggle.setCheckable(True)
        tele_toggle.setChecked(True)
        tele_toggle.toggled.connect(self._toggle_tele_panel)
        tele_toggle.toggled.connect(
            lambda on: tele_toggle.setText("Host telemetry ▲" if on else "Host telemetry ▼"))
        sentinel = QPushButton("SentinelLens")
        sentinel.setObjectName("SentinelLensButton")
        sentinel.setAccessibleName("Open SentinelLens threat-hunting graph")
        sentinel.setToolTip(
            "Open the local-only, clickable attack-chain and log-anomaly explorer."
        )
        sentinel.clicked.connect(self._open_sentinel_lens)
        fit = QPushButton("Fit")
        fit.clicked.connect(self._fit_scene)
        close = QPushButton("Close")
        close.clicked.connect(self.close)
        row.addWidget(tele_toggle); row.addWidget(sentinel); row.addWidget(fit); row.addWidget(close)
        root.addLayout(row)

        self._metrics_reader = AsyncSnapshot(
            self, self._prepare_metrics, self._apply_metrics, name="FlowViewMetrics",
            status=self._metrics_status,
        )
        self._refresh_counts({})
        self._timer = PresentationTimer(self)
        self._timer.timeout.connect(self._refresh)
        self._timer.start(2000)
        self._refresh()
        # A parented one-shot is cancelled automatically if a short-lived test
        # or operator action deletes World View before the next event-loop turn.
        # A context-free singleShot lambda used to retain the deleted wrapper
        # and later raise "Internal C++ object (FlowWindow) already deleted".
        self._initial_fit_timer = QTimer(self)
        self._initial_fit_timer.setSingleShot(True)
        self._initial_fit_timer.timeout.connect(self._fit_scene)
        self._initial_fit_timer.start(0)

    def _fit_scene(self) -> None:
        self.view.fitInView(
            self.scene.itemsBoundingRect(), Qt.KeepAspectRatio
        )

    def _open_sentinel_lens(self) -> None:
        """Open one reusable local-first hunt workspace from World View."""
        current = getattr(self, "_sentinel_lens", None)
        if current is not None:
            try:
                current.show()
                current.raise_()
                current.activateWindow()
                return
            except RuntimeError:
                self._sentinel_lens = None
        from angerona.gui.sentinel_lens import SentinelLensDialog

        # Parent to the main application window when possible so closing World
        # View cannot destroy a still-running local-AI QThread in SentinelLens.
        owner = self.parentWidget() or self
        dialog = SentinelLensDialog(
            self.bus,
            self.manager,
            owner,
            config=self.config,
            service=getattr(self.manager, "sentinel_lens_service", None),
        )
        dialog.setStyleSheet(self.styleSheet())
        # Keep the Python reference until the next open. The guarded reuse path
        # above recognizes a deleted Qt wrapper. Connecting destroyed to a
        # lambda that captures this WA_DeleteOnClose window can itself fire
        # after FlowWindow's C++ object has gone away in combined test order.
        self._sentinel_lens = dialog
        dialog.show()

    def _build_scene(self):
        pos = {n[0]: QPointF(float(n[3]), float(n[4])) for n in _NODES}

        # Scene header
        def _scene_text(txt, font_size, bold, color, x, y):
            item = QGraphicsTextItem(txt)
            item.setDefaultTextColor(QColor(color))
            item.setFont(QFont("Segoe UI", font_size,
                               QFont.Bold if bold else QFont.Normal))
            item.setPos(x, y)
            item.setZValue(3)
            self.scene.addItem(item)

        _scene_text("ANGERONA — SYSTEM FLOW",
                    13, True, "#f1f5f9", 0, -62)
        _scene_text("Run · Verify · Attack · Defend · Self-Harden  (live)",
                    8, False, "#64748b", 0, -38)

        for e in _EDGES:
            a, b = e[0], e[1]
            dashed = len(e) > 2 and e[2]
            self._draw_edge(pos[a], pos[b], dashed, _EDGE_LABELS.get((a, b), ""))

        # Intake and recorder counters have different scopes. Keep both out
        # of the narrow inter-node arrows, where long labels obscure the flow.
        self._intake = QGraphicsTextItem()
        self._recorder = QGraphicsTextItem()
        for label, y in ((self._intake, 132), (self._recorder, 156)):
            label.setFont(QFont("Segoe UI", 9))
            label.setDefaultTextColor(QColor("#cbd5e1"))
            label.setZValue(3)
            label.setPos(156, y)
            self.scene.addItem(label)
        self._intake.setToolTip("All bus publications. Priority includes HIGH and CRITICAL events.")
        self._recorder.setToolTip(
            "Queue sizes are current. Rejections count recorder admissions refused this session. "
            "Other subscribers may still have received those events."
        )

        # nodes on top
        for n in _NODES:
            it = _NodeItem(n[0], n[1], n[2], self)
            it.setPos(pos[n[0]])
            self.scene.addItem(it)
            self._items[n[0]] = it

        # Legend strip below the grid
        leg_y = _NH + 195 + 22
        legend = [
            ("● Blue — Defensive pipeline",    "#1d4ed8"),
            ("● Purple — AI Triage (local)",    "#7c3aed"),
            ("● Red — Adversarial red team",    "#991b1b"),
            ("● Green — Self-hardening",        "#166534"),
        ]
        for i, (txt, col) in enumerate(legend):
            lt = QGraphicsTextItem(txt)
            lt.setDefaultTextColor(QColor(col))
            lt.setFont(QFont("Segoe UI", 8))
            lt.setPos(i * 200, leg_y)
            lt.setZValue(3)
            self.scene.addItem(lt)

    def _draw_edge(
        self, a: QPointF, b: QPointF, dashed: bool,
        label: str = "", color: str = "#475569",
    ) -> None:
        """Draw a curved arrow with its connection label on hover."""
        a0 = QPointF(a.x() + _NW / 2, a.y() + _NH / 2)
        b0 = QPointF(b.x() + _NW / 2, b.y() + _NH / 2)

        # Axis-aligned control points: straight lines for our 2×3 grid
        dx = b0.x() - a0.x()
        dy = b0.y() - a0.y()
        if abs(dy) > abs(dx):           # vertical-dominant
            mid = (a0.y() + b0.y()) / 2
            cp1, cp2 = QPointF(a0.x(), mid), QPointF(b0.x(), mid)
        else:                            # horizontal-dominant
            mid = (a0.x() + b0.x()) / 2
            cp1, cp2 = QPointF(mid, a0.y()), QPointF(mid, b0.y())

        path = QPainterPath(a0)
        path.cubicTo(cp1, cp2, b0)
        pen = QPen(QColor(color), 2.5)
        if dashed:
            pen.setStyle(Qt.DashLine)
        edge_item = QGraphicsPathItem(path)
        edge_item.setPen(pen)
        edge_item.setZValue(1)
        self.scene.addItem(edge_item)

        # ── arrowhead at the entry point of target node ───────────────────
        # Tangent direction at b0 = cp2 → b0
        tdx = b0.x() - cp2.x()
        tdy = b0.y() - cp2.y()
        tlen = math.hypot(tdx, tdy)
        if tlen > 1e-6:
            tdx /= tlen; tdy /= tlen
            # Clip to target node boundary
            hw, hh = _NW / 2 + 1, _NH / 2 + 1
            adx, ady = abs(tdx), abs(tdy)
            t = min((hw / adx) if adx > 1e-9 else 1e9,
                    (hh / ady) if ady > 1e-9 else 1e9)
            tip = QPointF(b0.x() - tdx * t, b0.y() - tdy * t)
            sz = 13
            bx = tip.x() - tdx * sz
            by = tip.y() - tdy * sz
            px, py = -tdy, tdx   # perpendicular
            poly = QPolygonF([
                tip,
                QPointF(bx + px * sz * 0.4, by + py * sz * 0.4),
                QPointF(bx - px * sz * 0.4, by - py * sz * 0.4),
            ])
            ah = QGraphicsPolygonItem(poly)
            ah.setBrush(QBrush(QColor(color)))
            ah.setPen(QPen(Qt.NoPen))
            ah.setZValue(1)
            ah.setToolTip(label)
            self.scene.addItem(ah)

        # The grid has only 30 px between adjacent boxes. Show the
        # connection's meaning on hover without covering the arrowheads.
        edge_item.setToolTip(label)

    # ── live update ──────────────────────────────────────────────────────────
    def _prepare_metrics(self):
        # Audit history and watchdog metadata may require disk reads. Keep
        # the bounded reader independent from Qt, just like the canvas writer.
        manager, bus, config = self.manager, self.bus, self.config

        def read():
            from angerona.core import flow_metrics
            return flow_metrics.build_metrics(manager, bus, config)

        return read

    def _metrics_status(self, state: str) -> None:
        if state == "unavailable":
            self._apply_metrics({})
            self.status.setText("Flow metrics unavailable")

    def _refresh(self):
        self._metrics_reader.request()
        self._refresh_tele_fast()

    def _apply_metrics(self, data: dict):
        nodes = data.get("nodes", {})
        errs = 0
        for nid, item in self._items.items():
            nd = nodes.get(nid, {})
            state = nd.get("state", "ok")
            errs += (state == "err")
            item.set_state(state)
            # Push the first metric value into the node's live badge
            metrics = nd.get("metrics") or {}
            if metrics:
                k, v = next(iter(metrics.items()))
                badge_col = "#ef4444" if state == "err" else "#4ade80"
                item.set_metric(f"{k}: {v}", "#94a3b8" if v == "unavailable" else badge_col)
            else:
                item.set_metric("unavailable", "#94a3b8")
        self._last = nodes
        self.status.setText(
            f"{len(self._items)} steps · {errs} in error · "
            f"updated {data.get('generated', '')}")
        if self._selected:
            self._render_detail(self._selected)

        self._refresh_counts(data.get("pipeline", {}))

    def _refresh_counts(self, pipeline: dict) -> None:
        def display(key: str, *, rate: bool = False) -> str:
            value = pipeline.get(key)
            if value is None:
                return "—"
            return f"{value / 10:,.1f}" if rate else f"{value:,}"

        self._intake.setPlainText(
            f"Bus    {display('events_10s', rate=True)}/s (10 s)    ·    "
            f"Last second  {display('events_1s')}    ·    "
            f"Priority  {display('priority_10s', rate=True)}/s (10 s)"
        )
        self._recorder.setPlainText(
            f"Recorder    Queue  {display('queue_depth')}    ·    "
            f"Overflow  {display('overflow_queue_depth')}    ·    "
            f"Rejected  {display('admission_rejected')}"
        )
        self._recorder.setDefaultTextColor(
            QColor("#fca5a5" if pipeline.get("admission_rejected") else "#cbd5e1")
        )

    def closeEvent(self, event):
        """Stop background threads before the dialog is destroyed."""
        self._closing = True
        self._metrics_reader.close()
        self._timer.stop()
        if hasattr(self, "_ollama_timer"):
            self._ollama_timer.stop()
            self._ollama_initial_timer.stop()
        from angerona.gui.thread_lifecycle import defer_close_until_threads

        worker = getattr(self, "_ollama_worker", None)
        if defer_close_until_threads(self, event, (worker,)):
            return
        super().closeEvent(event)

    def _select(self, nid):
        self._selected = nid
        self._render_detail(nid)

    def _render_detail(self, nid):
        meta = self._meta.get(nid, {})
        nd = getattr(self, "_last", {}).get(nid, {})
        lines = [meta.get("label", nid).replace("\n", " — "), ""]
        lines.append(meta.get("desc", ""))
        lines.append("")
        if nid == "respond":
            isolation = network_containment_snapshot(self.manager)
            lines.extend((isolation["reason"], "Host-wide traffic blocking unverified.", ""))
        lines.append(("Pipeline state  " if nid == "respond" else "State  ")
                     + nd.get("state", "unavailable").upper())
        for k, v in (nd.get("metrics") or {}).items():
            lines.append(f"  {k}: {v}")
        self.detail.setPlainText("\n".join(lines))

    # ── inline host-telemetry panel ──────────────────────────────────────────
    def _build_tele_panel(self) -> QGroupBox:
        """Build the always-inline host telemetry panel (no popup)."""
        box = QGroupBox("Host Telemetry")
        box.setStyleSheet(
            "QGroupBox{color:#f59e0b;font-weight:bold;border:1px solid #1e2a3a;"
            "border-radius:6px;margin-top:6px;background:#0a0e14;}"
            "QGroupBox::title{subcontrol-origin:margin;left:10px;padding:0 4px;}"
        )
        lay = QHBoxLayout(box)
        lay.setSpacing(8)

        def _mini_card(title: str) -> tuple[QFrame, QLabel]:
            f = QFrame()
            f.setStyleSheet("QFrame{background:#0f1720;border:1px solid #1e2a3a;border-radius:6px;}")
            v = QVBoxLayout(f)
            v.setContentsMargins(8, 6, 8, 6)
            v.setSpacing(2)
            hdr = QLabel(title)
            hdr.setStyleSheet("color:#f59e0b;font-size:10px;font-weight:bold;")
            lbl = QLabel("…")
            lbl.setWordWrap(True)
            lbl.setStyleSheet("color:#c8d3e0;font-family:Consolas;font-size:10px;")
            lbl.setTextFormat(Qt.RichText)
            v.addWidget(hdr); v.addWidget(lbl)
            return f, lbl

        mf, self._tele_matrix = _mini_card("1 · RESOURCE MATRIX")
        ef, self._tele_eps    = _mini_card("2 · TELEMETRY SALIENCY")
        of, self._tele_ollama = _mini_card("3 · LOCAL AI (Ollama)")
        lay.addWidget(mf, 2); lay.addWidget(ef, 2); lay.addWidget(of, 2)

        # Engine — created once; fast methods called on 2s timer; Ollama off-thread
        if _WorldViewEngine is not None:
            self._wv_engine = _WorldViewEngine()
            self._ollama_worker: _OllamaWorker | None = None
            self._ollama_timer = PresentationTimer(self)
            self._ollama_timer.timeout.connect(self._kick_ollama)
            self._ollama_timer.start(8000)          # poll every 8 s
            self._ollama_initial_timer = PresentationTimer(self, pressure_sensitive=False)
            self._ollama_initial_timer.setSingleShot(True)
            self._ollama_initial_timer.timeout.connect(self._kick_ollama)
            self._ollama_initial_timer.start(500)
        else:
            self._wv_engine = None

        return box

    def _toggle_tele_panel(self, visible: bool) -> None:
        self._tele_panel.setVisible(visible)

    def _refresh_tele_fast(self) -> None:
        """Update the fast (non-blocking) telemetry cards on the GUI thread."""
        if self._wv_engine is None:
            return
        # 1 · resource matrix
        try:
            m = self._wv_engine.host_vs_suite_matrix()
            if m.get("available"):
                h, s = m["host"], m["suite"]
                self._tele_matrix.setText(
                    f"<b>HOST</b> RAM {h['used_ram_pct']}% / {h['total_ram_gb']} GB · "
                    f"CPU {h['cpu_pct']}% · {h['processes']} procs<br>"
                    f"<b>SUITE</b> RSS {s['rss_mb']} MB · CPU {s['cpu_pct']}% · "
                    f"{s['threads']} threads")
            else:
                self._tele_matrix.setText(m.get("reason", "unavailable"))
        except Exception as exc:
            self._tele_matrix.setText(f"err: {exc}")
        # 2 · EPS / blinding
        try:
            # The gauge needs a cumulative count. Start at the first observed
            # revision so opening the view cannot report older events as a burst.
            revision = self.bus.revision()
            if not hasattr(self, "_first_revision"):
                self._first_revision = revision
                self._wv_engine.eps_gauge(0)
                self._tele_eps.setText("Measuring bus activity…")
                return
            e = self._wv_engine.eps_gauge(revision - self._first_revision)
            col = "#ef4444" if e.get("alarm") else (
                  "#f59e0b" if e.get("blinding_suspected") else "#22c55e")
            self._tele_eps.setText(
                f"<b style='color:{col}'>{e['internal_eps']:.1f} EPS</b> internal · "
                f"host ctx-switch {e['host_ctx_switch_rate']:.0f}/s · "
                f"host active: {e['host_active']}")
        except Exception:
            self._tele_eps.setText("Bus activity unavailable")

    def _kick_ollama(self) -> None:
        """Fire the Ollama worker if one isn't already running."""
        if self._closing or self._wv_engine is None:
            return
        if self._ollama_worker is not None and self._ollama_worker.isRunning():
            return                          # still fetching — skip this cycle
        loading_token = begin_loading("Retrieving local AI diagnostics…")
        self._ollama_worker = _OllamaWorker(self._wv_engine)
        self._ollama_worker.result.connect(self._on_ollama_result)
        self._ollama_worker.finished.connect(
            lambda token=loading_token: finish_loading(token)
        )
        try:
            self._ollama_worker.start()
        except (RuntimeError, OSError) as exc:
            worker, self._ollama_worker = self._ollama_worker, None
            worker.deleteLater()
            finish_loading(loading_token)
            self._on_ollama_result({"available": False, "reason": type(exc).__name__})

    def _on_ollama_result(self, data: dict) -> None:
        """Slot — receives Ollama data on the GUI thread via Signal."""
        if self._closing:
            return
        if data.get("available"):
            self._tele_ollama.setText(
                f"model <b>{data.get('model','?')}</b> · "
                f"VRAM {data.get('vram_mb','?')} MB · "
                f"{data.get('tokens_per_sec','?')} tok/s · "
                f"queue {data.get('queue','?')}")
        else:
            self._tele_ollama.setText(
                f"<span style='color:#64748b'>Ollama offline — "
                f"{data.get('reason','not running')}</span>")
