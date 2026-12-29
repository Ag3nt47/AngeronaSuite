"""gui/tour.py — interactive "how to use" coach marks.

A guided tour overlay: it dims the window, highlights one UI area at a time,
and shows a callout (title + text + Next/Skip) with an arrow pointing at the
feature. Advance through the steps to learn the dashboard, ARIA, the console,
Setup, etc.

The positioning math (:func:`callout_rect`) is pure and self-tested; the overlay
widget itself is import-guarded so this module imports without a display.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class TourStep:
    title: str
    text: str
    target: object = None      # a QWidget to highlight (None = centre, no highlight)


def callout_rect(target: "tuple[int,int,int,int]", host: "tuple[int,int]",
                 callout: "tuple[int,int]", margin: int = 14) -> "tuple[int,int]":
    """Pick a top-left (x, y) for the callout so it sits beside the target and
    stays fully on-screen. Prefers below the target, then above, then right/left.
    Pure geometry so it can be unit-tested without Qt.

    target = (x, y, w, h) of the highlighted area (in host coords);
    host   = (W, H) window size; callout = (cw, ch) callout size."""
    tx, ty, tw, th = target
    cw, ch = callout
    W, H = host

    def _clamp(x, y):
        return (max(margin, min(x, W - cw - margin)),
                max(margin, min(y, H - ch - margin)))

    # below
    if ty + th + margin + ch <= H:
        return _clamp(tx, ty + th + margin)
    # above
    if ty - margin - ch >= 0:
        return _clamp(tx, ty - margin - ch)
    # right
    if tx + tw + margin + cw <= W:
        return _clamp(tx + tw + margin, ty)
    # left
    if tx - margin - cw >= 0:
        return _clamp(tx - margin - cw, ty)
    # fallback: centre
    return _clamp((W - cw) // 2, (H - ch) // 2)


def self_test() -> "tuple[bool, str]":
    try:
        W, H = 1000, 700
        cw, ch = 300, 140
        # target near top-left → callout goes below, on-screen
        x, y = callout_rect((20, 20, 200, 40), (W, H), (cw, ch))
        assert 0 <= x <= W - cw and 0 <= y <= H - ch and y >= 20 + 40, "below + on-screen"
        # target near bottom → callout goes above
        x2, y2 = callout_rect((20, H - 60, 200, 40), (W, H), (cw, ch))
        assert y2 + ch <= H and y2 < H - 60, "flips above when no room below"
        # target filling height → falls to right/left/centre, still on-screen
        x3, y3 = callout_rect((10, 0, 100, H), (W, H), (cw, ch))
        assert 0 <= x3 <= W - cw and 0 <= y3 <= H - ch, "stays on-screen when boxed in"
        return True, ("callout placement verified — prefers below, flips above near the "
                      "bottom, and always clamps fully on-screen.")
    except AssertionError as exc:
        return False, f"FAIL — {exc}"
    except Exception as exc:  # pragma: no cover
        return False, f"ERROR — {type(exc).__name__}: {exc}"


# ── Qt overlay (import-guarded) ───────────────────────────────────────────────
try:
    from PySide6.QtCore import QEvent, QRect, Qt
    from PySide6.QtGui import QColor, QPainter, QPen
    from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPushButton,
                                   QScrollArea, QVBoxLayout, QWidget)
    _HAVE_QT = True
except Exception:  # pragma: no cover
    _HAVE_QT = False


if _HAVE_QT:

    class CoachMarks(QWidget):
        """Overlay that walks the operator through `steps` (list of TourStep)."""

        def __init__(self, host: "QWidget", steps: "list[TourStep]") -> None:
            super().__init__(host)
            self._host = host
            self._steps = [s for s in steps if isinstance(s, TourStep)]
            self._i = 0
            self.setAttribute(Qt.WA_TransparentForMouseEvents, False)
            self.setAttribute(Qt.WA_DeleteOnClose)
            self.setGeometry(host.rect())

            self._callout = QFrame(self)
            self._callout.setObjectName("TourCard")
            self._callout.setStyleSheet(
                "QFrame#TourCard { background:#0f141c; border:2px solid #1f9cff; border-radius:10px; }")
            cl = QVBoxLayout(self._callout)
            cl.setContentsMargins(16, 14, 16, 14)
            cl.setSpacing(10)
            self._title = QLabel("")
            self._title.setWordWrap(True)
            self._title.setStyleSheet("font-size:15px; font-weight:800; color:#e8f4ff;")
            self._body = QLabel("")
            self._body.setWordWrap(True)
            self._body.setAlignment(Qt.AlignTop | Qt.AlignLeft)
            self._body.setStyleSheet("color:#cbd5e1; font-size:12px;")
            # Scroll the body so long, detailed steps stay fully readable instead of
            # being clipped by a tight fixed box.
            self._scroll = QScrollArea()
            self._scroll.setWidgetResizable(True)
            self._scroll.setFrameShape(QFrame.NoFrame)
            self._scroll.setWidget(self._body)
            self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            self._scroll.setStyleSheet("background:transparent; border:none;")
            cl.addWidget(self._title)
            cl.addWidget(self._scroll, 1)
            row = QHBoxLayout()
            self._step_lbl = QLabel("")
            self._step_lbl.setStyleSheet("color:#94a3b8; font-size:11px;")
            self._skip = QPushButton("Skip tour")
            self._back = QPushButton("Back")
            self._next = QPushButton("Next →")
            self._skip.clicked.connect(self.close)
            self._back.clicked.connect(self._previous)
            self._next.clicked.connect(self._advance)
            row.addWidget(self._step_lbl)
            row.addStretch()
            row.addWidget(self._skip)
            row.addWidget(self._back)
            row.addWidget(self._next)
            cl.addLayout(row)

        # ── lifecycle ────────────────────────────────────────────────────────
        def start(self) -> None:
            if not self._steps:
                self.close()
                return
            self._host.installEventFilter(self)
            self.setGeometry(self._host.rect())
            self._render()
            self.show()
            self.raise_()
            self._next.setFocus()

        def eventFilter(self, watched, event):
            if watched is self._host and event.type() in (QEvent.Type.Resize, QEvent.Type.LayoutRequest):
                self.setGeometry(self._host.rect())
                self._place()
            return super().eventFilter(watched, event)

        def closeEvent(self, event):
            self._host.removeEventFilter(self)
            super().closeEvent(event)

        def keyPressEvent(self, event):
            if event.key() == Qt.Key.Key_Escape:
                self.close()
                return
            super().keyPressEvent(event)

        def _previous(self):
            if self._i:
                self._i -= 1
                self._render()

        def _advance(self) -> None:
            if self._i + 1 >= len(self._steps):
                self.close()
                return
            self._i += 1
            self._render()

        def _target_rect(self) -> "Optional[QRect]":
            tgt = self._steps[self._i].target
            if tgt is None:
                return None
            try:
                if not tgt.isVisible():
                    # A destination folded into a header tree: point at its menu.
                    tgt = getattr(tgt, "_angerona_folded_into", None) or tgt
                    if not tgt.isVisible():
                        return None
                top_left = tgt.mapTo(self._host, tgt.rect().topLeft())
                return QRect(top_left, tgt.size())
            except Exception:
                return None

        def _render(self) -> None:
            step = self._steps[self._i]
            self._title.setText(step.title)
            self._body.setText(step.text)
            self._step_lbl.setText(f"{self._i + 1} / {len(self._steps)}")
            self._back.setEnabled(self._i > 0)
            self._next.setText("Done ✓" if self._i == len(self._steps) - 1 else "Next →")
            self._place()
            self._scroll.verticalScrollBar().setValue(0)

        def _place(self):
            # The dashboard can move between screens mid-tour. Preserve the
            # current page and only scroll prose that cannot fit the work area.
            width = min(440, max(1, self.width() - 28))
            self._callout.setFixedWidth(width)
            body_height = self._body.heightForWidth(max(1, width - 44)) + 6
            self._scroll.setFixedHeight(max(44, min(264, body_height, self.height() - 180)))
            self._callout.adjustSize()
            tr = self._target_rect()
            hw, hh = self.width(), self.height()
            cw, ch = self._callout.width(), self._callout.height()
            if tr is None:
                x, y = (hw - cw) // 2, (hh - ch) // 2
            else:
                x, y = callout_rect((tr.x(), tr.y(), tr.width(), tr.height()),
                                    (hw, hh), (cw, ch))
            self._callout.move(int(x), int(y))
            self.update()

        # ── paint: dim + highlight + arrow ───────────────────────────────────
        def paintEvent(self, _evt) -> None:  # noqa: N802
            p = QPainter(self)
            p.setRenderHint(QPainter.Antialiasing)
            p.fillRect(self.rect(), QColor(0, 0, 0, 150))
            tr = self._target_rect()
            if tr is not None:
                # cut a bright hole/border around the target
                pad = 6
                hole = QRect(tr.x() - pad, tr.y() - pad, tr.width() + 2 * pad, tr.height() + 2 * pad)
                p.setCompositionMode(QPainter.CompositionMode_Clear)
                p.fillRect(hole, QColor(0, 0, 0, 0))
                p.setCompositionMode(QPainter.CompositionMode_SourceOver)
                p.setPen(QPen(QColor("#1f9cff"), 3))
                p.drawRoundedRect(hole, 8, 8)
                # arrow from callout toward the target centre
                c = self._callout.geometry().center()
                p.setPen(QPen(QColor("#1f9cff"), 2, Qt.DashLine))
                p.drawLine(c, hole.center())
            p.end()


def build_default_steps(mw) -> "list[TourStep]":
    """Follow the dashboard from assessment to review without starting any work."""
    def target(name):
        return getattr(mw, name, None)

    def destination(menu, title, text, name):
        button = target(name)
        if getattr(button, "_angerona_folded_into", None) is not None:
            title = f"{menu} → {title}"
        return TourStep(title, text, button)

    return [
        TourStep("Welcome to Angerona",
                 "Follow a finding from the dashboard to the evidence behind it. "
                 "Use Next or Back to move between steps. Press Escape to leave. This walkthrough "
                 "starts no scans, simulations or changes."),
        TourStep("Current assessment",
                 "Start with the banner below the Angerona name. Select it to review "
                 "the current finding, a coverage gap or a notice that needs attention. "
                 "Available modules depend on your platform and configuration.",
                 target("_assessment_banner")),
        TourStep("Dashboard cards",
                 "Check running modules, recent alerts and threat level. Open a card "
                 "to see the records behind its total. A quiet feed can also mean a "
                 "sensor is unavailable.",
                 target("cards")),
        TourStep("Modules and coverage",
                 "Select the Modules heading to open Capability Center. Choose Review "
                 "all needing attention to clear filters and inspect health gaps. "
                 "Check a module’s status, evidence and last completed work before "
                 "depending on its coverage.",
                 target("modules_panel")),
        TourStep("Live Alerts and SOAR Queue",
                 "Open an alert for details, then review proposed responses in SOAR Queue. "
                 "Policy governs what can run. Check the result before treating a "
                 "response as successful.",
                 target("_right_tabs")),
        TourStep("Scan Center",
                 "Choose Scan Center alongside Live Alerts, SOAR Queue and UGCAP. "
                 "Review the scope before starting a scan. Check the results for "
                 "errors or areas the scan could not cover.",
                 target("_right_tabs")),
        destination("Defense", "SpywareGuard",
                    "Review surveillanceware findings in SpywareGuard. Choose the "
                    "Mini Scanner tab to link the separate companion, or Zero-Breach "
                    "for the integrated toolkit.",
                    "_spyware_guard_btn"),
        destination("Defense", "GitHub Tools",
                    "Open Curated scanners for the pinned Zero-Breach Toolkit. "
                    "Review Setup, follow Progress and inspect Results. The Toolkit "
                    "section contains maintenance controls.",
                    "_github_tools_btn"),
        destination("Views", "World View",
                    "Follow the flow of events through Angerona and inspect host telemetry. "
                    "Choose SentinelLens inside World View to explore related processes, "
                    "files, network activity and any ATT&CK technique IDs in the evidence.",
                    "_worldview_btn"),
        destination("Views", "MITRE ATT&CK Map",
                    "Select a technique to inspect the activity behind it. Review "
                    "observations, simulated evidence and verified responses separately.",
                    "_attack_btn"),
        destination("Views", "Suite Map · 3D",
                    "Explore the connections between modules, drives and observed devices. "
                    "Drag to orbit, zoom in and select a node to inspect its details.",
                    "_suite_map_btn"),
        destination("Views", "Local SOC",
                    "Review cases and related local assets, then use the evidence and audit "
                    "history to follow up on a finding.",
                    "_operations_btn"),
        destination("Defense", "Threat Intelligence",
                    "Review known exploited vulnerabilities that may apply to this host. "
                    "Check the affected software and version before acting.",
                    "threat_intel_btn"),
        destination("Defense", "Forensics",
                    "Follow the incident timeline, review process relationships and "
                    "inspect the evidence available for a case.",
                    "_forensics_btn"),
        TourStep("Red Team Simulation",
                 "This button opens a separate tool for configuring an authorized "
                 "simulation. Review its scope before starting. The after-action report "
                 "separates simulated observations, detections, missed steps and "
                 "verified responses.",
                 target("_sim_btn")),
        destination("Defense", "Rules & Playbooks",
                    "Review and test YARA detection rules and declarative SOAR "
                    "playbooks. Check activation, policy and rollback options before "
                    "making any changes.",
                    "_rules_playbooks_btn"),
        TourStep("Adaptation → Adapt → Guided Auto Adapt",
                 "Review this computer’s baseline and drift. Preview the proposed "
                 "firewall changes and check the rollback snapshot before approving "
                 "the plan. Review history to see what actually changed.",
                 target("_adaptation_btn")),
        TourStep("Self-Test",
                 "Run diagnostics for enabled modules. Review failures and skipped "
                 "checks separately. Some checks offer a repair or retry, while "
                 "others need a prerequisite or operator review.",
                 target("_selftest_btn")),
        TourStep("Chill Mode and Full",
                 "Chill pauses heavier work. An alert can wake deep scanners "
                 "temporarily. Select Full to resume selected modules, including "
                 "local AI, and check module health after wake-up.",
                 target("eco_btn")),
        TourStep("Component heartbeats",
                 "Select the heartbeat strip for component status and watchdog details. "
                 "On Windows, the separate Black Box recorder can preserve diagnostic "
                 "history. A stale heartbeat needs investigation.",
                 target("component_heartbeat_strip")),
        TourStep("Optional local AI",
                 "Enable ARIA in Setup or Settings to ask about evidence in plain language. "
                 "Voice, camera controls and cloud fallback are separate choices. "
                 "An AI explanation or gesture cannot approve a change.",
                 target("aria_hud") or target("console")),
        TourStep("Console",
                 "Type guide for help. With ARIA enabled, try asking “What’s my posture?” "
                 "Review the evidence and any proposed action before confirming it.",
                 target("console")),
        destination("System", "Guided Setup",
                    "Choose startup behavior, trusted applications, notifications "
                    "and optional local AI features.",
                    "_setup_btn"),
        destination("System", "Settings",
                    "Check privacy, integrations, module preferences and resource limits. "
                    "Cloud AI fallback starts off. macOS and Linux use Observe mode.",
                    "_settings_btn"),
        TourStep("Stop and return",
                 "Use STOP to request a full shutdown. Closing the window can leave "
                 "Angerona in the tray. To repeat this walkthrough, open Help and "
                 "choose Take the interactive tour.",
                 target("_stop_btn")),
    ]


if __name__ == "__main__":
    ok, detail = self_test()
    print(f"[tour] self_test: {'PASS' if ok else 'FAIL'} — {detail}")
    raise SystemExit(0 if ok else 1)
