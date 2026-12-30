"""Theming engine — multiple appearance packages + custom accent tint.

Themes are palette dicts fed into one QSS template, so adding a theme is just
adding a palette. The settings dropdown reads the same registry.

A custom accent colour can override any theme's accent for easy tinting.
"""
from __future__ import annotations

import re
import sys

from angerona.core.eventbus import Severity

SEVERITY_COLOR = {
    Severity.INFO: "#6b7280",
    Severity.LOW: "#3b82f6",
    Severity.MEDIUM: "#f97316",   # orange — was amber; easier to read on dark bg
    Severity.HIGH: "#ef4444",     # red    — was orange
    Severity.CRITICAL: "#b91c1c", # deep red, visually distinct from HIGH
}

# Function cues describe a control's purpose, never its health or authority.
# Keep these separate from severity/status palettes and opt in individual
# headings/actions rather than recoloring an entire evidence subtree.
FUNCTION_ROLES = {
    "monitor": ("#60a5fa", "Monitoring and inspection"),
    "analysis": ("#a78bfa", "Analysis and research"),
    "configure": ("#fbbf24", "Configuration and recovery"),
    "response": ("#fb7185", "Controlled response"),
}


def set_function_role(widget, role: str) -> None:
    """Add a labeled function cue without changing enablement or status text."""
    if role not in FUNCTION_ROLES:
        raise ValueError("Unknown interface function role")
    widget.setProperty("functionRole", role)
    if not widget.accessibleDescription():
        widget.setAccessibleDescription("Function: " + FUNCTION_ROLES[role][1] + ".")
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


def _function_role_qss(panel: str, text: str) -> str:
    return "\n".join(
        f'QPushButton[functionRole="{role}"], QToolButton[functionRole="{role}"] '
        f'{{border-left:2px solid {color};}}\n'
        f'QLabel[functionRole="{role}"], QLabel#SectionTitle[functionRole="{role}"], '
        f'QLabel#sectionTitle[functionRole="{role}"], QLabel#PageTitle[functionRole="{role}"], '
        f'QGroupBox[functionRole="{role}"]::title '
        f'{{color:{color if _contrast(color, panel) >= 4.5 else text};}}'
        for role, (color, _description) in FUNCTION_ROLES.items()
    )

# Font stacks — each theme picks either a UI-style or mono-style stack.
# Segoe UI: Windows system font — crisp, readable, zero-install.
# Fira Code: beautiful ligature monospace for code / console areas.
_CYBER_FONT = "'Segoe UI','Helvetica Neue','Arial',sans-serif"
_CRT_FONT   = "'Cascadia Mono','Consolas','Courier New',monospace"
# Slate theme: Segoe UI for the UI surface, Fira Code in code panels.
# The QSS `font-family` on * sets the default; code-area widgets
# (CommandConsolePanel, etc.) override with their own QFont/setStyleSheet.
_SLATE_FONT = "'Segoe UI','Helvetica Neue','Arial',sans-serif"

THEMES = {
    "cyber": {
        "label": "Modern Cyber",
        "bg": "#0a0e14", "panel": "#0f141c", "panel2": "#141b26",
        "border": "#263345", "text": "#d6e2f0", "dim": "#94a3b8",
        "accent": "#1f9cff", "accent2": "#ff7a1a", "font": _CYBER_FONT,
        "radius": "10px",
        # Qt stylesheets parse eight-digit hex as #AARRGGBB, not CSS
        # #RRGGBBAA. Keep the low-opacity byte first.
        "alt_row": "#08ffffff",      # alternating table row tint
        "chip_h": "44px",
    },
    "crt": {
        "label": "Retro CRT Terminal",
        "bg": "#000a00", "panel": "#001200", "panel2": "#001a00",
        "border": "#00b347", "text": "#33ff66", "dim": "#1f8a3a",
        "accent": "#39ff14", "accent2": "#00ff66", "font": _CRT_FONT,
        "radius": "2px",
        "alt_row": "#0800ff00",
        "chip_h": "44px",
    },
    # ── Dark Slate ───────────────────────────────────────────────────────
    # A professional, calm palette for extended analyst sessions.
    # Inspired by Tailwind slate — bg=slate-950, panel=slate-900,
    # panel2=slate-800, accent=sky-400.  The accent is desaturated enough
    # to stay readable for hours without eye strain.
    "slate": {
        "label": "Dark Slate",
        "bg": "#020617", "panel": "#0f172a", "panel2": "#1e293b",
        "border": "#334155", "text": "#f1f5f9", "dim": "#94a3b8",
        "accent": "#38bdf8", "accent2": "#fb923c", "font": _SLATE_FONT,
        "radius": "8px",
        "alt_row": "#06ffffff",
        "chip_h": "44px",
    },
    # Consilium src/styles.css and src/App.tsx. Composite translucent surfaces
    # over each theme's base so nested Qt views never depend on desktop blur.
    "glass": {
        "label": "GlassOS",
        "bg": "#08101a", "panel": "#101927", "panel2": "#1a2436",
        "border": "#343d4d", "text": "#f3f5fa", "dim": "#94a3b8",
        "accent": "#72aaff", "accent2": "#93c5fd",
        "font": "'SF Pro Text','Segoe UI','Helvetica Neue','Arial',sans-serif",
        "radius": "18px", "alt_row": "#0bffffff", "chip_h": "44px",
    },
    "retro84": {
        "label": "Retro '84",
        "bg": "#1a0b2e", "panel": "#280c43", "panel2": "#390d52",
        "border": "#9c1c67", "text": "#f8edff", "dim": "#b9a5c9",
        "accent": "#ff2a85", "accent2": "#00f5d4",
        "font": "'SF Mono','JetBrains Mono','Cascadia Code','Consolas',monospace",
        "radius": "8px", "alt_row": "#128b5cf6", "chip_h": "44px",
    },
    "netrunner": {
        "label": "Netrunner",
        "bg": "#090b0e", "panel": "#0e1418", "panel2": "#121b20",
        "border": "#294047", "text": "#d5f7f2", "dim": "#6f9098",
        "accent": "#00f0ff", "accent2": "#2eff7b",
        "font": "'Avenir Next','Segoe UI','Arial',sans-serif",
        "radius": "2px", "alt_row": "#0b00f0ff", "chip_h": "44px",
    },
}


def available_themes():
    """[(key, label), ...] for the settings dropdown."""
    return [(k, v["label"]) for k, v in THEMES.items()]


def theme_swatch(key: str):
    """Compact colour sample for a Qt chooser, with no global palette changes."""
    from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap

    palette = THEMES.get(key, THEMES["cyber"])
    pixmap = QPixmap(88, 32)
    pixmap.fill(QColor(palette["border"]))
    painter = QPainter(pixmap)
    try:
        for x, width, item in ((2, 27, "bg"), (29, 17, "panel2"),
                               (46, 22, "accent"), (68, 18, "accent2")):
            painter.fillRect(x, 2, width, 28, QColor(palette[item]))
    finally:
        painter.end()
    pixmap.setDevicePixelRatio(2.0)
    return QIcon(pixmap)


def _consilium_surfaces(name, palette, ink):
    """Static Qt equivalents of Consilium's visual identities. No repaint loop."""
    accent = palette["accent"]
    if name == "glass":
        return f"""
        #Panel, #Card {{
            background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                stop:0 #26354d, stop:0.42 #162238, stop:1 #0f1929);
            border-top-color: #516482;
        }}
        QHeaderView::section {{
            background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #273750,stop:1 #162338);
            color: #d5e4fa;
        }}
        QTabBar::tab {{ border-top-left-radius: 10px; border-top-right-radius: 10px; }}
        QTabBar::tab:selected {{
            background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #314466,stop:1 #182840);
            border-bottom-color: {ink};
        }}
        QMenu {{ border-radius: 12px; }}
        QMenu::item {{ border-radius: 7px; }}
        QLineEdit, QComboBox {{ border-radius: 12px; }}
        QPushButton, QPushButton#Primary, QPushButton#Danger, QPushButton#Critical {{
            border-radius: 13px;
        }}
        """
    if name == "retro84":
        return f"""
        #Panel, #Card {{
            background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                stop:0 #3b0d54,stop:0.65 #2a0c45,stop:1 #211039);
            border-top-color: {accent};
        }}
        #Brand, #SectionTitle {{ color: #00f5d4; }}
        QHeaderView::section {{ color: #ffd166; border-bottom-color: {accent}; }}
        QTabBar::tab:selected {{ color: #00f5d4; border-bottom-color: {accent}; }}
        QProgressBar::chunk {{ background: #6752a1; border-bottom-color: #00f5d4; }}
        QMenu::item:selected {{ border-left-color: #00f5d4; }}
        """
    if name == "netrunner":
        return f"""
        #Brand, #CardValue {{ font-family: 'Bahnschrift Condensed','Arial Narrow','Consolas',monospace; }}
        #Panel, #Card {{
            border-top-color: {accent}; border-top-right-radius: 0px;
            background: qlineargradient(x1:0,y1:1,x2:1,y2:0,stop:0 #0e1418,
                stop:0.95 #121b20,stop:0.955 #294047,stop:0.96 #090b0e);
        }}
        QHeaderView::section {{
            color: #baf4f5; border-bottom-color: {ink};
            font-family: 'Cascadia Mono','Consolas',monospace;
        }}
        QProgressBar::chunk {{
            width: 10px; margin-right: 3px; background: #19634d;
            border-bottom-color: #2eff7b; border-radius: 0px;
        }}
        QTabBar::tab:selected {{ color: {ink}; border-bottom-color: #2eff7b; }}
        QMenu::item:selected {{ border-left-color: #2eff7b; }}
        """
    return ""


def clamp_scale(scale: float) -> float:
    """Clamp a raw UI-scale factor into a readable band.

    The window feeds in a factor derived from its current size; we never let it
    drop so far that text becomes illegible, nor blow up so large that buttons
    stop fitting. 1.0 == the original design size. Kept as a module function so
    the main window and the QSS builder agree on the exact same band."""
    try:
        s = float(scale)
    except (TypeError, ValueError):
        s = 1.0
    return max(0.75, min(1.35, s))


def _qt_alpha(color: str, alpha: str) -> str:
    """Return a Qt-QSS #AARRGGBB tint for a six-digit hex colour."""
    raw = str(color).strip()
    if len(raw) == 7 and raw.startswith("#"):
        return f"#{alpha}{raw[1:]}"
    return raw


def _native_high_contrast() -> bool:
    """Respect Qt's reported preference without starting Qt during imports."""
    if "PySide6.QtGui" not in sys.modules:
        return False
    try:
        from PySide6.QtCore import Qt, QThread
        from PySide6.QtGui import QGuiApplication

        app = QGuiApplication.instance()
        if not isinstance(app, QGuiApplication) or QThread.currentThread() != app.thread():
            return False
        # Keep the owner alive while reading its borrowed accessibility hints.
        style = app.styleHints()
        return style.accessibility().contrastPreference() == Qt.ContrastPreference.HighContrast
    except (ImportError, AttributeError, RuntimeError):
        # Older platform plugins and applications partway through shutdown
        # may have no style hints. The style builder also runs without a GUI.
        return False


def _contrast(first: str, second: str) -> float:
    """Relative luminance contrast for opaque sRGB palette entries."""
    def luminance(color):
        components = (int(color[i:i + 2], 16) / 255 for i in (1, 3, 5))
        linear = (c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4
                  for c in components)
        return sum(weight * c for weight, c in zip((.2126, .7152, .0722), linear))

    low, high = sorted((luminance(first), luminance(second)))
    return (high + .05) / (low + .05)


def _on_fill(fill: str, preferred: str) -> str:
    if _contrast(fill, preferred) >= 4.5:
        return preferred
    return "#ffffff" if _contrast(fill, "#ffffff") >= 4.5 else "#000000"


def build_qss(name: str = "cyber", accent: str | None = None,
              scale: float = 1.0) -> str:
    if _native_high_contrast():
        return ""
    p = dict(THEMES.get(name, THEMES["cyber"]))
    # Fill in optional keys that older theme dicts may not have.
    p.setdefault("alt_row", "#08ffffff")
    p.setdefault("chip_h",  "44px")
    # Preserve custom fills, but fall back to a readable theme colour if the
    # same tint would disappear against a panel, title or selection.
    preset = p["accent"]
    if isinstance(accent, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", accent):
        p["accent"] = accent
    ink = next((color for color in (p["accent"], preset) if all(
        _contrast(color, p[key]) >= 4.5 for key in ("bg", "panel", "panel2")
    )), p["text"])
    on_accent = _on_fill(p["accent"], p["bg"])
    on_hover = _on_fill(p["accent2"], p["bg"])
    r = p["radius"]

    # ── Responsive scale ──────────────────────────────────────────────────
    # Every font-size and padding below is derived from the design value times
    # a clamped scale factor, so the whole surface — buttons, labels, table
    # text — grows and shrinks together with the window while staying readable.
    s = clamp_scale(scale)

    def px(v: float) -> str:
        return f"{max(1, round(v * s))}px"

    fs_base   = f"{max(11, round(13 * s))}px"
    fs_brand  = px(26)
    fs_tag    = f"{max(10, round(11 * s))}px"
    fs_page   = px(20)
    fs_sect   = px(13)
    fs_card_v = px(30)
    fs_card_l = fs_tag
    fs_hdr    = fs_tag
    # Button paddings (vertical, horizontal) for normal + pressed states.
    # Reserve focus borders on filled buttons without growing their captions'
    # original footprint, including the fixed allocation for STOP.
    pad_pri   = f"{round(9 * s) - 2}px {round(16 * s) - 2}px"
    pad_pri_p = f"{round(11 * s) - 2}px {round(16 * s) - 2}px {round(7 * s) - 2}px"
    pad_btn   = f"{px(7)} {px(14)}"
    pad_btn_p = f"{px(9)} {px(14)} {px(5)} {px(14)}"
    pad_pill  = f"{px(5)} {px(14)}"
    pad_input = px(7)
    ind_wh    = max(16, round(18 * s))
    scroll_w  = f"{max(10, round(10 * s))}px"
    thumb_min = f"{max(24, round(26 * s))}px"
    # Status-strip chip height scales too so chips don't clip larger text.
    try:
        chip_px = int(str(p['chip_h']).replace("px", "").strip())
    except (TypeError, ValueError):
        chip_px = 44
    chip_h = px(chip_px)
    accent_15 = _qt_alpha(p["accent"], "15")
    accent_22 = _qt_alpha(p["accent"], "22")
    accent_33 = _qt_alpha(p["accent"], "33")
    accent_44 = _qt_alpha(p["accent"], "44")
    accent_55 = _qt_alpha(p["accent"], "55")
    # A painted translucent surface gives depth without a platform compositor,
    # blur effect, extra backing buffers, or continuously animated shadows.
    surface = p["panel"] if name == "crt" else (
        "qlineargradient(x1:0, y1:0, x2:1, y2:1, "
        f"stop:0 {_qt_alpha(p['panel2'], 'ed')}, "
        f"stop:1 {_qt_alpha(p['panel'], 'f5')})"
    )

    return f"""
/* ── Base ─────────────────────────────────────────────────────────────── */
* {{ font-family: {p['font']}; font-size: {fs_base}; color: {p['text']}; }}
QMainWindow, QWidget {{ background: {p['bg']}; }}
/* Labels inherit their panel surface instead of painting dark rectangles. */
QLabel {{ background: transparent; }}
QScrollArea#DashboardViewport {{ border: none; }}

/* ── Typography helpers ────────────────────────────────────────────────── */
#Brand     {{ font-size: {fs_brand}; font-weight: 800; letter-spacing: 6px; color: {ink}; }}
#Tagline   {{ color: {p['dim']}; font-size: {fs_tag}; }}
#PageTitle {{ font-size: {fs_page}; font-weight: 800; letter-spacing: 2px; color: {p['text']}; }}
#SectionTitle {{ font-size: {fs_sect}; font-weight: 700; letter-spacing: 1px;
                 color: {ink}; padding: 2px 2px 6px 2px; }}
#Pill {{ border-radius: {r}; padding: {pad_pill}; font-weight: 700; }}

/* ── Panels / cards ────────────────────────────────────────────────────── */
#Panel {{ background: {surface}; border: 1px solid {p['border']};
          border-radius: {r}; }}
#Card  {{ background: {surface}; border: 1px solid {p['border']};
          border-left: 3px solid {p['accent']}; border-radius: {r}; }}
#Card[alert="true"] {{ border-color: #88ef4444; border-left: 3px solid #ef4444; }}
QFrame#HeaderTreePanel {{ background: {p['panel']}; border: 1px solid {accent_55};
                          border-top: 0; border-radius: 0; }}
QPushButton[treeOpen="true"], QToolButton[treeOpen="true"] {{
    background: {accent_22}; border-color: {p['accent']}; }}
QLabel#HeaderTreeCaption {{ color: {p['dim']}; background: transparent; }}
/* Popup menus share the tree panel: the Netrunner line is drawn above them. */
QMenu {{ background: {p['panel']}; color: {p['text']}; border: 1px solid {accent_55};
         border-top: 0; padding: 7px 0 5px 0; }}
QMenu::item {{ padding: 6px 22px 6px 14px; border-left: 2px solid transparent; }}
QMenu::item:selected {{ background: {accent_22}; border-left: 2px solid {ink}; }}
QMenu::item:disabled {{ color: {p['dim']}; }}
QMenu::separator {{ height: 1px; background: {p['border']}; margin: 5px 10px; }}
#CardValue {{ font-size: {fs_card_v}; font-weight: 800; color: {p['text']}; }}
#CardLabel {{ color: {p['dim']}; font-size: {fs_card_l}; letter-spacing: 1px; }}

/* Reserve the same edges in every state so arrow-key navigation never
   shifts adjacent tabs. Keep the native overflow buttons and key bindings. */
QTabWidget::pane {{ border: 1px solid {p['border']}; }}
QTabBar::tab {{
    padding: {px(6)} {px(10)};
    background: {p['panel']}; color: {p['text']};
    border: 1px solid {p['panel']}; border-bottom: 3px solid transparent;
}}
QTabBar::tab:hover:!selected {{ background: {accent_15}; border-bottom-color: {p['dim']}; }}
QTabBar::tab:selected {{ background: {p['panel2']}; border-bottom-color: {ink}; }}
QTabBar::tab:selected:focus {{ border-color: {p['text']}; border-bottom-color: {ink}; }}
QTabBar::tab:disabled {{ background: {p['bg']}; color: {p['dim']}; }}

/* ── Tables — alternating zebra, compact header, hover row ────────────── */
QTableView, QTreeView, QListView, QLineEdit, QComboBox, QAbstractSpinBox,
QTextEdit, QPlainTextEdit {{
    selection-background-color: {ink};
    selection-color: {p['bg']};
}}
QTreeView, QListView, QTableView {{
    background: {p['panel']}; border: 1px solid {p['border']};
    alternate-background-color: {p['alt_row']};
}}
QListView::item:hover:!selected, QTreeView::item:hover:!selected {{
    background: {accent_15};
}}
QTableWidget {{
    background: {p['panel']};
    border: 1px solid {p['border']};
    border-radius: {r};
    gridline-color: {p['border']};
    alternate-background-color: {p['alt_row']};
}}
QTableWidget::item {{
    padding: 4px 6px;
    border: none;
}}
QTableWidget::item:alternate {{
    background: {p['alt_row']};
}}
QTableWidget::item:hover {{
    background: {accent_15};
}}
QTableWidget::item:selected {{
    background: {ink};
    color: {p['bg']};
}}
QHeaderView::section {{
    background: {p['panel2']};
    color: {p['dim']};
    border: none;
    border-bottom: 2px solid {accent_55};
    padding: 6px 8px;
    font-weight: 700;
    letter-spacing: 1px;
    font-size: {fs_hdr};
    text-transform: uppercase;
}}

/* ── Buttons ───────────────────────────────────────────────────────────── */
QPushButton#Primary {{
    background: {p['accent']}; color: {on_accent};
    border: 2px solid transparent; border-radius: {r};
    padding: {pad_pri}; font-weight: 700;
    border-bottom-color: {p['accent2']};
}}
QPushButton#Primary:hover {{ background: {p['accent2']}; color: {on_hover}; }}
/* Pressed: content dips ~2px and the raised edge collapses → tactile "push". */
QPushButton#Primary:pressed {{
    background: {p['accent2']}; color: {on_hover};
    padding: {pad_pri_p};
    border-bottom: 0px;
}}
/* Danger / Critical — the two red header actions (Red Team sim, Stop). Styled
   here (not inline) so they scale with the rest of the surface. */
QPushButton#Danger {{
    background: #dc2626; color: white; font-weight: 800;
    border: 2px solid transparent; border-radius: {r}; padding: {pad_pri};
}}
QPushButton#Danger:hover {{ background: #ef4444; }}
QPushButton#Danger:pressed {{ background: #b91c1c; padding: {pad_pri_p}; }}
QPushButton#Critical {{
    background: #ef4444; color: white; font-weight: 800;
    border: 2px solid transparent; border-radius: {r}; padding: {pad_pri};
}}
QPushButton#Critical:hover {{ background: #f87171; }}
QPushButton#Critical:pressed {{ background: #dc2626; padding: {pad_pri_p}; }}
QPushButton {{
    background: {p['panel2']};
    border: 1px solid {p['border']};
    border-bottom: 2px solid {p['border']};    /* raised edge for depth */
    border-radius: {r};
    padding: {pad_btn};
    color: {p['text']};
}}
QPushButton:hover {{
    background: {accent_22};
    border-color: {ink};
}}
/* Every button visibly depresses on click: darker fill, label shifts down, and
   the raised bottom edge collapses so it reads as physically pushed in. */
QPushButton:pressed {{
    background: {accent_44};
    border: 1px solid {p['accent']};
    border-bottom: 0px;
    padding: {pad_btn_p};
}}
QPushButton:checked {{
    background: {accent_33};
    border-color: {ink};
}}
QToolButton#DashboardDisclosureToggle, QToolButton#DashboardPanelMinimize {{
    border: 1px solid {p['border']}; border-radius: 4px;
    padding: 0px 4px; font-weight: 700; background: transparent;
}}
QToolButton#DashboardDisclosureToggle {{ padding: {px(5)} {px(8)}; font-weight: 600; }}
QToolButton:hover {{ background: {accent_22}; border-color: {ink}; }}

/* ── Inputs ────────────────────────────────────────────────────────────── */
QLineEdit, QComboBox, QPlainTextEdit, QTextEdit {{
    background: {p['bg']};
    border: 1px solid {p['border']};
    border-radius: {r};
    padding: {pad_input};
    color: {p['text']};
}}
QAbstractSpinBox QLineEdit, QComboBox QLineEdit {{
    border: none; padding: 0px; background: transparent;
}}
QAbstractSpinBox {{ padding: {px(5)} {px(3)}; }}
QAbstractSpinBox:focus {{ background: {p['panel2']}; }}
QAbstractSpinBox:focus QLineEdit {{ color: {ink}; }}
QLineEdit:hover, QComboBox:hover,
QPlainTextEdit:hover, QTextEdit:hover {{ border-color: {p['dim']}; }}
QComboBox QAbstractItemView {{
    background: {p['panel']};
    color: {p['text']};
    selection-background-color: {accent_44};
    selection-color: {p['text']};
}}
QCheckBox::indicator, QRadioButton::indicator {{ width: {ind_wh}px; height: {ind_wh}px; }}
QCheckBox::indicator:unchecked, QRadioButton::indicator:unchecked {{
    width: {ind_wh - 2}px; height: {ind_wh - 2}px;
    border: 1px solid {p['dim']}; background: {p['bg']};
}}
QCheckBox::indicator:unchecked {{ border-radius: 3px; }}
QRadioButton::indicator:unchecked {{ border-radius: {ind_wh // 2}px; }}

/* A separate focus cue survives hover, checked states and custom accents.
   Do not change control geometry or replace Qt's checkmark and radio dot. */
QPushButton:focus, QToolButton:focus, QLineEdit:focus, QComboBox:focus,
QTextEdit:focus, QPlainTextEdit:focus, QAbstractSpinBox:focus,
QTableView:focus, QListView:focus, QTreeView:focus {{ border-color: {p['text']}; }}
QToolButton:focus, QCheckBox:focus, QRadioButton:focus {{
    outline: 1px solid {p['text']};
}}
QPushButton#Primary:focus, QPushButton#Danger:focus, QPushButton#Critical:focus {{
    border-color: #ffffff;
}}
QPushButton#Primary:focus {{ border-color: {on_accent}; }}
QPushButton#Primary:hover:focus {{ border-color: {on_hover}; }}
QPushButton:disabled, QPushButton#Primary:disabled, QPushButton#Danger:disabled,
QPushButton#Critical:disabled {{
    background: {p['bg']}; color: {p['dim']};
    border-color: {p['border']}; border-style: dashed;
}}
QCheckBox:disabled, QRadioButton:disabled, QToolButton:disabled, QComboBox:disabled,
QLineEdit:disabled, QTextEdit:disabled, QPlainTextEdit:disabled, QAbstractSpinBox:disabled,
QListView::item:disabled, QTreeView::item:disabled, QTableView::item:disabled {{
    color: {p['dim']};
}}
QProgressBar {{
    background: {p['bg']};
    text-align: center;
    border: 1px solid {p['border']};
    border-radius: 3px;
}}
QProgressBar::chunk {{
    background: {accent_44};
    border-bottom: 2px solid {ink};
    border-radius: 2px;
}}
QScrollBar:vertical  {{ background: {p['panel']}; width: {scroll_w}; }}
QScrollBar::handle:vertical {{ min-height: {thumb_min}; }}
QScrollBar:horizontal {{ background: {p['panel']}; height: {scroll_w}; }}
QScrollBar::handle:horizontal {{ min-width: {thumb_min}; }}
QScrollBar::handle {{ background: {p['dim']}; border-radius: 5px; }}
QScrollBar::handle:hover, QScrollBar::handle:pressed {{ background: {ink}; }}

/* ── StatusStrip — background; chips get per-chip inline QSS each tick. */
#StatusStrip {{
    background: {p['panel']};
    border-top: 1px solid {p['border']};
    border-radius: 0px;
    min-height: {chip_h};
}}

/* ── Splitter handles: 3px visible grab lines ─────────────────────────── */
QSplitter::handle:horizontal {{ background: {p['border']}; width: 3px; }}
QSplitter::handle:vertical   {{ background: {p['border']}; height: 3px; }}
QSplitter::handle:hover {{ background: {ink}; }}

/* ── ToolTips ──────────────────────────────────────────────────────────── */
QToolTip {{
    background: {p['panel2']};
    color: {p['text']};
    border: 1px solid {p['border']};
    padding: 4px 8px;
    border-radius: 4px;
}}
{_consilium_surfaces(name, p, ink)}
QLabel#SettingsSection {{
    font-weight: 700; color: {ink}; border-bottom: 1px solid {p['border']};
    padding-bottom: 3px; margin-top: 6px;
}}
/* Function accents supplement labels; severity/status colors remain owned by
   their original widgets. No function rule changes a button's background. */
{_function_role_qss(p['panel2'], p['text'])}
"""


# Monospace font string for code/console panels (overrides theme base font).
# Import this wherever a QFont or setStyleSheet needs a coding font.
MONO_FONT_FAMILY = "'Fira Code','Cascadia Mono','JetBrains Mono','Consolas',monospace"

# Back-compat: some modules import DARK_QSS directly.
DARK_QSS = build_qss("cyber")
