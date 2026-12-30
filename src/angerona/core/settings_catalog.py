"""Canonical ownership and routing for Angerona configuration surfaces."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SettingsArea:
    key: str
    title: str
    purpose: str
    keywords: tuple[str, ...]
    privacy: str
    restart: bool = False
    # Each group starts with the section name, followed by its search aliases.
    # These names identify destinations only. They cannot invoke a control.
    sections: tuple[tuple[str, ...], ...] = ()


AREAS = (
    SettingsArea(
        "general", "General",
        "Local model, appearance, scan pacing, integrity, source recovery and updates.",
        ("integrity",),
        "Local preferences with optional GitHub checks, downloads and installation",
        sections=(
            ("ollama", "model", "local ai"),
            ("blood", "webassembly", "experimental flow counter"),
            ("theme", "appearance", "glassos", "glass", "retro 84", "retro '84", "netrunner"),
            ("dashboard", "flow", "local soc"),
            ("scale", "ui scale"),
            ("motion", "animation", "reduced motion"),
            ("compact header", "tree menus"),
            ("scan pacing", "adaptive pacing", "adaptive background scan pacing"),
            ("orb", "holographic orb"),
            ("administrator", "administrator mode"),
            ("signed aar", "after action reports"),
            ("entropy", "entropy pool"),
            ("daily", "daily check"),
            ("update", "updates", "auto update", "automatic updates", "github",
             "source update", "preserve edits", "background download"),
            ("auto install", "automatic install", "install downloaded updates"),
            ("github tools", "integrated scanners", "spyware scan", "zero breach"),
            ("breach auto isolate", "network lockdown", "confirmed breaches"),
            ("startup recovery", "source recovery"),
        ),
    ),
    SettingsArea(
        "system", "System",
        "Startup, services, storage, logs, USB approval, diagnostics and platform sensors.",
        ("service",),
        "Local settings with optional remote recorder witnessing", True,
        sections=(
            ("startup", "autostart", "launch on boot"),
            ("mcp", "mcp server"),
            ("chill", "eco", "performance"),
            ("retention", "cleanup", "alert archive", "alert retention"),
            ("recovery storage", "recovery copies", "recovery data", "shadow cache", "shadow shield",
             "shadowshield", "shadow vss", "shadow min free", "drive space", "disk space", "storage limit"),
            ("normal log", "normal logs", "crash log", "crash logs", "log limit", "log budget", "qt messages"),
            ("telemetry storage", "event storage", "event database", "database target", "wal target",
             "telemetry budget", "recording blocked", "telemetry db", "telemetry min free"),
            ("recorder integrity", "recorder witness", "remote witness"),
            ("usb", "usb pin", "approval pin", "usb approval", "removable media"),
            ("black box", "blackbox"),
            ("identity session", "windows session", "session security events"),
            ("browser extension", "chromium", "extension inventory"),
            ("live debug", "live ai debug", "live ai review", "diagnostic sharing", "evidence review"),
            ("deception", "honeytokens"),
            ("ebpf", "kernel telemetry"),
            ("sgx", "gramine", "confidential compute"),
        ),
    ),
    SettingsArea(
        "watchdog", "Watchdog",
        "Third-watchdog reduced mode, current signature and future signing updates.",
        ("watchdog", "third watchdog", "watchdog3", "unsigned", "signing",
         "certificate", "certificate expiry", "reduced protection", "signage"),
        "Local metadata, optional reduced mode is off by default, no protected enrollment", True,
    ),
    SettingsArea(
        "combat", "Adversary Combat",
        "Unattended blocking, containment, quarantine, host isolation, honeypots and undo.",
        ("adversary combat", "autonomous response", "standing authority", "maximum response"),
        "Local automatic host mutation with availability risk", False,
        sections=(
            ("lockdown", "host isolation", "containment"),
            ("quarantine",),
            ("honeypot", "honeypots"),
            ("undo", "undo action", "action history"),
        ),
    ),
    SettingsArea(
        "enterprise", "Enterprise",
        "Readiness evidence, signed content, fleet and policy controls.",
        ("enterprise", "policy", "rbac", "manifest", "signature", "receipt", "causal"),
        "Local evidence", True,
        sections=(("fleet", "fleet service", "control plane"), ("readiness",)),
    ),
    SettingsArea(
        "integrations", "Integrations",
        "Durable SIEM export, authenticated remote telemetry, and pinned IOC feeds.",
        ("integrations",),
        "Optional egress/listener with connectors off by default", True,
        sections=(
            ("siem", "siem allow plaintext", "cef", "syslog", "collector", "tls export", "durable outbox"),
            ("remote bridge",),
            ("ioc", "ioc feed", "threat intelligence feed"),
        ),
    ),
    SettingsArea(
        "aria", "ARIA",
        "Optional assistant, persona, conversation, hand, microphone, mailbox, Teams and egress controls.",
        ("aria", "assistant", "privacy", "privacy defaults"),
        "Assistant, sensors, listeners, and optional egress are off by default", False,
        sections=(
            ("persona", "friday", "ultron"),
            ("overdrive", "performance governor", "perf governor"),
            ("voice", "voice model", "speech", "tts"),
            ("microphone", "mic"),
            ("cloud", "cloud fallback"),
            ("alert analysis",),
            ("conversation", "awareness", "always listen", "follow up"),
            ("hand controls", "camera", "gesture"),
            ("webhook", "notification", "push", "auto brief"),
            ("mail", "email", "inbox", "mailbox", "imap", "phishing"),
            ("research",),
            ("teams", "teams bot"),
        ),
    ),
    SettingsArea(
        "trusted", "Trusted Processes",
        "Exact-path process trust and supervised false-positive handling.",
        ("trusted", "allow", "process", "vpn", "false positive", "proton", "publisher", "authenticode"),
        "Local executable metadata", False,
        sections=(("baseline", "learning", "supervised learning"),),
    ),
    SettingsArea(
        "mobile", "Mobile Integration",
        "Signal bridge, operator destination and protected command PIN.",
        ("mobile", "signal", "phone", "sms", "signal-cli", "signal cli publisher"),
        "Optional egress, off by default", True,
        sections=(("command pin", "pin", "mobile pin", "signal pin"),),
    ),
    SettingsArea(
        "keys", "API Keys",
        "Encrypted credentials and provider preference for optional cloud use.",
        ("key", "api", "api key", "api keys", "cloud api key",
         "cloud api keys", "credential", "secret", "provider", "openai",
         "anthropic", "gemini", "groq", "openrouter"),
        "Secrets stored outside settings.json", False,
        sections=(("provider order", "consult order"),),
    ),
    SettingsArea(
        "self-test", "Self-Test",
        "Run individual module diagnostics and view or edit test source in the sandbox.",
        ("self-test", "selftest", "module test", "diagnostics", "test code", "sample test", "module recovery"),
        "Local diagnostic evidence and sandbox source copies", False,
    ),
)


def _words(value: object) -> tuple[str, ...]:
    """Use the same punctuation and word boundaries for validation and search."""
    folded = str(value or "").casefold()
    return tuple("".join(c if c.isalnum() else " " for c in folded).split())


def _index(areas):
    exact: dict[tuple[str, ...], SettingsArea] = {}
    phrases: dict[tuple[str, ...], tuple[SettingsArea, str]] = {}
    keys: set[str] = set()
    for area in areas:
        if not _words(area.key) or not _words(area.title) or not area.purpose.strip():
            raise ValueError("settings area metadata is incomplete")
        if area.key in keys:
            raise ValueError("settings areas require unique keys and titles")
        keys.add(area.key)
        for name in (area.key, area.title):
            words = _words(name)
            if exact.setdefault(words, area) is not area:
                raise ValueError("settings areas require unique keys and titles")
        for index, group in enumerate((area.keywords, *area.sections)):
            if index and not group:
                raise ValueError("settings section must have a name")
            section = group[0] if index else ""
            for keyword in group:
                words = _words(keyword)
                if not words:
                    raise ValueError("settings keyword must not be empty")
                if phrases.setdefault(words, (area, section)) != (area, section):
                    raise ValueError(f"overlapping settings keyword {keyword!r}")
    for words, (area, _section) in phrases.items():
        if exact.get(words, area) is not area:
            raise ValueError(f"overlapping settings destination {' '.join(words)!r}")
    return exact, phrases


def validate_catalog(areas=AREAS) -> None:
    _index(areas)


# Index only trusted catalog strings. Never retain search input or settings values.
_EXACT, _PHRASES = _index(AREAS)
_WIDTHS = frozenset(map(len, _PHRASES))


def exact_area(name: str) -> SettingsArea | None:
    """Resolve a declared key or title without guessing from a partial name."""
    return _EXACT.get(_words(name))


def resolve_setting(query: str) -> tuple[SettingsArea, str] | None:
    """Resolve the owner and an optional section without guessing across ties."""
    words = _words(query)
    if words in _EXACT:
        return _EXACT[words], ""

    # A single lookup per contiguous phrase avoids rescanning the whole catalog
    # for every keystroke. Count each matched phrase once, even if repeated.
    matches: dict[str, dict[tuple[str, ...], str]] = {}
    for width in _WIDTHS:
        for start in range(len(words) - width + 1):
            phrase = words[start:start + width]
            found = _PHRASES.get(phrase)
            if found is not None:
                area, section = found
                matches.setdefault(area.key, {})[phrase] = section

    candidates = []
    for area in AREAS:
        hits = matches.get(area.key)
        if not hits:
            continue
        ranks = {phrase: (len(phrase), len(" ".join(phrase))) for phrase in hits}
        strongest = max(ranks.values())
        sections = {hits[phrase] for phrase in hits if ranks[phrase] == strongest}
        covered = {word for phrase in hits for word in phrase}
        score = (*strongest, len(covered), len(hits))
        candidates.append((score, area, sections.pop() if len(sections) == 1 else ""))

    if not candidates:
        return None
    best = max(score for score, _, _ in candidates)
    winners = [(area, section) for score, area, section in candidates if score == best]
    return winners[0] if len(winners) == 1 else None


def resolve_area(query: str) -> SettingsArea | None:
    match = resolve_setting(query)
    return match[0] if match else None
