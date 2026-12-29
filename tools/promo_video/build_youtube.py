"""Write the YouTube upload sheet (title, description, chapters, tags).

Chapter names come from narration.json and their times from timeline.json, so
the timestamps always match the rendered video. YouTube needs the first
chapter at 0:00 and every chapter at least ten seconds long; both are checked.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = "https://github.com/Ag3nt47/AngeronaSuite"

TITLE = "Angerona Security Suite: Open-Source EDR, NDR & SOAR | Feature Tour + Simulated Breach"
ALTERNATE_TITLES = [
    "Detect, Stop, Remove, Recover: A Simulated Breach in Angerona (Open-Source EDR/NDR/SOAR)",
    "Angerona in 4 Minutes: 86 Security Modules, One Dashboard, One Simulated Attack",
]

INTRO = """\
Angerona is a free, open-source security suite that brings endpoint detection and response (EDR), \
network detection and response (NDR), and security orchestration, automation and response (SOAR) \
together in one local desktop application.

This video is a quick tour of the suite, followed by a simulated breach: how the attack shows up, \
and how an operator would detect it, stop it, remove it and recover.

⚠️ The breach is a simulation built from synthetic data. No real system is attacked, scanned or changed. \
Application views are the project's published synthetic demo captures; the incident sequence is an \
illustration of the workflow, not a recording of a live detection."""

FEATURES = """\
WHAT'S IN THE SUITE
• One dashboard: current assessment, running modules, live alerts and system health, with coverage gaps kept visible
• 86 built-in modules across endpoint, network, integrity and response
• Endpoint: Process Monitor, File Integrity Monitor, Memory Injection Scanner, LSASS Credential-Access Guard, Persistence Sweep, Ransomware Heuristics
• Network: Network Monitor, Protocol Deep Decoder, WLAN Monitor, ARP Watchdog, C2 Beacon Detector, Packet Sniffer
• Scans: Scan Center, YARA Scanner, SpywareGuard, the pinned Zero Breach Toolkit and the Mini Scanner companion
• Investigation: SentinelLens evidence graphs, MITRE ATT&CK mapping and the 3D Suite Map
• Governed response: SOAR queue with review and approval, exact targets, recorded outcomes and undo
• Breach review: Investigate / Trace / Isolate / Patch / Kill, plus Lift Lockdown
• Validation: an independent Red Team tool with inert probes, Rules & Playbooks, and Auto Adapt with preview and rollback
• Resilience: watchdogs, component heartbeats and a Black Box recorder
• Optional local AI (Ollama) that explains evidence and has no authority to act
• Local-first: cloud integrations are optional and off by default. MIT licensed.

THE SIMULATED BREACH
1. A phishing attachment launches a script → Process Monitor flags the unusual parent and child (ATT&CK T1566.001, T1059.001)
2. The script drops a payload → File Integrity Monitor and a YARA rule flag it (T1105)
3. A startup entry appears → Persistence Sweep (T1547.001)
4. The payload reaches for credentials → LSASS Credential-Access Guard (T1003.001)
5. It calls home → C2 Beacon Detector (T1071.001)
Five leads are correlated into one case. Then: stop (end the exact process, lock down the network), \
remove (quarantine by hash, clear the startup entry, re-scan) and recover (lift the lockdown, review the case, \
keep the after-action report)."""

LINKS = f"""\
DOWNLOAD (FREE)
• Source and install guide: {REPO}
• Current source ZIP: {REPO}/archive/refs/heads/main.zip
• Releases: {REPO}/releases
• Master Manual: {REPO}/blob/main/docs/master-manual.md
• Security flow and limits: {REPO}/blob/main/docs/security-flow.md
• Privacy: {REPO}/blob/main/PRIVACY.md
• Report a security issue: {REPO}/blob/main/SECURITY.md

PLATFORMS
Windows (source development today; signed installed Protect path), macOS 14+ (Observe preview), \
Linux (Observe, optional eBPF sensor)."""

NOTES = """\
HONEST LIMITS
Angerona is a source preview (1.16.1). Available sensors and response actions depend on platform, \
configuration, policy and installed authority; unelevated source sessions run in Observe mode and show \
response actions as held. Simulation and Red Team outcomes do not establish real-world detection coverage. \
Angerona is user-mode software: hostile administrator, kernel, firmware and compromised-OS threats are \
outside any universal protection claim. A scan result is not a clean-PC verdict.

CREDITS
Narration is a synthetic voice (Kokoro TTS, Apache-2.0). Music is an original generated score. \
The video is rendered from the storyboard in tools/promo_video in the repository. \
MITRE ATT&CK® is a registered trademark of The MITRE Corporation."""

HASHTAGS = "#cybersecurity #opensource #EDR #SOAR #blueteam"
TAGS = [
    "Angerona", "Angerona Security Suite", "open source EDR", "EDR", "NDR", "SOAR", "endpoint detection and response",
    "network detection and response", "incident response", "blue team", "threat hunting", "MITRE ATT&CK", "YARA",
    "spyware detection", "home lab security", "SOC", "malware detection", "C2 beacon detection", "security automation",
    "cybersecurity", "open source security", "Windows security", "Linux security", "simulated breach", "red team",
]


def stamp(seconds: float) -> str:
    whole = int(seconds)
    return f"{whole // 60}:{whole % 60:02d}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeline", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    timeline = json.loads(Path(args.timeline).read_text(encoding="utf-8"))
    spec = json.loads((HERE / "narration.json").read_text(encoding="utf-8"))
    start = {seg["id"]: seg["start"] for seg in timeline["segments"]}
    chapters = [(0 if i == 0 else int(start[s["id"]]), s["chapter"])
                for i, s in enumerate(x for x in spec["segments"] if x.get("chapter"))]
    bounds = [t for t, _ in chapters] + [int(timeline["total"])]
    if chapters[0][0] != 0 or len(chapters) < 3 or min(b - a for a, b in zip(bounds, bounds[1:])) < 10:
        raise SystemExit("chapters do not meet YouTube's rules (0:00 start, three or more, each 10 s or longer)")
    if len(TITLE) > 100:
        raise SystemExit("title exceeds 100 characters")
    chapter_text = "CHAPTERS\n" + "\n".join(f"{stamp(t)} {name}" for t, name in chapters)
    description = "\n\n".join([INTRO, chapter_text, FEATURES, LINKS, NOTES, HASHTAGS])
    if len(description) > 5000:
        raise SystemExit(f"description is {len(description)} characters; YouTube allows 5000")
    tags = ", ".join(TAGS)
    if len(tags) > 500:
        raise SystemExit(f"tags are {len(tags)} characters; YouTube allows 500")
    alternates = "\n".join(f"- {t}" for t in ALTERNATE_TITLES)
    sheet = f"""# YouTube upload sheet: Angerona promotional video

Video: `angerona-promo.mp4` · Captions: `angerona-promo.en.srt` · Thumbnail: `angerona-promo-thumbnail.jpg`
Length {stamp(timeline['total'])} · 2560×1440 · 30 fps · H.264 + AAC

## Title

```text
{TITLE}
```

Alternates:

{alternates}

## Description

Paste everything in this block. The chapter timestamps become clickable chapters.

```text
{description}
```

## Tags

```text
{tags}
```

## Upload settings

- **Category:** Science & Technology
- **Thumbnail:** upload `angerona-promo-thumbnail.jpg`
- **Subtitles:** add `angerona-promo.en.srt` as English captions (with timing)
- **Audience:** not made for kids
- **Altered content:** the narration is a synthetic voice and the breach is an animated illustration with
  synthetic data. It does not depict a real person or event; answer YouTube's altered-content question
  according to its current policy.
- **Pinned comment suggestion:** `Free download and source: {REPO}`
"""
    Path(args.out).write_text(sheet, encoding="utf-8")
    print(f"description {len(description)} chars, tags {len(tags)} chars, title {len(TITLE)} chars")
    print(chapter_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
