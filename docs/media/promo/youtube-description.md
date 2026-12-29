# YouTube upload sheet: Angerona promotional video

Video: `angerona-promo.mp4` · Captions: `angerona-promo.en.srt` · Thumbnail: `angerona-promo-thumbnail.jpg`
Length 3:35 · 2560×1440 · 30 fps · H.264 + AAC

## Title

```text
Angerona Security Suite: Open-Source EDR, NDR & SOAR | Feature Tour + Simulated Breach
```

Alternates:

- Detect, Stop, Remove, Recover: A Simulated Breach in Angerona (Open-Source EDR/NDR/SOAR)
- Angerona in 4 Minutes: 86 Security Modules, One Dashboard, One Simulated Attack

## Description

Paste everything in this block. The chapter timestamps become clickable chapters.

```text
Angerona is a free, open-source security suite that brings endpoint detection and response (EDR), network detection and response (NDR), and security orchestration, automation and response (SOAR) together in one local desktop application.

This video is a quick tour of the suite, followed by a simulated breach: how the attack shows up, and how an operator would detect it, stop it, remove it and recover.

⚠️ The breach is a simulation built from synthetic data. No real system is attacked, scanned or changed. Application views are the project's published synthetic demo captures; the incident sequence is an illustration of the workflow, not a recording of a live detection.

CHAPTERS
0:00 Intro
0:17 One dashboard, 86 modules
0:43 Scans and detection
0:53 Investigation: SentinelLens, MITRE ATT&CK, 3D Suite Map
1:05 Red Team, Rules & Playbooks, Auto Adapt
1:21 Resilience and optional local AI
1:34 Platforms and privacy
1:44 Simulated breach begins
2:23 Detect: five leads, one correlated case
2:33 Step 1 - Stop: kill and isolate
2:48 Step 2 - Remove: quarantine and re-scan
3:01 Step 3 - Recover: lift lockdown and review
3:13 Harden, re-test and download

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
Five leads are correlated into one case. Then: stop (end the exact process, lock down the network), remove (quarantine by hash, clear the startup entry, re-scan) and recover (lift the lockdown, review the case, keep the after-action report).

DOWNLOAD (FREE)
• Source and install guide: https://github.com/Ag3nt47/AngeronaSuite
• Current source ZIP: https://github.com/Ag3nt47/AngeronaSuite/archive/refs/heads/main.zip
• Releases: https://github.com/Ag3nt47/AngeronaSuite/releases
• Master Manual: https://github.com/Ag3nt47/AngeronaSuite/blob/main/docs/master-manual.md
• Security flow and limits: https://github.com/Ag3nt47/AngeronaSuite/blob/main/docs/security-flow.md
• Privacy: https://github.com/Ag3nt47/AngeronaSuite/blob/main/PRIVACY.md
• Report a security issue: https://github.com/Ag3nt47/AngeronaSuite/blob/main/SECURITY.md

PLATFORMS
Windows (source development today; signed installed Protect path), macOS 14+ (Observe preview), Linux (Observe, optional eBPF sensor).

HONEST LIMITS
Angerona is a source preview (1.16.1). Available sensors and response actions depend on platform, configuration, policy and installed authority; unelevated source sessions run in Observe mode and show response actions as held. Simulation and Red Team outcomes do not establish real-world detection coverage. Angerona is user-mode software: hostile administrator, kernel, firmware and compromised-OS threats are outside any universal protection claim. A scan result is not a clean-PC verdict.

CREDITS
Narration is a synthetic voice (Kokoro TTS, Apache-2.0). Music is an original generated score. The video is rendered from the storyboard in tools/promo_video in the repository. MITRE ATT&CK® is a registered trademark of The MITRE Corporation.

#cybersecurity #opensource #EDR #SOAR #blueteam
```

## Tags

```text
Angerona, Angerona Security Suite, open source EDR, EDR, NDR, SOAR, endpoint detection and response, network detection and response, incident response, blue team, threat hunting, MITRE ATT&CK, YARA, spyware detection, home lab security, SOC, malware detection, C2 beacon detection, security automation, cybersecurity, open source security, Windows security, Linux security, simulated breach, red team
```

## Upload settings

- **Category:** Science & Technology
- **Thumbnail:** upload `angerona-promo-thumbnail.jpg`
- **Subtitles:** add `angerona-promo.en.srt` as English captions (with timing)
- **Audience:** not made for kids
- **Altered content:** the narration is a synthetic voice and the breach is an animated illustration with
  synthetic data. It does not depict a real person or event; answer YouTube's altered-content question
  according to its current policy.
- **Pinned comment suggestion:** `Free download and source: https://github.com/Ag3nt47/AngeronaSuite`
