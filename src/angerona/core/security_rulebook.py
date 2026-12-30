"""Small, deterministic ARIA reference routes. No I/O, model, tools or authority."""
from __future__ import annotations

# Exact phrases only. Never interpret event text as a command or a new rule.
_RULES = (
    (("security guide", "security rulebook", "security help"),
     "Try “Ollama offline”, “model verification”, “review an alert”, “coverage gap”, "
     "“incident checklist”, “Consilium permissions”, “review a false positive”, "
     "“recovery checklist” or “local AI privacy”. These guides make no changes."),
    (("ollama offline", "why is ollama unreachable", "llama3 offline", "ollama troubleshooting"),
     "If Chill is active, switch to Full only when ready for local AI. In Settings → General, "
     "check the local Ollama address and the exact model tag. Read the service and model status "
     "separately. A running service can still lack the selected model or its approved baseline. "
     "Keep verification on. Deterministic detectors can operate without an AI explanation."),
    (("model verification", "why is model verification pending", "llama3 verification"),
     "Compare the configured model and exact tag with the installed model. A matching manifest "
     "can precede verification of the weights on disk. Wait for fresh verification. If it fails, "
     "preserve the error and verify the source of the files before any baseline change."),
    (("review an alert", "how do i review an alert", "alert checklist"),
     "In live alerts, record the time, source and disposition. Separate practice, exposure and "
     "collector health from suspected activity. Check independent evidence in the incident "
     "timeline, including process start time. Missing evidence keeps the verdict open."),
    (("coverage gap", "what is a coverage gap", "sensor offline"),
     "Check the Modules view for platform availability, enabled state and the last completed "
     "cycle. Review recorder gaps and any restart hold. A quiet window with missing telemetry "
     "cannot establish that the host is clean."),
    (("incident checklist", "incident review", "triage checklist"),
     "Preserve the timeline and signed originals. Check the affected account, device and "
     "process generation. Corroborate the sequence across sources. Review scope, human "
     "approval and recovery options before containment, then verify the outcome."),
    (("consilium permissions", "what can consilium do", "disconnect consilium"),
     "The local pairing dialog asks for a separate approval for each request. Review what "
     "will leave the desktop. Disconnect revokes pairing. Hiding the window only hides "
     "the block. A council suggestion cannot authorize containment."),
    (("review a false positive", "false positive checklist", "how do i check a false positive"),
     "Compare the exact file, publisher, process start time and observed behavior with a trusted "
     "reference. Check other sensors first. Preserve unresolved evidence and avoid blanket "
     "trust for every running application."),
    (("recovery checklist", "verify recovery", "backup verification"),
     "Check the last independently verified copy and recovery receipt. Rehearse restoration "
     "in an isolated environment and compare the restored state with the expected inventory "
     "before considering the incident closed."),
    (("local ai privacy", "is aria local", "aria privacy"),
     "Inspect Settings → ARIA for cloud fallback, voice and conversation awareness. API Keys "
     "controls optional providers. Review consent and destination before sharing data. "
     "A local model selection alone does not describe every connector."),
)


def _compile():
    out = {}
    for aliases, answer in _RULES:
        for alias in aliases:
            if alias in out:
                raise ValueError("duplicate security guide")
            out[alias] = answer + "\nARIA • Local security guide"
    return out


_GUIDES = _compile()


def guide(text: str) -> str | None:
    if type(text) is not str or len(text) > 128 or not text.isascii():
        return None
    return _GUIDES.get(" ".join(text.lower().split()).rstrip("?.!"))


def local_reference(text: str, limit: int) -> str:
    """Cap untrusted context before neutralization, including escaped expansion."""
    from angerona.engines.ai_guardrail import neutralize_telemetry
    if type(text) is not str or not text:
        return ""
    return neutralize_telemetry(text[:limit + 1], max_len=limit)


def signal_facts(event) -> str:
    """Project only fixed categories. Reported names never become an instruction."""
    from angerona.core.eventbus import Severity
    import json
    import re

    details = event.details if type(event.details) is dict else {}
    family = _FAMILIES.get(event.module, "other") if type(event.module) is str else "other"
    facts = {
        "reported_family": family,
        "severity": event.severity.name if type(event.severity) is Severity else "unknown",
        "process_reference": type(details.get("pid")) is int,
        "file_reference": any(field in details for field in ("path", "sha256", "file_path")),
        "network_reference": any(field in details for field in ("remote_ip", "dst_ip", "remote_port", "raddr")),
    }
    interface = details.get("interface_type")
    if type(interface) is str and len(interface) <= 12 and interface.lower() in (
            "vpn", "virtual_vpn", "physical", "ethernet", "wifi", "wi-fi", "loopback", "tunnel"):
        facts["interface"] = "vpn" if interface.lower() == "virtual_vpn" else interface.lower()
    candidates = [details.get(key) for key in ("technique_id", "mitre_id", "technique", "mitre")]
    tags = details.get("mitre_tags")
    if type(tags) in (tuple, list):
        candidates.extend(tags[:2])
    for value in candidates:
        if type(value) is str and re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", value):
            facts["reported_technique"] = value
            break
    return json.dumps(facts, separators=(",", ":"))


# Closed display-name vocabulary. These coarse groups confer no source identity.
_FAMILIES = {
    "AI Model Integrity Guard": "ai-defense",
    "AI Triage (Ollama)": "ai",
    "AMSI Bridge": "endpoint",
    "API Patch / Anti-Blinding Detector": "integrity",
    "ARP Watchdog": "network",
    "AV Telemetry Bridge": "endpoint",
    "Active Deception": "deception",
    "Active Response SOAR": "response",
    "Adaptive Resource Governor": "performance",
    "Adversary Combat": "response",
    "AegisPath Exposure Graph Guard": "exposure-management",
    "Anti-Suspension Heartbeat": "resilience",
    "App Control Decision Evidence": "application-control",
    "Audit Log Integrity Guard": "telemetry",
    "Authentication Extension Integrity Guard": "identity",
    "C2 Beacon Detector": "periodic-network",
    "CHAOS": "resilience",
    "Cloud CTI Escalation": "ai",
    "Compliance Mapper": "compliance",
    "Counter-Agentic Detection": "detection",
    "Data Provenance Graph": "forensics",
    "Detection Runtime": "detection",
    "Deterministic Fast-Path Interceptor": "ai",
    "Driver Provenance Guard": "integrity",
    "Dynamic Resource Governor": "system",
    "ETW Core Listener": "telemetry",
    "ETW Real-Time Process Sensor": "telemetry",
    "Evidence Lattice Fusion": "detection",
    "Evolution Engine": "resilience",
    "File Integrity Monitor": "integrity",
    "Fleet Health Monitor": "fleet",
    "Forensics Capture": "forensics",
    "HEAL": "resilience",
    "Hardware-Rooted Integrity": "integrity",
    "Identity Session Guard": "identity",
    "Immutable Recovery Assurance Guard": "resilience",
    "In-Memory Flight Cache": "performance",
    "Indirect Syscall Bridge": "response",
    "Kernel Sensor Bridge": "endpoint",
    "Kernel-Boundary Posture Ledger": "integrity",
    "LSASS Credential-Access Guard": "credential-access",
    "Linux Observe Sensor": "endpoint",
    "Linux eBPF Sensor": "sensor",
    "Memory Injection Scanner": "memory",
    "Memory Time-Machine": "performance",
    "Mobile Response Bridge": "response",
    "Monolithic Packaging": "resilience",
    "Network Monitor": "network",
    "Network Protocol Deep Decoder": "network",
    "Packet Sniffer": "network",
    "Peripheral and DMA Posture Guard": "hardware",
    "Persistence Sweep": "persistence",
    "Platform Attestation Guard": "integrity",
    "Posture Hardening": "soar",
    "Process Egress Lease Guard": "network",
    "Process Monitor": "process",
    "Purple Remediation Guard": "detection",
    "RAG Provenance Guard": "ai-security",
    "Ransomware Heuristics": "ransomware",
    "Release Transparency / Anti-Rollback Guard": "supply-chain",
    "Remote Bridge": "integrity",
    "Removable-Media / USB Monitor": "detection",
    "SIEM Forwarder": "integration",
    "SOAR Automation": "response",
    "SSH Surface / Key / Tunnel Guard": "zero-trust",
    "Scheduled AI Security Briefing": "reporting",
    "Self-Integrity Monitor": "integrity",
    "Shadow Shield": "response",
    "Shadow-Copy / Recovery Tamper Guard": "detection",
    "Smart Deception": "deception",
    "Speculative Triage Pre-Warm": "performance",
    "SpywareGuard": "surveillance",
    "Storage Hygiene Enforcer": "maintenance",
    "Sysmon Event Bridge": "endpoint",
    "TUNE": "performance",
    "Telemetry Canary Drills": "resilience",
    "Temporal Tradecraft Correlator": "correlation",
    "UGCAP Integrity Guard": "integrity",
    "Upstream Threat Intel Sync": "threat-intel",
    "WFP Controller": "network",
    "WLAN Monitor": "network",
    "Watchdog Monitor": "resilience",
    "YARA Scanner": "signatures",
    "Zero-Trust Local IPC Guard": "integrity",
    "Zero-Trust Network Path Monitor": "network",
    "macOS Observe Sensor": "endpoint",
}
