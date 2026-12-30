"""Comprehensive, platform-aware Angerona end-user setup program.

The wizard exposes every supported end-user configuration area in one bounded
flow. Ordinary values are staged until Finish, credentials are written only to
the operating-system protected store, and network/cloud features remain opt-in.
The data model and validators are usable without Qt for cross-platform tests.
"""
from __future__ import annotations

import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from angerona.core.config import (
    SCANNER_REPORT_COUNT_MAX,
    SCANNER_REPORT_COUNT_UNLIMITED,
    SELFTEST_TIMEOUTS,
    SPYWARE_SCAN_AUTO_SCOPES,
    scanner_report_count,
)
from angerona.gui.theme import available_themes, theme_swatch


CONFIG_KINDS = frozenset({
    "check", "text", "multiline", "secret_config", "combo", "mic", "spin", "double",
})
SECRET_KINDS = frozenset({"password_env", "provider_secret"})
ARIA_CLOUD_NOTICE = (
    "Off by default. Your cloud provider receives your redacted question, posture label and score. "
    "ARIA may also send one redacted excerpt from the bundled Defense Memory "
    "(up to 1,200 characters). Operator runbooks and conversation history stay local."
)
_THEME_LABELS = dict(available_themes())


@dataclass(frozen=True)
class Field:
    kind: str
    key: str
    label: str
    placeholder: str = ""
    options: tuple = ()
    note: str = ""
    minimum: float = 0
    maximum: float = 65535
    platforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class Step:
    title: str
    intro: str
    fields: tuple[Field, ...] = ()


SETUP_PROFILES: dict[str, dict[str, object]] = {
    "Recommended local protection": {
        "eco_mode": True,
        "aria_enabled": False,
        "perf_governor_enabled": False,
        "aria_voice_enabled": False,
        "aria_conversation_awareness": False,
        "aria_always_listen": False,
        "aria_hand_controls": False,
        "process_baseline_enabled": True,
        "require_signed_aar": True,
        "entropy_pool_enabled": False,
        "aria_cloud_fallback": False,
        "alert_analysis_cloud_fallback": False,
        "aria_voice_cloud_tts": False,
        "aria_research_egress": False,
        "aria_push_enabled": False,
        "aria_inbox_enabled": False,
        "teams_bot_enabled": False,
        "mobile_enabled": False,
        "mcp_enabled": False,
        "jarvis_control_enabled": False,
        "fleet_service_enabled": False,
        "spyware_network_enabled": False,
        "spyware_beacon_enabled": False,
        "github_daily_check_enabled": False,
        "github_auto_update_enabled": False,
        "github_auto_install_enabled": False,
        "github_tools_daily_update_enabled": False,
        "recorder_witness_enabled": False,
    },
    "Maximum local coverage": {
        "eco_mode": False,
        "aria_enabled": False,
        "perf_governor_enabled": False,
        "aria_voice_enabled": False,
        "aria_conversation_awareness": False,
        "aria_always_listen": False,
        "aria_hand_controls": False,
        "process_baseline_enabled": True,
        "require_signed_aar": True,
        "entropy_pool_enabled": True,
        "aria_cloud_fallback": False,
        "alert_analysis_cloud_fallback": False,
        "aria_voice_cloud_tts": False,
        "aria_research_egress": False,
        "aria_push_enabled": False,
        "aria_inbox_enabled": False,
        "teams_bot_enabled": False,
        "mobile_enabled": False,
        "mcp_enabled": False,
        "jarvis_control_enabled": False,
        "fleet_service_enabled": False,
        "spyware_network_enabled": False,
        "spyware_beacon_enabled": False,
        "github_daily_check_enabled": False,
        "github_auto_update_enabled": False,
        "github_auto_install_enabled": False,
        "github_tools_daily_update_enabled": False,
        "recorder_witness_enabled": False,
    },
    "Low-resource local": {
        "eco_mode": True,
        "aria_enabled": False,
        "perf_governor_enabled": False,
        "aria_voice_enabled": False,
        "aria_conversation_awareness": False,
        "aria_always_listen": False,
        "aria_hand_controls": False,
        "process_baseline_enabled": False,
        "require_signed_aar": True,
        "entropy_pool_enabled": False,
        "aria_cloud_fallback": False,
        "alert_analysis_cloud_fallback": False,
        "aria_voice_cloud_tts": False,
        "aria_research_egress": False,
        "aria_push_enabled": False,
        "aria_inbox_enabled": False,
        "teams_bot_enabled": False,
        "mobile_enabled": False,
        "mcp_enabled": False,
        "jarvis_control_enabled": False,
        "fleet_service_enabled": False,
        "spyware_network_enabled": False,
        "spyware_beacon_enabled": False,
        "github_daily_check_enabled": False,
        "github_auto_update_enabled": False,
        "github_auto_install_enabled": False,
        "github_tools_daily_update_enabled": False,
        "recorder_witness_enabled": False,
    },
}


STEPS: tuple[Step, ...] = (
    Step(
        "Welcome to Angerona Full Setup",
        "Bring local alerts, investigation and policy-governed response into one workbench. "
        "Start with a profile, review its privacy and storage choices, then save with Finish. "
        "You can return to Help & Info for the evidence, limitations and code behind each feature.\n\n"
        "Source runs use an ordinary user in Observe mode. Angerona runs in user mode "
        "(Ring 3), ships no production kernel driver, and cannot guarantee visibility or "
        "resist an administrator or kernel compromise. Response requires the appropriate "
        "permissions, verified evidence and policy; an alert or AI answer grants no authority.\n\n"
        "Automatic source-startup recovery and its public GitHub downloads are on by default; "
        "change them under Updates and storage or Settings > General. Recovery preserves edits "
        "and uploads no host files. Optional cloud analysis and messaging stay off until enabled. "
        "Storage warnings offer Block, confirmed Delete, or Change settings. Confirmed installation "
        "and service actions take effect immediately; other choices are saved with Finish.",
        (
            Field("profile", "_profile", "Starting profile", options=tuple(SETUP_PROFILES)),
            Field("action", "apply_profile", "Apply selected profile"),
            Field("action", "run_preflight", "Run local setup preflight"),
        ),
    ),
    Step(
        "Appearance and accessibility",
        "Choose the dashboard presentation and motion level.",
        (
            Field("combo", "theme", "Theme", options=tuple(_THEME_LABELS)),
            Field(
                "combo", "dashboard_mode", "Startup dashboard",
                options=("classic", "flow"),
                note="Flow opens the Local SOC workspace; Classic remains available.",
            ),
            Field(
                "combo", "dashboard_display", "Dashboard display",
                options=("standard", "orbital"),
                note="Standard shows the monitoring panels; Orbital arranges sensors "
                     "around the live system core. Applies to the Classic dashboard.",
            ),
            Field("text", "accent", "Accent colour", "#1f9cff"),
            Field("combo", "ui_scale_mode", "UI scaling", options=("auto", "fixed")),
            Field("double", "ui_scale_fixed", "Fixed UI scale", minimum=0.75, maximum=1.50),
            Field("check", "ui_motion_enabled", "Enable interface motion and panel reveals"),
            Field("check", "ui_compact_header",
                  "Compact header: group tools into hover-opening tree menus"),
            Field(
                "check", "adaptive_scan_pacing_enabled", "Adaptive background scan pacing",
                note="On by default. Slow routine scans when the dashboard or CPU is busy; "
                     "urgent alerts and responses keep their normal priority.",
            ),
            Field("check", "auto_scan_on_alert", "Auto-scan after verified local alerts",
                  note="Off by default. Scan Center reviews local listeners and network posture "
                       "after active High or Critical alerts, at most once every five minutes. "
                       "It sends no probes and makes no changes."),
            Field("check", "holographic_orb_enabled", "Enable the minimized holographic globe"),
            Field("action", "reset_orb", "Reset globe position to the active-screen corner"),
        ),
    ),
    Step(
        "Local AI and ARIA",
        "Configure the local Ollama service. ARIA is optional and remains off until "
        "you enable it here or later in Settings > ARIA.",
        (
            Field("check", "aria_enabled", "Enable the ARIA local security assistant"),
            Field("combo", "aria_persona", "Presentation profile",
                  options=("aria", "friday", "ultron"),
                  note="Tone only. Friday and Ultron never change tools, permissions, or confirmation gates."),
            Field("text", "ollama_host", "Ollama address", "http://127.0.0.1:11434"),
            Field("text", "ollama_model", "Local model", "llama3"),
            Field("text", "ollama_keep_alive", "Model keep-alive", "30m"),
            Field("text", "ai_provider_order", "AI priority", "anthropic,gemini,groq,openai,openrouter,ollama",
                  note="Comma-separated. Ollama remains available without a cloud key."),
            Field("action", "check_ollama", "Check local Ollama availability"),
        ),
    ),
    Step(
        "Optional Analysis Lab",
        "QEMU lets Analysis Lab inspect a copy of source in an isolated virtual "
        "machine using fixed Python security and secret checks. It is optional: "
        "monitoring, autonomous defense, and Ollama work without it. It needs an "
        "extra download, disk space, and RAM, and runs "
        "only when you start the Lab. The Lab currently supports Windows; skip "
        "on macOS or Linux. Installation alone does not establish Lab readiness.",
        (
            Field("action", "setup_analysis_lab", "Set up Analysis Lab", platforms=("win32",),
                  note="Skip is the default. Download and administrator prompts require your setup action."),
        ),
    ),
    Step(
        "Optional AI provider credentials",
        "Leave fields blank to keep existing protected credentials. Cloud providers "
        "are never contacted unless a separate cloud fallback is enabled.",
        (
            Field("provider_secret", "anthropic", "Anthropic API key"),
            Field("provider_secret", "gemini", "Gemini API key or rotation pool"),
            Field("provider_secret", "groq", "Groq API key"),
            Field("provider_secret", "openai", "OpenAI API key"),
            Field("provider_secret", "openrouter", "OpenRouter API key"),
        ),
    ),
    Step(
        "Voice and microphone",
        "Configure optional local speech and the microphone used for voice control. "
        "The microphone remains closed while voice is off.",
        (
            Field("check", "aria_voice_enabled", "Enable local spoken replies"),
            Field("mic", "aria_mic_device", "Microphone"),
            Field("check", "aria_voice_cloud_tts", "Allow cloud text-to-speech",
                  note="Opt-in network egress; local speech remains available without it."),
        ),
    ),
    Step(
        "ARIA conversation and hand controls",
        "These local sensors and hands-free modes are separate opt-ins and are all "
        "off by default. Camera frames and room context stay transient and local.",
        (
            Field(
                "check", "aria_conversation_awareness",
                "Enable transient conversational awareness and no-wake follow-ups",
                note=(
                    "Keeps a redacted rolling discussion window in memory only; it is "
                    "discarded when ARIA stops and is never written as a room transcript."
                ),
            ),
            Field(
                "check", "aria_always_listen",
                "Accept every multi-word utterance without saying ARIA",
                note=(
                    "High-privacy opt-in. Requires voice and conversational awareness. "
                    "Wake-word mode remains the safer default."
                ),
            ),
            Field(
                "spin", "aria_follow_up_seconds", "Follow-up window (seconds)",
                minimum=0, maximum=60,
            ),
            Field(
                "check", "aria_hand_controls",
                "Enable local camera hand-gesture navigation",
                note=(
                    "Open palm focuses ARIA; swipes change evidence tabs; victory opens "
                    "Help; fist interrupts speech and cancels a staged ARIA action. "
                    "Gestures never confirm a write."
                ),
            ),
            Field("spin", "aria_camera_index", "Camera index", minimum=0, maximum=16),
        ),
    ),
    Step(
        "Privacy and research",
        "Every switch on this page can create outbound traffic and is off by default.",
        (
            Field("check", "aria_cloud_fallback", "Allow ARIA to use cloud AI when local AI is unavailable",
                  note=ARIA_CLOUD_NOTICE),
            Field("check", "alert_analysis_cloud_fallback", "Allow separately sanitized alert evidence to use cloud AI"),
            Field("check", "aria_research_egress", "Allow background threat-research web requests"),
        ),
    ),
    Step(
        "Critical-alert destination",
        "Optional outbound notification channel. The destination is stored as a credential.",
        (
            Field("check", "aria_push_enabled", "Send critical-alert briefings"),
            Field("combo", "aria_push_kind", "Destination type", options=("slack", "teams", "ntfy", "webhook")),
            Field("secret_config", "aria_push_url", "Destination URL", "Leave blank to keep the configured URL"),
        ),
    ),
    Step(
        "Mailbox phishing triage",
        "Optional read-only IMAP polling. The mailbox password stays in the OS credential store.",
        (
            Field("check", "aria_inbox_enabled", "Enable mailbox phishing triage"),
            Field("text", "aria_imap_host", "IMAP host", "imap.example.com"),
            Field("text", "aria_imap_user", "Mailbox account", "security@example.com"),
            Field("spin", "aria_inbox_interval_min", "Polling interval (minutes)", minimum=1, maximum=1440),
            Field("password_env", "ARIA_IMAP_PASS", "Mailbox password"),
        ),
    ),
    Step(
        "Microsoft Teams bot",
        "Optional two-way ARIA connector. An immutable user allowlist is required.",
        (
            Field("check", "teams_bot_enabled", "Enable the Teams bot"),
            Field("text", "teams_app_id", "Azure application ID"),
            Field("password_env", "ANGERONA_TEAMS_APP_PASSWORD", "Application secret"),
            Field("text", "teams_allowed_users", "Allowed immutable AAD object IDs"),
            Field("spin", "teams_bot_port", "Loopback port", minimum=1024, maximum=65535),
        ),
    ),
    Step(
        "Signal mobile bridge",
        "Optional Signal-based operator chat and response channel. Enabling it "
        "requires exact executable identity pins so an unapproved signal-cli "
        "binary cannot inherit response authority.",
        (
            Field("check", "mobile_enabled", "Enable the Signal mobile bridge"),
            Field("text", "mobile_signal_cli", "signal-cli executable path"),
            Field(
                "text",
                "mobile_signal_cli_sha256",
                "Exact signal-cli SHA-256",
                "64 hexadecimal characters",
                note=(
                    "Pin the digest of the approved executable. Leave blank while "
                    "the bridge is disabled."
                ),
                maximum=64,
            ),
            Field(
                "text",
                "mobile_signal_cli_publisher",
                "Exact Authenticode publisher subject",
                "CN=Approved Publisher",
                note=(
                    "Pin the complete signer certificate Subject exactly as audited. "
                    "Leave blank while the bridge is disabled."
                ),
                maximum=512,
            ),
            Field("text", "mobile_host_number", "This device's registered Signal number"),
            Field("text", "mobile_dest_number", "Approved operator Signal number"),
            Field("password_env", "ANGERONA_MOBILE_PIN", "Response PIN (6–12 digits)",
                  note="Stored in the operating-system credential store. Setup cannot rearm commands. "
                       "After saving the connection, use Settings > Mobile Integration > Save PIN and rearm remote commands."),
        ),
    ),
    Step(
        "Defensive data integrations",
        "Optional SIEM, authenticated Remote Bridge, and pinned IOC feed settings. "
        "All egress/listeners remain off until you provide an explicit destination or mode.",
        (
            Field("text", "siem_host", "SIEM destination host"),
            Field("spin", "siem_port", "SIEM destination port", minimum=1, maximum=65535),
            Field("combo", "siem_protocol", "SIEM transport", options=("tls", "tcp", "udp")),
            Field(
                "combo", "siem_min_severity", "Minimum SIEM severity",
                options=("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
            ),
            Field("check", "siem_allow_plaintext", "Explicitly allow plaintext TCP/UDP"),
            Field("text", "siem_ca_file", "Custom SIEM CA file"),
            Field("check", "siem_include_raw", "Include raw alert text in SIEM output"),
            Field("combo", "remote_bridge_mode", "Remote Bridge mode", options=("", "SENDER", "RECEIVER")),
            Field("text", "remote_bridge_peer", "Remote Bridge sender peer", "host:port"),
            Field("text", "remote_bridge_bind", "Remote Bridge receiver bind", "127.0.0.1"),
            Field("spin", "remote_bridge_port", "Remote Bridge receiver port", minimum=1, maximum=65535),
            Field("text", "remote_bridge_node_id", "Privacy-safe node label"),
            Field(
                "check", "remote_bridge_allow_nonloopback",
                "Explicitly allow a non-loopback receiver bind",
            ),
            Field(
                "password_env", "ANGERONA_BRIDGE_KEY", "Remote Bridge shared key",
                note="64+ hexadecimal characters stored in the protected credential store.",
            ),
            Field("text", "ioc_feed_url", "Public HTTPS IOC feed URL"),
            Field("text", "ioc_feed_sha256", "Exact IOC feed SHA-256 pin"),
        ),
    ),
    Step(
        "Local integrations",
        "These services bind to loopback only. Keep them disabled unless a local integration needs them.",
        (
            Field("check", "mcp_enabled", "Enable the read-only local MCP service"),
            Field("spin", "mcp_port", "MCP loopback port", minimum=1024, maximum=65535),
            Field(
                "check",
                "jarvis_control_enabled",
                "Enable authenticated local JARVIS defensive controls",
            ),
            Field(
                "password_env",
                "ANGERONA_JARVIS_CONTROL_TOKEN",
                "JARVIS control token",
                "Leave blank to keep the protected token",
                note=(
                    "At least 32 bytes. Stored only in the operating-system "
                    "credential store and never accepted from the launch environment."
                ),
            ),
            Field(
                "action",
                "regenerate_jarvis_token",
                "Generate a new protected JARVIS token",
                note="The generated token is masked and is saved only when setup finishes.",
            ),
            Field(
                "spin",
                "jarvis_control_port",
                "JARVIS loopback port",
                minimum=1024,
                maximum=65535,
            ),
            Field("check", "fleet_service_enabled", "Enable the authenticated local fleet service"),
            Field("spin", "fleet_service_port", "Fleet loopback port", minimum=1024, maximum=65535),
            Field("text", "fleet_tenant_id", "Fleet tenant identifier", "local"),
        ),
    ),
    Step(
        "Platform sensors and resilience",
        "Only capabilities supported by this operating system can be enabled.",
        (
            Field("check", "blackbox_enabled", "Run the Windows Black Box sidecar", platforms=("win32",)),
            Field("check", "identity_session_collection_enabled", "Read Windows session Security events",
                  platforms=("win32",), note="Opt-in Identity Session Guard input after restart. "
                  "Bounded read-only events; no credential values. Missing access or continuity is a coverage gap."),
            Field("check", "browser_extension_inventory_enabled", "Inventory current-user Chromium extension manifests",
                  platforms=("win32",), note="Opt-in manifest IDs, versions and permissions only. "
                  "No cookies, history, credentials or page contents are read. Requires Identity Session Guard."),
            Field(
                "check", "live_debug_enabled", "Share a local read-only Live AI Review stream",
                platforms=("win32",),
                note="Off by default. Shares bounded, redacted alerts and diagnostic views "
                     "through a local Windows pipe. Readers cannot issue commands. "
                     "Restart Angerona after changing this setting.",
            ),
            Field("check", "ebpf_enabled", "Enable the optional privileged Linux BCC/eBPF sensor", platforms=("linux",),
                  note="Do not run the desktop GUI as root; deploy the sensor separately."),
            Field("check", "process_baseline_enabled", "Learn normal signed processes for operator-reviewed trust suggestions"),
            Field("check", "require_signed_aar", "Require authenticated After-Action Reports"),
            Field("combo", "selftest_timeout_seconds", "Self-Test time allowed per module (seconds)",
                  options=SELFTEST_TIMEOUTS, note="Per-module automatic recovery can be reviewed in Settings after setup."),
            Field(
                "check",
                "deception_user_folders",
                "Place inert deception markers in personal folders",
                note=(
                    "Advanced opt-in. Off keeps Angerona-created decoys under the configured "
                    "data directory; existing files are never overwritten."
                ),
            ),
            Field("action", "reset_modules", "Restore supported module defaults"),
        ),
    ),
    Step(
        "Adversary Combat",
        "Choose the standing autonomous response policy. Maximum mode can terminate "
        "processes and isolate the host without per-incident prompts; reversible "
        "changes retain action receipts for operator undo.",
        (
            Field("check", "adversary_combat_enabled", "Arm autonomous adversary response"),
            Field(
                "combo", "adversary_combat_mode", "Response mode",
                options=("contain", "aggressive", "maximum"),
            ),
            Field(
                "combo", "adversary_combat_min_severity", "Minimum detector severity",
                options=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
            ),
            Field("check", "adversary_combat_block_network", "Block exact network targets"),
            Field("check", "adversary_combat_quarantine_files", "Quarantine exact file targets"),
            Field(
                "combo", "adversary_combat_process_action", "Process response",
                options=("suspend", "terminate"),
            ),
            Field("check", "adversary_combat_isolate_host", "Allow full host isolation in Maximum mode"),
            Field("check", "adversary_combat_activate_honeypots", "Activate Smart Deception honeypots"),
            Field(
                "spin", "adversary_combat_isolation_threshold",
                "Active events before host isolation", minimum=1, maximum=100,
            ),
        ),
    ),
    Step(
        "SpywareGuard surveillanceware defense",
        "Local spyware evidence requests containment on the first detection rule by "
        "default; Adversary Combat independently enforces its standing response policy. "
        "Research downloads, memory inspection and the Hail Mary beacon are separate "
        "opt-ins. Research reports remain advisory until their indicators are reviewed.",
        (
            Field("check", "spyware_auto_contain", "Request containment on a single local detection rule",
                  note="On by default. Exact-target responses and local-host isolation remain subject "
                       "to Adversary Combat policy; a detection is not proof of spyware attribution."),
            Field("check", "spyware_network_enabled", "Allow HTTPS spyware research and news downloads",
                  note="Off by default. Downloads use public HTTPS sources with bounded fetches."),
            Field("check", "spyware_memory_enabled", "Enable optional process memory inspection",
                  note="Off by default. Permission and platform limits appear in source coverage."),
            Field("check", "spyware_scan_native_enabled", "Include native SpywareGuard in dedicated Spyware Scan"),
            Field("check", "spyware_scan_zero_breach_enabled", "Include the pinned Zero-Breach toolkit in Spyware Scan"),
            Field("check", "spyware_scan_auto_enabled", "Run Spyware Scan automatically once a day",
                  note="On by default. Automatic scans run at normal priority and post results in Notifications."),
            Field("combo", "spyware_scan_auto_scope", "Automatic scan scope",
                  options=SPYWARE_SCAN_AUTO_SCOPES,
                  note="Full checks supported sources across the PC. Browser checks browser evidence. "
                       "Quick runs a smaller set of system checks."),
            Field("check", "spyware_scan_verify_admin", "Verify actual runtime privilege coverage before scanning",
                  note="Verification reports available permissions; it does not elevate or grant response authority."),
            Field("combo", "spyware_scan_priority", "Dedicated scan priority", options=("above-normal", "high")),
            Field("spin", "spyware_scan_timeout_seconds", "Spyware Scan default budget (seconds)", minimum=30, maximum=14400,
                  note="Defaults to one hour. The next-run budget can be changed without saving these preferences."),
            Field("spin", "spyware_scan_cpu_percent", "Toolkit CPU ceiling (%)", minimum=10, maximum=90),
            Field("spin", "spyware_scan_memory_mib", "Toolkit memory ceiling (MiB)", minimum=128, maximum=2048),
            Field("spin", "spyware_scan_background_percent", "Routine background pace during scan (%)", minimum=5, maximum=50),
            Field("text", "spyware_research_urls", "Saved research URLs", "https://example.org/report",
                  note="Comma-separated HTTPS URLs; maximum 32 entries of 2048 characters each. "
                       "Use the SpywareGuard window to ingest and review reports; saving URLs grants no response authority."),
            Field("check", "spyware_beacon_enabled", "Enable the Hail Mary emergency beacon",
                  note="Off by default. Requires an authorized destination below; delivery is best effort "
                       "and can fail after network isolation, power loss or compromise."),
            Field("check", "spyware_beacon_channel", "Use the configured critical-alert destination",
                  note="Selected by default, but sends nothing until the beacon and Critical-alert destination "
                       "are both enabled with a protected destination URL."),
            Field("check", "spyware_beacon_signal", "Use the configured authorized Signal destination",
                  note="Off by default. Requires the enabled Signal mobile bridge, exact executable pins "
                       "and approved phone numbers configured earlier."),
        ),
    ),
    Step(
        "UGCAP integrity vault and enclave mesh",
        "Optional startup integrity enforcement is disabled by default. The current "
        "hardware backend requires Windows TPM, the optional ugcap dependencies, and "
        "an attached secondary volume. Enable and restart before ordinary module imports; "
        "then explicitly provision the TPM key and initialize a known-clean baseline in "
        "the UGCAP tab. Setup never creates a key, accepts changed code or stores a passcode.",
        (
            Field("check", "ugcap_enabled", "Enable strict UGCAP integrity enforcement after restart",
                  platforms=("win32",),
                  note="Install the ugcap extra first. Until the baseline is verified, ordinary managed "
                       "modules remain paused; UGCAP and Adversary Combat control paths remain available."),
            Field("spin", "ugcap_cadence_hours", "Verification prompt interval (hours)",
                  minimum=1, maximum=8760,
                  note="Default 168 hours. Prompts for a new passcode and hardware challenge; no automatic decryption."),
            Field("text", "ugcap_vault_path", "Secondary-media vault FILE path", maximum=32768,
                  note="Absolute local file path on a different volume, outside the repository, with an existing "
                       "parent directory. Media and path custody are checked during each vault operation."),
            Field("text", "ugcap_key_name", "TPM key name", "Angerona.UGCAP.v1", maximum=120,
                  note="Default Angerona.UGCAP.v1. Provision explicitly in the UGCAP tab; no software-key fallback."),
            Field("check", "ugcap_lockdown", "Request local-host isolation when integrity divergence is detected",
                  note="On by default. Adversary Combat independently gates isolation. Managed workers pause "
                       "on integrity failure regardless of this optional isolation request."),
            Field("check", "ugcap_witness_enabled", "Require an independently administered UGCAP witness",
                  note="Off by default. Requires separate enrollment, private mTLS certificates and pinned "
                       "witness public identity. Unavailable or stale witness evidence holds the integrity gate. "
                       "Provision the host key in the UGCAP Witness page; setup never creates a signing identity."),
            Field("text", "ugcap_witness_endpoint", "Private HTTPS witness endpoint", maximum=512),
            Field("text", "ugcap_witness_certificate_sha256", "Witness TLS certificate SHA-256", maximum=64),
            Field("multiline", "ugcap_witness_authority_public_key", "Enrolled witness Ed25519 public key (PEM)", maximum=2048),
            Field("text", "ugcap_witness_installation_id", "Enrolled installation ID", maximum=32),
            Field("text", "ugcap_witness_client_id", "Enrolled host client ID", maximum=32),
            Field("text", "ugcap_witness_client_certificate_path", "Local mTLS client certificate file", maximum=1024),
            Field("text", "ugcap_witness_client_key_path", "Protected local mTLS private-key file", maximum=1024),
            Field("text", "ugcap_witness_ca_bundle_path", "Private witness CA certificate file", maximum=1024),
        ),
    ),
    Step(
        "Independent recorder integrity",
        "Optionally retain independently signed recorder receipts on a separately administered "
        "witness. This is off by default. Setup stages only public enrollment settings and "
        "local TLS file paths; it never generates a signing key, contacts the authority or "
        "requires witness availability for local protection.\n\n"
        "After the dashboard opens, go to Settings > System > Independent recorder integrity > "
        "Create or show this host's public enrollment key. Enroll that public key and the host "
        "IDs with the independent authority before enabling this option. An unavailable or full "
        "witness archive pauses witnessing while local protection continues.",
        (
            Field("check", "recorder_witness_enabled", "Enable independently witnessed recorder history"),
            Field("check", "recorder_witness_independent_host", "Confirm the witness is independently administered"),
            Field("text", "recorder_witness_endpoint", "Private HTTPS authority endpoint", maximum=512,
                  note="An enrolled remote machine with the /v1/authority endpoint; no loopback service."),
            Field("text", "recorder_witness_certificate_sha256", "Witness TLS certificate SHA-256", maximum=64),
            Field("multiline", "recorder_witness_authority_public_key", "Witness Ed25519 PUBLIC key (PEM)", maximum=2048),
            Field("text", "recorder_witness_installation_id", "Enrolled installation ID", maximum=32),
            Field("text", "recorder_witness_client_id", "Enrolled host client ID", maximum=32),
            Field("text", "recorder_witness_client_certificate_path", "Local mTLS certificate FILE path", maximum=4096),
            Field("text", "recorder_witness_client_key_path", "Protected local mTLS key FILE path", maximum=4096,
                  note="Enter a fixed local file path, never the key contents. The host request-signing "
                       "key stays in the OS protected credential store and is not setup input."),
            Field("text", "recorder_witness_ca_bundle_path", "Local witness CA certificate FILE path", maximum=4096),
            Field("spin", "recorder_witness_archive_mib", "Maximum recorder receipt archive (MiB)",
                  minimum=4, maximum=64,
                  note="Default 16 MiB. Full archives preserve history and pause witnessing; "
                       "setup does not discard existing records."),
        ),
    ),
    Step(
        "Performance and startup",
        "Choose the resource profile and sign-in behavior.",
        (
            Field("check", "autostart_enabled", "Start Angerona when I sign in"),
            Field("check", "eco_mode", "Start in network-first Chill Mode"),
            Field("check", "perf_governor_enabled", "Enable adaptive performance governance"),
            Field("check", "entropy_pool_enabled", "Use worker processes for entropy scanning"),
        ),
    ),
    Step(
        "Sensor coverage and local evidence",
        "Review what each input can observe before choosing response settings. "
        "A healthy application process does not prove every Windows collector is available. "
        "Module Self-Test and source coverage show missing permissions, collection loss and partial results.",
        (
            Field("info", "_setup_etw_coverage", "Windows process and image events",
                  placeholder="ETW Real-Time Process Sensor observes process starts when its privileged native session is available. "
                  "Sysmon supplies separately configured process, image-load, network and DNS events. "
                  "Polling fallback can miss short-lived activity and does not provide equivalent coverage.", platforms=("win32",)),
            Field("info", "_setup_amsi_coverage", "Script inspection",
                  placeholder="AMSI Bridge reviews already observed command/script text; it is not a pre-execution interception hook. "
                  "Direct in-process native scanning stays disabled by default for stability. Existing AV/provider availability is separate.",
                  platforms=("win32",)),
            Field("info", "_setup_network_coverage", "DNS and beacon observations",
                  placeholder="DNS lexical checks and process-bound connection timing identify review leads. "
                  "Collection gaps interrupt cadence evidence; encrypted DNS, missing events and short-lived sockets remain coverage limits. "
                  "A timing or entropy clue alone cannot authorize killing a process or network lockdown."),
            Field("info", "_setup_forensic_coverage", "Sensitive forensic evidence",
                  placeholder="Forensics Capture is off by default. It reads bounded process memory strings and sockets when enabled. "
                  "Review identity, permission, evidence protection and retention settings before opting in; this is not a complete memory dump.",
                  platforms=("win32",)),
            Field("info", "_setup_local_knowledge", "Local runbooks and ATT&CK context",
                  placeholder="Local retrieval provides cited runbook passages and reviewed Defense Memory. "
                  "ATT&CK declarations are separate from verified detection/response evidence. Retrieved text and AI explanations are data, "
                  "not permission to run commands or change trust."),
            Field("info", "_setup_privilege_boundary", "Administrator access warning",
                  placeholder="Setup does not grant administrator access. An explicit supported installed launch can request Windows consent. "
                  "Administrator access can change protected files and settings; a compromised Angerona process could make the same changes. "
                  "Source/development startup remains unelevated. Approval and actual available permissions must be verified separately.",
                  platforms=("win32",)),
        ),
    ),
    Step(
        "Community tools, rules and playbooks",
        "Prepare maintained tools, then review their exact source version, credits, license, self-check and sandbox results in GitHub Tools. "
        "Installing a repository does not activate its rules or authorize its code. "
        "Community rules and playbooks start off until deliberately reviewed and activated; existing saved choices are preserved.",
        (
            Field("check", "github_tools_enabled", "Enable maintained scanner integrations",
                  note="Zero-Breach checks are available in SpywareGuard and the GitHub Tools page. Suggested tools retain their own compatibility and review requirements."),
            Field("check", "github_tools_auto_prepare", "Prepare the pinned Zero-Breach scanner after startup",
                  note="On by default. Preparation runs after the dashboard opens; it does not start a host scan or activate community packages."),
            Field("check", "github_tools_allow_download", "Allow verified downloads for missing scanner files",
                  note="Uses the maintained version and digest. Source-review imports remain non-executable; download consent is separate from rule/playbook activation."),
            Field("check", "github_tools_daily_update_enabled", "Check maintained GitHub tools daily and test managed updates",
                  note="Off until enabled. Exact reviewed Zero-Breach releases may be prepared and metadata-tested. Data adapters request review; external platforms are never silently replaced."),
            Field("check", "community_rules_enabled", "Allow separately reviewed community detection rules",
                  note="Off by default. Runtime evaluation still requires a supported data-only rule, provenance, self-check and deliberate activation. "
                       "A rule match is a review lead and grants no response authority."),
            Field("check", "community_playbooks_enabled", "Allow separately reviewed community playbook packages",
                  note="Off by default. Only validated packages can reach the existing policy-gated runner. "
                       "Imported YAML, repository scripts and AI text cannot grant execution or response permission."),
            Field("spin", "github_tools_job_limit_mib", "Scanner working data per job (MiB)", minimum=64, maximum=1024),
            Field("spin", "github_tools_report_limit_mib", "Retained scanner reports (MiB)", minimum=8, maximum=256),
            Field("spin", "github_tools_report_count", "Retained scanner report slots",
                  minimum=0, maximum=SCANNER_REPORT_COUNT_MAX,
                  note="Unlimited is the default. Byte, free-space and inventory safeguards still apply."),
            Field("spin", "github_tools_timeout_seconds", "Standalone toolkit deadline (seconds)", minimum=30, maximum=900),
        ),
    ),
    Step(
        "Updates and storage",
        "Angerona can check canonical GitHub metadata daily while Angerona is open. "
        "This optional network check prompts before any isolated download and "
        "never silently replaces your code or settings. Source-startup recovery is separate: "
        "it is on by default and can download verified public source after startup fails, "
        "while preserving original edits. These downloads do not upload host evidence. "
        "Review storage limits and Block, confirmed Delete, or Change settings in System.",
        (
            Field("text", "github_repo", "Canonical GitHub update repository", "Ag3nt47/AngeronaSuite",
                  note="Updates use Ag3nt47/AngeronaSuite only; source main and signed releases are distinct."),
            Field("check", "github_daily_check_enabled", "Check GitHub for updates once a day (network)",
                  note="Off until enabled. Prompts before downloading an isolated source candidate; "
                       "user edits are preserved and conflicts block activation. Source preparation provides static checks; "
                       "activation remains held for separate application validation. Checks run while Angerona is open."),
            Field("check", "github_auto_update_enabled",
                  "Check GitHub every 30 minutes and download new versions in the background (network)",
                  note="Off until enabled. Downloads a newer canonical source revision into an isolated, verified "
                       "candidate without asking first. Local edits are preserved and the running installation "
                       "stays unchanged until you choose Update Now. Conflicts or dependency changes wait for review."),
            Field("check", "github_auto_install_enabled",
                  "Install downloaded updates and restart automatically",
                  note="Off until enabled; needs the option above. Applies a verified update through the normal STOP "
                       "and the external launch controller, waiting for running work. This trusts what the canonical "
                       "repository's main branch publishes. A failed attempt is retried after 30 minutes."),
            Field("check", "startup_recovery_enabled", "Automatically try verified recovery after source startup fails",
                  note="On by default. Applies next startup; keeps original edits privately. "
                       "Off keeps startup checks and the independent recovery screen available."),
            Field("check", "startup_recovery_github_enabled", "Allow public GitHub source downloads during startup recovery",
                  note="On by default. Uses the canonical repository without uploading host files. "
                       "Off keeps local working-source recovery available when automatic recovery is enabled."),
            Field("check", "breach_auto_isolate_enabled", "Automatically request network lockdown for confirmed breaches",
                  note="Requires first-party confirmed evidence and installed response authority. "
                       "External scanner leads do not trigger lockdown; Lift Lockdown restores only the case's owned controls."),
            Field("check", "shadow_cache_enabled", "Allow bounded Shadow Shield recovery copies",
                  note="Defaults to a 2 GiB total cache ceiling and 2 GiB free-space reserve. "
                       "Block stops new copying; deleting existing copies needs separate confirmation in Settings > System."),
            Field("spin", "shadow_cache_max_mib", "Maximum Shadow Shield cache (MiB)", minimum=64, maximum=16384),
            Field("spin", "shadow_min_free_mib", "Minimum free space before recovery copying (MiB)", minimum=512, maximum=65536),
            Field("check", "shadow_vss_enabled", "Allow automatic Windows shadow-copy requests",
                  note="Off by default. Windows shadow-storage allocation is separate; no shadow copies are deleted here."),
            Field("info", "data_dir", "Evidence and settings location"),
            Field("check", "normal_log_paused", "Block normal Python / Qt crash-log writes",
                  note="Off by default. Saves the preference for startup; existing logs are preserved. "
                       "Settings > System can also apply it to the current run."),
            Field("spin", "normal_log_max_mib", "Normal crash-log file and process allowance (MiB)",
                  minimum=1, maximum=64,
                  note="Default: 8 MiB per target, for both its file ceiling and this process's cumulative append allowance. "
                       "No log is deleted or truncated. Native fault output and other writers are outside this budget; "
                       "this is not a drive quota."),
            Field("spin", "normal_log_message_kib", "Complete normal crash-log message limit (KiB)",
                  minimum=4, maximum=256,
                  note="Default: 64 KiB including the header. Larger Python / Qt messages are suppressed in full."),
            Field("check", "telemetry_storage_blocked", "Block new telemetry event storage",
                  note="Off by default. Existing history is preserved; the dashboard and sensors continue. "
                       "Review pending volatile events in Settings > System > Telemetry event storage."),
            Field("spin", "telemetry_db_target_mib", "Telemetry database target (MiB)",
                  minimum=16, maximum=16384,
                  note="Default: 256 MiB. This database is shared with the separate remediation journal; "
                       "this target is not an aggregate quota or a response reserve."),
            Field("spin", "telemetry_wal_target_mib", "Telemetry WAL target (MiB)",
                  minimum=4, maximum=1024,
                  note="Default: 64 MiB. Existing database and WAL files are not automatically deleted or replaced."),
            Field("spin", "telemetry_min_free_mib", "Minimum free space for telemetry writes (MiB)",
                  minimum=512, maximum=65536,
                  note="Default: 2048 MiB. Runtime workers check capacity; these targets add no startup capacity gate."),
            Field("check", "alert_retention_enabled", "Automatically clean archived alert copies",
                  note="Keeps signed evidence, recovery records and pinned archives. Defaults: 30 days / 256 MiB."),
            Field("spin", "alert_retention_days", "Keep alert archives for this many days", minimum=1, maximum=3650),
            Field("spin", "alert_retention_max_mib", "Maximum alert archive storage (MiB)", minimum=8, maximum=16384),
        ),
    ),
    Step(
        "Trusted applications",
        "Trust is always an explicit operator decision. Automatic learning only creates suggestions.",
        (Field("action", "trust_running", "Trust current non-system applications by exact path",
               note="Angerona and Windows system processes are excluded. You must confirm this bulk action."),),
    ),
    Step(
        "Review and apply",
        "Review the summary below. Finish validates every enabled integration, writes "
        "ordinary settings to the protected data directory, writes credentials to the "
        "OS store, and applies platform-native startup registration. After launch, use "
        "Settings search terms 'ARIA', 'conversation', 'hand controls', or 'camera' to "
        "return directly to these controls; Help > Local AI and ARIA shows the gesture "
        "map, privacy boundary, verification steps, and interactive tour.",
        (Field("review", "_review", "Pending configuration summary"),),
    ),
)


def platform_family(platform: str | None = None) -> str:
    value = sys.platform if platform is None else str(platform)
    if value.startswith("linux"):
        return "linux"
    if value == "darwin":
        return "darwin"
    if value.startswith("win"):
        return "win32"
    return value


def field_supported(field: Field, platform: str | None = None) -> bool:
    return not field.platforms or platform_family(platform) in field.platforms


def collect(step: Step, values: dict[str, object]) -> dict[str, Any]:
    """Return only ordinary Config assignments from one setup step."""
    return {
        field.key: values[field.key]
        for field in step.fields
        if field.kind in CONFIG_KINDS and field.key in values
    }


def normalize_setup_values(values: dict[str, object]) -> dict[str, object]:
    normalized = dict(values)
    report_count = normalized.get("github_tools_report_count")
    if type(report_count) is int and report_count == 0:
        normalized["github_tools_report_count"] = SCANNER_REPORT_COUNT_UNLIMITED
    test_timeout = normalized.get("selftest_timeout_seconds")
    if type(test_timeout) is str and test_timeout in map(str, SELFTEST_TIMEOUTS):
        normalized["selftest_timeout_seconds"] = int(test_timeout)
    order = normalized.get("ai_provider_order")
    if isinstance(order, str):
        normalized["ai_provider_order"] = [
            item.strip().casefold() for item in order.split(",") if item.strip()
        ]
    urls = normalized.get("spyware_research_urls")
    if isinstance(urls, str):
        normalized["spyware_research_urls"] = list(dict.fromkeys(
            item.strip() for item in urls.split(",") if item.strip()
        ))
    elif isinstance(urls, list) and all(isinstance(item, str) for item in urls):
        normalized["spyware_research_urls"] = list(dict.fromkeys(
            item.strip() for item in urls if item.strip()
        ))
    for key in ("ollama_host", "ollama_model", "ollama_keep_alive", "accent",
                "aria_imap_host", "aria_imap_user", "teams_app_id",
                "teams_allowed_users", "mobile_signal_cli",
                "mobile_signal_cli_sha256", "mobile_signal_cli_publisher",
                "mobile_host_number", "mobile_dest_number", "fleet_tenant_id", "github_repo",
                "adversary_combat_mode", "adversary_combat_min_severity",
                "adversary_combat_process_action", "siem_host", "siem_protocol",
                "siem_min_severity", "siem_ca_file", "remote_bridge_mode",
                "remote_bridge_peer", "remote_bridge_bind", "remote_bridge_node_id",
                "ioc_feed_url", "ioc_feed_sha256", "ugcap_vault_path", "ugcap_key_name"):
        if key in normalized:
            normalized[key] = str(normalized[key]).strip()
    if "mobile_signal_cli_sha256" in normalized:
        normalized["mobile_signal_cli_sha256"] = str(
            normalized["mobile_signal_cli_sha256"]
        ).casefold()
    return normalized


def validate_setup(values: dict[str, object]) -> list[str]:
    """Validate the complete staged setup without touching disk or the network."""
    values = normalize_setup_values(values)
    errors: list[str] = []
    for key in ("community_rules_enabled", "community_playbooks_enabled"):
        if key in values and type(values[key]) is not bool:
            errors.append(f"{key} must be an explicit boolean opt-in.")
    if "selftest_timeout_seconds" in values and (
        type(values["selftest_timeout_seconds"]) is not int or values["selftest_timeout_seconds"] not in SELFTEST_TIMEOUTS
    ):
        errors.append("Self-Test time allowance must be 15, 30 or 45 seconds per module.")
    from types import SimpleNamespace
    from angerona.core.config import TELEMETRY_STORAGE_DEFAULTS, telemetry_storage_policy_values
    try:
        telemetry_storage_policy_values(SimpleNamespace(**{
            key: values.get(key, default) for key, default in TELEMETRY_STORAGE_DEFAULTS.items()
        }))
    except (TypeError, ValueError):
        errors.append("Telemetry storage targets are invalid. Review the boolean Block choice and integer "
                      "database, WAL and free-space targets in Settings > System > Telemetry event storage.")
    accent = str(values.get("accent", ""))
    if accent and not re.fullmatch(r"#[0-9A-Fa-f]{6}", accent):
        errors.append("Accent colour must be a six-digit value such as #1f9cff.")
    if values.get("adversary_combat_mode") not in {"contain", "aggressive", "maximum"}:
        errors.append("Adversary Combat mode must be contain, aggressive, or maximum.")
    if values.get("adversary_combat_min_severity") not in {
        "LOW", "MEDIUM", "HIGH", "CRITICAL",
    }:
        errors.append("Adversary Combat minimum severity is invalid.")
    if values.get("adversary_combat_process_action") not in {"suspend", "terminate"}:
        errors.append("Adversary Combat process response must be suspend or terminate.")

    ollama = str(values.get("ollama_host", ""))
    parsed = urlsplit(ollama)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        errors.append("Ollama address must be a complete http:// or https:// URL.")

    known_providers = {"anthropic", "gemini", "groq", "openai", "openrouter", "ollama"}
    order = values.get("ai_provider_order", [])
    if not isinstance(order, list) or not order or any(item not in known_providers for item in order):
        errors.append("AI priority contains an unknown provider or is empty.")

    for key, label in (
        ("mcp_port", "MCP"), ("jarvis_control_port", "JARVIS"),
        ("fleet_service_port", "Fleet"),
        ("teams_bot_port", "Teams"),
    ):
        try:
            port = int(values.get(key, 0))
            if not 1024 <= port <= 65535:
                raise ValueError
        except (TypeError, ValueError):
            errors.append(f"{label} port must be between 1024 and 65535.")

    for key, label in (("siem_port", "SIEM"), ("remote_bridge_port", "Remote Bridge")):
        try:
            port = int(values.get(key, 0))
            if not 1 <= port <= 65535:
                raise ValueError
        except (TypeError, ValueError):
            errors.append(f"{label} port must be between 1 and 65535.")
    if values.get("siem_protocol") not in {"tls", "tcp", "udp"}:
        errors.append("SIEM transport must be TLS, TCP, or UDP.")
    if values.get("siem_min_severity") not in {
        "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL",
    }:
        errors.append("SIEM minimum severity is invalid.")
    if values.get("siem_protocol") != "tls" and not values.get("siem_allow_plaintext"):
        errors.append("Plaintext SIEM TCP/UDP requires its explicit risk acknowledgement.")
    if values.get("remote_bridge_mode") not in {"", "SENDER", "RECEIVER"}:
        errors.append("Remote Bridge mode must be blank, SENDER, or RECEIVER.")
    if values.get("remote_bridge_mode") == "SENDER" and ":" not in str(
        values.get("remote_bridge_peer", "")
    ):
        errors.append("Remote Bridge sender mode requires a host:port peer.")
    feed_url = str(values.get("ioc_feed_url", ""))
    if feed_url:
        feed = urlsplit(feed_url)
        if feed.scheme != "https" or not feed.hostname or feed.username or feed.password:
            errors.append("IOC feed must use a public credential-free HTTPS URL.")
    feed_pin = str(values.get("ioc_feed_sha256", ""))
    if feed_pin and not re.fullmatch(r"[0-9a-fA-F]{64}", feed_pin):
        errors.append("IOC feed SHA-256 must contain exactly 64 hexadecimal characters.")
    if feed_pin and not feed_url:
        errors.append("IOC feed SHA-256 requires an IOC feed URL.")

    research_urls = values.get("spyware_research_urls", [])
    if not isinstance(research_urls, list) or len(research_urls) > 32:
        errors.append("SpywareGuard research URLs must be a list of at most 32 HTTPS URLs.")
    else:
        for url in research_urls:
            try:
                if not isinstance(url, str) or not 1 <= len(url) <= 2048:
                    raise ValueError
                report = urlsplit(url)
                if (report.scheme != "https" or not report.hostname
                        or report.username is not None or report.password is not None
                        or report.port not in (None, 443) or report.fragment
                        or any(ord(character) < 33 for character in url)):
                    raise ValueError
            except ValueError:
                errors.append("SpywareGuard research URLs must use credential-free HTTPS on port 443 "
                              "without fragments, whitespace or more than 2048 characters.")
                break
    if values.get("spyware_beacon_enabled"):
        channel_ready = (values.get("spyware_beacon_channel") and values.get("aria_push_enabled")
                         and bool(str(values.get("aria_push_url", "")).strip()))
        signal_ready = values.get("spyware_beacon_signal") and values.get("mobile_enabled")
        if not (channel_ready or signal_ready):
            errors.append("The SpywareGuard emergency beacon requires an enabled critical-alert "
                          "destination or authorized Signal mobile bridge.")

    cadence = values.get("ugcap_cadence_hours", 168)
    if type(cadence) is not int or not 1 <= cadence <= 8760:
        errors.append("UGCAP verification prompt interval must be between 1 and 8760 hours.")
    key_name = str(values.get("ugcap_key_name", "Angerona.UGCAP.v1"))
    if not re.fullmatch(r"Angerona\.UGCAP\.[A-Za-z0-9_-]{1,96}", key_name):
        errors.append("UGCAP TPM key name must use Angerona.UGCAP. followed by 1-96 letters, digits, _ or -.")
    vault_path = str(values.get("ugcap_vault_path", ""))
    if (vault_path or values.get("ugcap_enabled")) and (
        not vault_path or len(vault_path) > 32768 or not Path(vault_path).is_absolute()
        or vault_path.startswith(("\\\\", "//")) or "\x00" in vault_path
    ):
        errors.append("UGCAP requires an absolute local vault FILE path on the attached secondary volume.")

    from angerona.core.ugcap_witness import WITNESS_DEFAULTS, validate_settings
    try:
        validate_settings({key: values.get(key, default) for key, default in WITNESS_DEFAULTS.items()})
    except (ValueError, RuntimeError, TypeError):
        errors.append("UGCAP witness enrollment is invalid or incomplete. Review its private HTTPS endpoint, "
                      "public identity pins, IDs and mTLS files in the UGCAP Witness page.")

    from angerona.core.recorder_integrity import (
        DEFAULTS as RECORDER_WITNESS_DEFAULTS,
        validate_settings as validate_recorder_witness_settings,
    )
    try:
        validate_recorder_witness_settings({
            key: values.get(key, default) for key, default in RECORDER_WITNESS_DEFAULTS.items()
        })
    except (ValueError, RuntimeError, TypeError):
        errors.append("Independent recorder enrollment is invalid or incomplete. Review its remote HTTPS "
                      "endpoint, public pins, IDs, independent custody, local TLS file paths and archive "
                      "limit in Settings > System > Independent recorder integrity.")

    try:
        interval = int(values.get("aria_inbox_interval_min", 0))
        if not 1 <= interval <= 1440:
            raise ValueError
    except (TypeError, ValueError):
        errors.append("Mailbox polling interval must be between 1 and 1440 minutes.")

    if values.get("aria_push_enabled") and not str(values.get("aria_push_url", "")).strip():
        if not os.environ.get("ANGERONA_ARIA_PUSH_URL"):
            errors.append("Critical-alert push requires a destination URL.")
    if values.get("aria_always_listen") and not values.get("aria_conversation_awareness"):
        errors.append("Always-listen requires ARIA conversational awareness.")
    if values.get("aria_always_listen") and not values.get("aria_voice_enabled"):
        errors.append("Always-listen requires ARIA voice input.")
    if any(values.get(key) for key in (
        "perf_governor_enabled", "aria_voice_enabled", "aria_voice_cloud_tts",
        "aria_conversation_awareness", "aria_always_listen", "aria_hand_controls",
        "aria_cloud_fallback", "aria_push_enabled", "aria_inbox_enabled",
        "aria_research_egress", "teams_bot_enabled",
    )) and not values.get("aria_enabled"):
        errors.append("ARIA controls require the ARIA assistant master switch.")
    if values.get("aria_inbox_enabled") and not (
        str(values.get("aria_imap_host", "")).strip()
        and str(values.get("aria_imap_user", "")).strip()
    ):
        errors.append("Mailbox triage requires both an IMAP host and account.")
    if values.get("teams_bot_enabled") and not str(values.get("teams_allowed_users", "")).strip():
        errors.append("The Teams bot requires at least one immutable AAD object ID.")
    mobile_digest = str(values.get("mobile_signal_cli_sha256", ""))
    mobile_publisher = str(values.get("mobile_signal_cli_publisher", ""))
    if mobile_digest and not re.fullmatch(r"[0-9a-f]{64}", mobile_digest):
        errors.append(
            "The signal-cli SHA-256 pin must contain exactly 64 hexadecimal characters."
        )
    if mobile_publisher and (
        len(mobile_publisher) > 512
        or any(ord(character) < 32 for character in mobile_publisher)
    ):
        errors.append(
            "The signal-cli publisher pin must be an exact certificate Subject "
            "of at most 512 printable characters."
        )
    if values.get("mobile_enabled"):
        missing_mobile = [
            label
            for label, value in (
                ("signal-cli path", values.get("mobile_signal_cli", "")),
                ("signal-cli SHA-256 pin", mobile_digest),
                ("exact Authenticode publisher", mobile_publisher),
                ("host number", values.get("mobile_host_number", "")),
                ("approved operator number", values.get("mobile_dest_number", "")),
            )
            if not str(value).strip()
        ]
        if missing_mobile:
            errors.append(
                "The Signal bridge requires " + ", ".join(missing_mobile) + "."
            )
    tenant = str(values.get("fleet_tenant_id", ""))
    if values.get("fleet_service_enabled") and not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:-]{2,127}", tenant
    ):
        errors.append("Fleet tenant must be 3-128 safe identifier characters.")
    repo = str(values.get("github_repo", ""))
    if repo and not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        errors.append("GitHub repository must use the owner/repository form.")
    if values.get("github_daily_check_enabled") and repo != "Ag3nt47/AngeronaSuite":
        errors.append("Daily updates require the canonical repository Ag3nt47/AngeronaSuite.")
    if values.get("github_auto_update_enabled") and repo != "Ag3nt47/AngeronaSuite":
        errors.append("Automatic updates require the canonical repository Ag3nt47/AngeronaSuite.")
    if values.get("github_auto_install_enabled") and not values.get("github_auto_update_enabled"):
        errors.append("Automatic install requires automatic update checks to be enabled.")
    return errors


def validate_secret_requirements(
    values: dict[str, object],
    secret_updates: dict[str, str],
    environment: Mapping[str, str] = os.environ,
    protected_secrets: Mapping[str, str] | None = None,
) -> list[str]:
    """Require credentials for enabled connectors without exposing their values."""
    errors: list[str] = []
    protected = protected_secrets or {}
    available = lambda key: bool(secret_updates.get(key) or environment.get(key))
    if values.get("aria_inbox_enabled") and not available("ARIA_IMAP_PASS"):
        errors.append("Mailbox triage requires a protected mailbox password.")
    if values.get("teams_bot_enabled") and not available("ANGERONA_TEAMS_APP_PASSWORD"):
        errors.append("The Teams bot requires a protected application secret.")
    staged_pin = secret_updates.get("ANGERONA_MOBILE_PIN")
    if staged_pin and not re.fullmatch(r"[0-9]{6,12}", staged_pin):
        errors.append("Enter 6–12 ASCII digits for the Signal response PIN.")
    if values.get("mobile_enabled") and not (
        available("ANGERONA_MOBILE_PIN")
        or available("ANGERONA_MOBILE_PIN_DPAPI")
    ):
        errors.append("The Signal bridge requires a protected response PIN of 6–12 digits.")
    if values.get("jarvis_control_enabled"):
        # Do not consult ``environment`` for this authority: setup and runtime
        # deliberately reject inherited elevation-environment control tokens.
        token = str(
            secret_updates.get("ANGERONA_JARVIS_CONTROL_TOKEN")
            or protected.get("ANGERONA_JARVIS_CONTROL_TOKEN")
            or ""
        ).strip()
        if len(token.encode("utf-8")) < 32:
            errors.append(
                "JARVIS controls require a protected token of at least 32 bytes. "
                "Use Generate a new protected JARVIS token."
            )
    if values.get("remote_bridge_mode"):
        bridge_key = str(
            secret_updates.get("ANGERONA_BRIDGE_KEY")
            or protected.get("ANGERONA_BRIDGE_KEY")
            or ""
        ).strip()
        try:
            decoded = bytes.fromhex(bridge_key)
        except ValueError:
            decoded = b""
        if len(decoded) < 32:
            errors.append(
                "Remote Bridge requires a protected shared key of at least 32 bytes "
                "encoded as hexadecimal."
            )
    return errors


def local_preflight() -> tuple[tuple[str, bool, str], ...]:
    """Return privacy-safe local readiness checks; performs no network access."""
    family = platform_family()
    credential_backend = {
        "win32": "Windows DPAPI", "darwin": "macOS Keychain", "linux": "Secret Service",
    }.get(family, "unsupported credential backend")
    ollama = shutil.which("ollama")
    secret_tool = shutil.which("secret-tool")
    return (
        ("Operating system", family in {"win32", "darwin", "linux"}, family),
        ("Credential custody", family in {"win32", "darwin", "linux"}, credential_backend),
        ("Local AI command", ollama is not None, "Ollama command found" if ollama else "optional Ollama command not found"),
        ("Linux credential helper", family != "linux" or secret_tool is not None,
         "secret-tool available" if secret_tool else "install libsecret-tools to save credentials"),
    )


def self_test() -> tuple[bool, str]:
    try:
        from angerona.core.config import Config

        cfg = Config()
        for step in STEPS:
            for field in step.fields:
                if field.kind in CONFIG_KINDS:
                    assert hasattr(cfg, field.key), f"Config has {field.key}"
        appearance = next(step for step in STEPS if step.title.startswith("Appearance"))
        assert collect(appearance, {"theme": "slate", "accent": "#123456"}) == {
            "theme": "slate", "accent": "#123456"
        }
        valid = {field.key: getattr(cfg, field.key) for step in STEPS for field in step.fields
                 if field.kind in CONFIG_KINDS}
        assert not validate_setup(valid), validate_setup(valid)
        linux_only = Field("check", "ebpf_enabled", "eBPF", platforms=("linux",))
        assert field_supported(linux_only, "linux")
        assert not field_supported(linux_only, "win32")
        return True, f"{len(STEPS)} steps; complete Config mapping, platform gates and validation passed"
    except AssertionError as exc:
        return False, f"FAIL — {exc}"
    except Exception as exc:  # pragma: no cover
        return False, f"ERROR — {type(exc).__name__}: {exc}"


try:
    from PySide6.QtCore import QSize, Qt
    from PySide6.QtWidgets import (
        QCheckBox, QComboBox, QDialog, QDoubleSpinBox, QFormLayout, QHBoxLayout,
        QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSpinBox,
        QStackedWidget, QVBoxLayout, QWidget,
    )
    _HAVE_QT = True
except Exception:  # pragma: no cover
    _HAVE_QT = False


if _HAVE_QT:

    class SetupWizard(QDialog):
        """Full product setup with review-before-apply semantics."""

        def __init__(self, config, apply_theme_fn=None, trust_running_fn=None, parent=None):
            super().__init__(parent)
            self._cfg = config
            self._apply_theme = apply_theme_fn
            self._trust_running = trust_running_fn
            self._widgets: list[dict[object, object]] = []
            self._review_label: QLabel | None = None
            self.launch_tour = False
            self._reset_modules = False
            self._reset_orb = False

            self.setWindowTitle("Angerona — Full Setup")
            self.setMinimumSize(660, 560)
            self.resize(760, 720)
            self.setModal(True)
            root = QVBoxLayout(self)
            self._stack = QStackedWidget()
            root.addWidget(self._stack, 1)
            for step in STEPS:
                self._stack.addWidget(self._build_page(step))

            self._progress = QLabel("")
            self._progress.setStyleSheet("color:#94a3b8; font-size:11px;")
            root.addWidget(self._progress)
            row = QHBoxLayout()
            self._back = QPushButton("← Back")
            self._skip = QPushButton("Skip")
            self._next = QPushButton("Next →")
            self._back.clicked.connect(lambda: self._go(-1))
            self._skip.clicked.connect(lambda: self._go(+1))
            self._next.clicked.connect(lambda: self._go(+1))
            row.addWidget(self._back)
            row.addStretch()
            row.addWidget(self._skip)
            row.addWidget(self._next)
            root.addLayout(row)
            self._sync()

        def _build_page(self, step: Step) -> QWidget:
            outer = QScrollArea()
            outer.setWidgetResizable(True)
            page = QWidget()
            layout = QVBoxLayout(page)
            title = QLabel(step.title)
            title.setStyleSheet("font-size:19px; font-weight:800;")
            layout.addWidget(title)
            intro = QLabel(step.intro)
            intro.setWordWrap(True)
            intro.setStyleSheet("color:#cbd5e1;")
            layout.addWidget(intro)
            form = QFormLayout()
            form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
            widget_map: dict[object, object] = {}
            for field in step.fields:
                widget = self._make_field(field)
                if widget is None:
                    continue
                supported = field_supported(field)
                widget.setEnabled(supported)
                if not supported:
                    widget.setToolTip("This option is unavailable on this operating system.")
                if field.kind in {"check", "action", "review"}:
                    form.addRow(widget)
                else:
                    form.addRow(field.label, widget)
                if field.kind == "password_env":
                    widget_map[("ENV", field.key)] = widget
                elif field.kind == "provider_secret":
                    widget_map[("PROVIDER", field.key)] = widget
                elif field.kind not in {"action", "info", "review", "profile"}:
                    widget_map[field.key] = widget
                if field.note:
                    note = QLabel(field.note)
                    note.setWordWrap(True)
                    note.setStyleSheet("color:#94a3b8; font-size:11px;")
                    form.addRow("", note)
            layout.addLayout(form)
            layout.addStretch()
            self._widgets.append(widget_map)
            outer.setWidget(page)
            return outer

        def _make_field(self, field: Field):
            if field.kind == "check":
                widget = QCheckBox(field.label)
                widget.setChecked(bool(getattr(self._cfg, field.key, False)))
                return widget
            if field.kind in {"combo", "profile"}:
                widget = QComboBox()
                if field.key == "theme":
                    widget.setIconSize(QSize(44, 16))
                    for key in field.options:
                        widget.addItem(theme_swatch(key), _THEME_LABELS[key], key)
                    widget.setProperty("useData", True)
                else:
                    widget.addItems([str(item) for item in field.options])
                if field.kind == "profile":
                    self._profile_combo = widget
                else:
                    self._select_combo(widget, getattr(self._cfg, field.key, ""))
                return widget
            if field.kind == "mic":
                widget = QComboBox()
                widget.addItem("Computer microphone (default)", "")
                try:
                    from angerona.connectors.voice import Voice
                    for index, name in Voice.list_input_devices():
                        widget.addItem(f"Microphone — {name}", str(index))
                except Exception:
                    pass
                widget.setProperty("useData", True)
                self._select_combo(widget, getattr(self._cfg, field.key, "") or "")
                return widget
            if field.kind == "spin":
                widget = QSpinBox()
                widget.setRange(int(field.minimum), int(field.maximum))
                if field.key == "github_tools_report_count":
                    widget.setSpecialValueText("Unlimited")
                    count = scanner_report_count(getattr(self._cfg, field.key, SCANNER_REPORT_COUNT_UNLIMITED))
                    value = 0 if count == SCANNER_REPORT_COUNT_UNLIMITED else count
                else:
                    value = getattr(self._cfg, field.key, field.minimum)
                widget.setValue(int(value))
                return widget
            if field.kind == "double":
                widget = QDoubleSpinBox()
                widget.setDecimals(2)
                widget.setSingleStep(0.05)
                widget.setRange(float(field.minimum), float(field.maximum))
                widget.setValue(float(getattr(self._cfg, field.key, field.minimum)))
                return widget
            if field.kind == "multiline":
                widget = QPlainTextEdit()
                widget.setPlainText(str(getattr(self._cfg, field.key, "")))
                widget.setMaximumHeight(100)
                widget.setPlaceholderText(field.placeholder)
                def bound_public_text(editor=widget, maximum=int(field.maximum)):
                    value = editor.toPlainText()
                    if len(value) > maximum:
                        editor.setPlainText(value[:maximum])
                widget.textChanged.connect(bound_public_text)
                return widget
            if field.kind in {"text", "secret_config", "password_env", "provider_secret"}:
                current = "" if field.kind in SECRET_KINDS or field.kind == "secret_config" else getattr(self._cfg, field.key, "")
                if field.key in {"ai_provider_order", "spyware_research_urls"} and isinstance(current, list):
                    current = ",".join(current)
                widget = QLineEdit(str(current))
                widget.setPlaceholderText(field.placeholder or "Leave blank to keep the protected value")
                if field.kind == "text" and field.maximum < 65535:
                    widget.setMaxLength(int(field.maximum))
                if field.key == "spyware_research_urls":
                    widget.setMaxLength(32 * 2048 + 31)
                if field.kind in SECRET_KINDS or field.kind == "secret_config":
                    widget.setEchoMode(QLineEdit.Password)
                return widget
            if field.kind == "info":
                value = QLabel(str(getattr(self._cfg, field.key, field.placeholder)))
                value.setTextInteractionFlags(Qt.TextSelectableByMouse)
                value.setWordWrap(True)
                return value
            if field.kind == "review":
                self._review_label = QLabel("Review will appear on the final step.")
                self._review_label.setWordWrap(True)
                self._review_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
                return self._review_label
            if field.kind == "action":
                button = QPushButton(field.label)
                button.clicked.connect(lambda _checked=False, action=field.key: self._do_action(action))
                return button
            return None

        @staticmethod
        def _select_combo(widget: QComboBox, value: object) -> None:
            find = widget.findData if widget.property("useData") else widget.findText
            found = find(str(value))
            if found >= 0:
                widget.setCurrentIndex(found)

        @staticmethod
        def _widget_value(widget):
            if isinstance(widget, QCheckBox):
                return widget.isChecked()
            if isinstance(widget, QComboBox):
                return str(widget.currentData() or "") if widget.property("useData") else widget.currentText()
            if isinstance(widget, (QSpinBox, QDoubleSpinBox)):
                return widget.value()
            if isinstance(widget, QLineEdit):
                return widget.text().strip()
            if isinstance(widget, QPlainTextEdit):
                return widget.toPlainText().strip()
            return None

        def _staged(self) -> tuple[dict[str, object], dict[str, str], dict[str, str]]:
            values: dict[str, object] = {}
            secrets: dict[str, str] = {}
            providers: dict[str, str] = {}
            for mapping in self._widgets:
                for key, widget in mapping.items():
                    value = self._widget_value(widget)
                    if isinstance(key, tuple) and key[0] == "ENV":
                        if value:
                            secrets[key[1]] = str(value)
                    elif isinstance(key, tuple) and key[0] == "PROVIDER":
                        if value:
                            providers[key[1]] = str(value)
                    elif key == "aria_push_url" and not value:
                        values[key] = getattr(self._cfg, key, "")
                    else:
                        values[str(key)] = value
            return normalize_setup_values(values), secrets, providers

        def _set_widget(self, key: str, value: object) -> None:
            for mapping in self._widgets:
                widget = mapping.get(key)
                if widget is None:
                    continue
                if isinstance(widget, QCheckBox):
                    widget.setChecked(bool(value))
                elif isinstance(widget, QComboBox):
                    self._select_combo(widget, value)
                elif isinstance(widget, (QSpinBox, QDoubleSpinBox)):
                    widget.setValue(value)
                elif isinstance(widget, QLineEdit):
                    widget.setText(str(value))
                elif isinstance(widget, QPlainTextEdit):
                    widget.setPlainText(str(value))

        def _set_secret_widget(self, key: str, value: str) -> bool:
            for mapping in self._widgets:
                widget = mapping.get(("ENV", key))
                if isinstance(widget, QLineEdit):
                    widget.setText(value)
                    return True
            return False

        def _do_action(self, action: str) -> None:
            if action == "apply_profile":
                name = self._profile_combo.currentText()
                for key, value in SETUP_PROFILES.get(name, {}).items():
                    self._set_widget(key, value)
                self._progress.setText(f"Applied profile: {name}. Cloud and network connectors remain off.")
            elif action == "run_preflight":
                lines = [f"{'PASS' if ok else 'CHECK'} — {name}: {detail}" for name, ok, detail in local_preflight()]
                QMessageBox.information(self, "Local setup preflight", "\n".join(lines))
            elif action == "check_ollama":
                found = shutil.which("ollama")
                QMessageBox.information(self, "Ollama", "Ollama is installed and available." if found else "Ollama was not found. ARIA can use its deterministic local fallback until Ollama is installed.")
            elif action == "setup_analysis_lab":
                from angerona.gui.analysis_qemu_setup import QEMUSetupDialog

                dialog = QEMUSetupDialog(self)
                dialog.exec()
                dialog.deleteLater()
            elif action == "reset_orb":
                self._reset_orb = True
                self._progress.setText("Globe position will reset when setup is applied.")
            elif action == "reset_modules":
                self._reset_modules = True
                self._progress.setText("Supported module defaults will be restored on Finish.")
            elif action == "regenerate_jarvis_token":
                import secrets

                token = secrets.token_urlsafe(48)
                if self._set_secret_widget("ANGERONA_JARVIS_CONTROL_TOKEN", token):
                    self._progress.setText(
                        "A new JARVIS token is staged. Finish setup to protect it."
                    )
            elif action == "trust_running" and callable(self._trust_running):
                if QMessageBox.question(
                    self,
                    "Confirm trusted applications",
                    "Trust every currently running non-system application that has an "
                    "exact executable path? This can suppress future behavior and memory "
                    "alerts for those files. Review or remove entries later in Settings.",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                ) != QMessageBox.Yes:
                    return
                try:
                    result = self._trust_running()
                    self._progress.setText(str(result or "Trusted applications updated."))
                except Exception as exc:
                    self._progress.setText(f"Trust review could not open: {type(exc).__name__}")

        def _summary(self) -> str:
            values, secrets, providers = self._staged()
            enabled_cloud = [key.replace("_", " ") for key in (
                "aria_cloud_fallback", "alert_analysis_cloud_fallback",
                "aria_voice_cloud_tts", "aria_research_egress", "aria_push_enabled",
                "aria_inbox_enabled", "teams_bot_enabled", "mobile_enabled",
                "spyware_network_enabled", "spyware_beacon_enabled",
                "github_daily_check_enabled", "github_auto_update_enabled",
                "github_auto_install_enabled", "github_tools_daily_update_enabled",
                "github_tools_allow_download",
            ) if values.get(key)]
            return (
                f"Platform: {platform_family()}\n"
                f"Profile: {self._profile_combo.currentText()}\n"
                f"Startup: {'enabled' if values.get('autostart_enabled') else 'disabled'}; "
                f"Chill Mode: {'on' if values.get('eco_mode') else 'off'}\n"
                f"Local AI: {values.get('ollama_model')} at {values.get('ollama_host')}\n"
                f"Optional outbound features: {', '.join(enabled_cloud) if enabled_cloud else 'none'}\n"
                f"UGCAP strict integrity: {'enable after restart' if values.get('ugcap_enabled') else 'disabled'}\n"
                f"Protected credentials being updated: {len(secrets) + len(providers)}\n"
                f"Module defaults: {'restore' if self._reset_modules else 'keep current overrides'}\n"
                f"Evidence directory: {self._cfg.data_dir}"
            )

        def _go(self, delta: int) -> None:
            current = self._stack.currentIndex()
            target = current + delta
            if target >= len(STEPS):
                self._finish()
                return
            if target < 0:
                return
            self._stack.setCurrentIndex(target)
            self._sync()

        def _sync(self) -> None:
            index = self._stack.currentIndex()
            if index == len(STEPS) - 1 and self._review_label is not None:
                self._review_label.setText(self._summary())
            self._progress.setText(f"Step {index + 1} of {len(STEPS)}")
            self._back.setEnabled(index > 0)
            self._next.setText("Finish and verify ✓" if index == len(STEPS) - 1 else "Next →")
            self._skip.setVisible(index not in (0, len(STEPS) - 1))
            lab_step = STEPS[index].title == "Optional Analysis Lab"
            self._skip.setDefault(lab_step)
            self._next.setDefault(not lab_step)
            if lab_step:
                self._skip.setFocus()

        def _finish(self) -> None:
            values, secret_updates, providers = self._staged()
            errors = validate_setup(values)
            protected_secrets: Mapping[str, str] = {}
            if values.get("jarvis_control_enabled") or values.get("remote_bridge_mode"):
                try:
                    from angerona.core.secure_store import read_secret_map

                    protected_secrets = read_secret_map(
                        self._cfg.data_dir,
                        strict=True,
                    )
                except Exception as exc:
                    QMessageBox.warning(
                        self,
                        "Protected credentials unavailable",
                        "Angerona could not verify the operating-system credential "
                        "store, so JARVIS controls remain unchanged.\n\n"
                        f"{type(exc).__name__}",
                    )
                    return
            errors.extend(
                validate_secret_requirements(
                    values,
                    secret_updates,
                    protected_secrets=protected_secrets,
                )
            )
            if errors:
                QMessageBox.warning(self, "Setup needs attention", "\n\n".join(errors))
                return
            outbound = any(bool(values.get(key)) for key in (
                "aria_cloud_fallback", "alert_analysis_cloud_fallback",
                "aria_voice_cloud_tts", "aria_research_egress", "aria_push_enabled",
                "aria_inbox_enabled", "teams_bot_enabled", "mobile_enabled",
                "siem_host", "remote_bridge_mode", "ioc_feed_url",
                "spyware_network_enabled", "spyware_beacon_enabled",
                "github_daily_check_enabled", "github_auto_update_enabled",
                "github_tools_daily_update_enabled",
            ))
            if outbound and QMessageBox.question(
                self, "Confirm optional network features",
                "One or more optional network/cloud features are enabled. Angerona will "
                "only send the data described by those controls. Continue?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            ) != QMessageBox.Yes:
                return

            snapshot = {key: getattr(self._cfg, key) for key in values if hasattr(self._cfg, key)}
            snapshot_module_states = dict(self._cfg.module_states)
            snapshot_orb = (
                self._cfg.holographic_orb_x,
                self._cfg.holographic_orb_y,
            )
            snapshot_autostart = bool(self._cfg.autostart_enabled)
            warnings: list[str] = []
            try:
                for key, value in values.items():
                    if hasattr(self._cfg, key):
                        setattr(self._cfg, key, value)
                if self._reset_modules:
                    self._cfg.module_states = {}
                if self._reset_orb:
                    self._cfg.holographic_orb_x = -1
                    self._cfg.holographic_orb_y = -1
                if self._cfg.fleet_service_enabled and not os.environ.get("ANGERONA_FLEET_SERVICE_KEY"):
                    import secrets
                    secret_updates["ANGERONA_FLEET_SERVICE_KEY"] = secrets.token_urlsafe(48)

                from angerona.core.autostart import disable_autostart, enable_autostart, is_enabled
                wanted = bool(self._cfg.autostart_enabled)
                changed = enable_autostart() if wanted else disable_autostart()
                actual = bool(is_enabled())
                if not changed or actual != wanted:
                    self._cfg.autostart_enabled = actual
                    warnings.append("Startup registration could not be changed; the saved setting matches the detected state.")

                self._cfg.save()
                if secret_updates:
                    from angerona.core.config import write_env_keys
                    write_env_keys(secret_updates)
                if providers:
                    from angerona.core.provider_credentials import save_provider_credentials
                    save_provider_credentials(providers)
                if self._cfg.require_signed_aar:
                    os.environ["ANGERONA_REQUIRE_SIGNED_AAR"] = "1"
                else:
                    os.environ.pop("ANGERONA_REQUIRE_SIGNED_AAR", None)
                if self._cfg.entropy_pool_enabled:
                    os.environ["ANGERONA_ENTROPY_POOL"] = "1"
                else:
                    os.environ.pop("ANGERONA_ENTROPY_POOL", None)
                os.environ["ANGERONA_AI_ORDER"] = ",".join(self._cfg.ai_provider_order)
            except Exception as exc:
                for key, value in snapshot.items():
                    setattr(self._cfg, key, value)
                self._cfg.module_states = snapshot_module_states
                (
                    self._cfg.holographic_orb_x,
                    self._cfg.holographic_orb_y,
                ) = snapshot_orb
                try:
                    from angerona.core.autostart import disable_autostart, enable_autostart
                    enable_autostart() if snapshot_autostart else disable_autostart()
                except Exception:
                    pass
                try:
                    self._cfg.save()
                except Exception:
                    pass
                QMessageBox.warning(self, "Setup was not applied", f"The protected setup transaction failed closed.\n\n{type(exc).__name__}: {exc}")
                return

            try:
                if self._apply_theme:
                    self._apply_theme(self._cfg.theme)
            except Exception:
                warnings.append("The new theme will appear after restart.")
            message = "Full setup completed. Restart Angerona to activate services that are currently stopped."
            if warnings:
                message += "\n\n" + "\n".join(warnings)
            QMessageBox.information(self, "Angerona setup complete", message)
            self.accept()


if __name__ == "__main__":
    ok, detail = self_test()
    print(f"[setup_wizard] self_test: {'PASS' if ok else 'FAIL'} — {detail}")
    raise SystemExit(0 if ok else 1)
