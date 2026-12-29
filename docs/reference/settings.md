# Configuration reference

This index enumerates the stored Config schema and its code defaults. It never opens a user's settings or secret store. Defaults are not current saved values; platform validation and separate policy gates may change effective behavior.

Use Settings or Full Setup for supported edits. Credentials belong in their protected stores. Editing a sandbox copy does not activate it or bypass privileged consent.

Declared fields: **172**.

| Setting | Type | Code default | Source note |
| --- | --- | --- | --- |
| [`data_dir`](../../src/angerona/core/config.py#L294) | `Path` | `field(default_factory=_data_dir)` |  |
| [`settings_degraded`](../../src/angerona/core/config.py#L295) | `bool` | `field(default=False, init=False, repr=False)` |  |
| [`settings_issues`](../../src/angerona/core/config.py#L296) | `tuple[str, ...]` | `field(default=(), init=False, repr=False)` |  |
| [`ollama_host`](../../src/angerona/core/config.py#L297) | `str` | `'http://localhost:11434'` |  |
| [`ollama_model`](../../src/angerona/core/config.py#L298) | `str` | `'llama3'` |  |
| [`github_repo`](../../src/angerona/core/config.py#L299) | `str` | `'Ag3nt47/AngeronaSuite'` | canonical update source |
| [`github_daily_check_enabled`](../../src/angerona/core/config.py#L300) | `bool` | `False` | opt-in public GitHub metadata; never auto-installs |
| [`github_auto_update_enabled`](../../src/angerona/core/config.py#L305) | `bool` | `False` |  |
| [`github_auto_install_enabled`](../../src/angerona/core/config.py#L306) | `bool` | `False` |  |
| [`startup_recovery_enabled`](../../src/angerona/core/config.py#L307) | `bool` | `True` | user-authorized verified source recovery after failed startup |
| [`startup_recovery_github_enabled`](../../src/angerona/core/config.py#L308) | `bool` | `True` | public canonical source downloads; never host uploads |
| [`github_tools_enabled`](../../src/angerona/core/config.py#L309) | `bool` | `True` |  |
| [`github_tools_auto_prepare`](../../src/angerona/core/config.py#L310) | `bool` | `True` |  |
| [`github_tools_allow_download`](../../src/angerona/core/config.py#L311) | `bool` | `True` |  |
| [`github_tools_daily_update_enabled`](../../src/angerona/core/config.py#L312) | `bool` | `False` | opt-in metadata plus reviewed managed update/test |
| [`community_rules_enabled`](../../src/angerona/core/config.py#L313) | `bool` | `False` | separately reviewed/activated data rules only |
| [`community_playbooks_enabled`](../../src/angerona/core/config.py#L314) | `bool` | `False` | existing policy-gated runner only |
| [`github_tools_job_limit_mib`](../../src/angerona/core/config.py#L315) | `int` | `256` |  |
| [`github_tools_report_limit_mib`](../../src/angerona/core/config.py#L316) | `int` | `64` |  |
| [`github_tools_report_count`](../../src/angerona/core/config.py#L317) | `int \| str` | `SCANNER_REPORT_COUNT_UNLIMITED` |  |
| [`github_tools_timeout_seconds`](../../src/angerona/core/config.py#L318) | `int` | `300` |  |
| [`spyware_scan_timeout_seconds`](../../src/angerona/core/config.py#L319) | `int` | `3600` |  |
| [`theme`](../../src/angerona/core/config.py#L320) | `str` | `'cyber'` | gui theme key (see gui/theme.py) |
| [`accent`](../../src/angerona/core/config.py#L321) | `str` | `''` | optional custom accent hex tint |
| [`module_states`](../../src/angerona/core/config.py#L322) | `Dict[str, bool]` | `field(default_factory=dict)` |  |
| [`selftest_timeout_seconds`](../../src/angerona/core/config.py#L323) | `int` | `30` |  |
| [`selftest_auto_recover_modules`](../../src/angerona/core/config.py#L324) | `list[str]` | `field(default_factory=list)` |  |
| [`autostart_enabled`](../../src/angerona/core/config.py#L325) | `bool` | `True` | platform-native per-user logon startup |
| [`eco_mode`](../../src/angerona/core/config.py#L326) | `bool` | `True` | start in network-first Chill Mode for all-day low-impact protection |
| [`blackbox_enabled`](../../src/angerona/core/config.py#L327) | `bool` | `True` | auto-launch the decoupled Black Box diagnostic recorder at startup |
| [`watchdog3_unsigned_enabled`](../../src/angerona/core/config.py#L328) | `bool` | `False` | optional ordinary-user third watchdog; no Protect authority |
| [`live_debug_enabled`](../../src/angerona/core/config.py#L329) | `bool` | `False` | opt-in same-user, outbound-only diagnostic pipe |
| [`identity_session_collection_enabled`](../../src/angerona/core/config.py#L330) | `bool` | `False` | read-only Windows Security channel |
| [`browser_extension_inventory_enabled`](../../src/angerona/core/config.py#L331) | `bool` | `False` | manifest metadata only; no browser contents |
| [`alert_retention_enabled`](../../src/angerona/core/config.py#L332) | `bool` | `True` | disposable runtime-alert archives only |
| [`alert_retention_days`](../../src/angerona/core/config.py#L333) | `int` | `30` |  |
| [`alert_retention_max_mib`](../../src/angerona/core/config.py#L334) | `int` | `256` |  |
| [`normal_log_max_mib`](../../src/angerona/core/config.py#L335) | `int` | `8` | per crash-log target and per-process append allowance |
| [`normal_log_message_kib`](../../src/angerona/core/config.py#L336) | `int` | `64` | complete Python/Qt message, including header |
| [`normal_log_paused`](../../src/angerona/core/config.py#L337) | `bool` | `False` | preserves logs; native fault output remains separate |
| [`telemetry_storage_blocked`](../../src/angerona/core/config.py#L338) | `bool` | `False` | telemetry only; remediation shares the database |
| [`telemetry_db_target_mib`](../../src/angerona/core/config.py#L339) | `int` | `256` |  |
| [`telemetry_wal_target_mib`](../../src/angerona/core/config.py#L340) | `int` | `64` |  |
| [`telemetry_min_free_mib`](../../src/angerona/core/config.py#L341) | `int` | `2048` |  |
| [`shadow_cache_enabled`](../../src/angerona/core/config.py#L342) | `bool` | `True` | bounded ransomware recovery copies |
| [`shadow_cache_max_mib`](../../src/angerona/core/config.py#L343) | `int` | `2048` |  |
| [`shadow_min_free_mib`](../../src/angerona/core/config.py#L344) | `int` | `2048` |  |
| [`shadow_vss_enabled`](../../src/angerona/core/config.py#L345) | `bool` | `False` | Windows shadow storage needs explicit opt-in |
| [`deception_user_folders`](../../src/angerona/core/config.py#L348) | `bool` | `False` |  |
| [`mobile_enabled`](../../src/angerona/core/config.py#L350) | `bool` | `False` |  |
| [`mobile_signal_cli`](../../src/angerona/core/config.py#L351) | `str` | `''` | path to the signal-cli binary |
| [`mobile_signal_cli_sha256`](../../src/angerona/core/config.py#L352) | `str` | `''` | exact executable digest pin |
| [`mobile_signal_cli_publisher`](../../src/angerona/core/config.py#L353) | `str` | `''` | exact Authenticode subject pin |
| [`mobile_host_number`](../../src/angerona/core/config.py#L354) | `str` | `''` | this machine's registered Signal number |
| [`mobile_dest_number`](../../src/angerona/core/config.py#L355) | `str` | `''` | operator's destination phone number |
| [`ebpf_enabled`](../../src/angerona/core/config.py#L357) | `bool` | `False` |  |
| [`ai_provider_order`](../../src/angerona/core/config.py#L359) | `list` | `field(default_factory=lambda: ['anthropic', 'gemini', 'groq', 'openai', 'openrouter', 'ollama'])` |  |
| [`mcp_enabled`](../../src/angerona/core/config.py#L363) | `bool` | `False` | start engines/mcp_server.py at boot |
| [`mcp_port`](../../src/angerona/core/config.py#L364) | `int` | `47923` | loopback port for the MCP SSE endpoint |
| [`jarvis_control_enabled`](../../src/angerona/core/config.py#L367) | `bool` | `False` |  |
| [`jarvis_control_port`](../../src/angerona/core/config.py#L368) | `int` | `47925` |  |
| [`fleet_service_enabled`](../../src/angerona/core/config.py#L371) | `bool` | `False` |  |
| [`fleet_service_port`](../../src/angerona/core/config.py#L372) | `int` | `47930` |  |
| [`fleet_tenant_id`](../../src/angerona/core/config.py#L373) | `str` | `'local'` |  |
| [`siem_host`](../../src/angerona/core/config.py#L376) | `str` | `''` |  |
| [`siem_port`](../../src/angerona/core/config.py#L377) | `int` | `6514` |  |
| [`siem_protocol`](../../src/angerona/core/config.py#L378) | `str` | `'tls'` | tls \| tcp \| udp |
| [`siem_min_severity`](../../src/angerona/core/config.py#L379) | `str` | `'MEDIUM'` |  |
| [`siem_allow_plaintext`](../../src/angerona/core/config.py#L380) | `bool` | `False` |  |
| [`siem_ca_file`](../../src/angerona/core/config.py#L381) | `str` | `''` |  |
| [`siem_include_raw`](../../src/angerona/core/config.py#L382) | `bool` | `False` |  |
| [`remote_bridge_mode`](../../src/angerona/core/config.py#L383) | `str` | `''` | "" \| SENDER \| RECEIVER |
| [`remote_bridge_peer`](../../src/angerona/core/config.py#L384) | `str` | `''` |  |
| [`remote_bridge_bind`](../../src/angerona/core/config.py#L385) | `str` | `'127.0.0.1'` |  |
| [`remote_bridge_port`](../../src/angerona/core/config.py#L386) | `int` | `47924` |  |
| [`remote_bridge_node_id`](../../src/angerona/core/config.py#L387) | `str` | `''` |  |
| [`remote_bridge_allow_nonloopback`](../../src/angerona/core/config.py#L388) | `bool` | `False` |  |
| [`ioc_feed_url`](../../src/angerona/core/config.py#L389) | `str` | `''` |  |
| [`ioc_feed_sha256`](../../src/angerona/core/config.py#L390) | `str` | `''` |  |
| [`aria_enabled`](../../src/angerona/core/config.py#L393) | `bool` | `False` | master opt-in: HUD + local assistant |
| [`perf_governor_enabled`](../../src/angerona/core/config.py#L394) | `bool` | `False` | ARIA Overdrive adaptive UI-path governor |
| [`aria_persona`](../../src/angerona/core/config.py#L395) | `str` | `'aria'` | aria \| friday \| ultron (presentation only) |
| [`aria_voice_enabled`](../../src/angerona/core/config.py#L396) | `bool` | `False` | spoken threat narration (local TTS) |
| [`aria_conversation_awareness`](../../src/angerona/core/config.py#L397) | `bool` | `False` | transient rolling room/follow-up context |
| [`aria_always_listen`](../../src/angerona/core/config.py#L398) | `bool` | `False` | accept speech without a wake word |
| [`aria_follow_up_seconds`](../../src/angerona/core/config.py#L399) | `int` | `12` | no-wake follow-up window after a reply |
| [`aria_hand_controls`](../../src/angerona/core/config.py#L400) | `bool` | `False` | local camera gesture navigation |
| [`aria_camera_index`](../../src/angerona/core/config.py#L401) | `int` | `0` | explicit camera used by hand controls |
| [`aria_voice_cloud_tts`](../../src/angerona/core/config.py#L402) | `bool` | `False` | allow ElevenLabs cloud TTS (opt-in egress) |
| [`aria_cloud_fallback`](../../src/angerona/core/config.py#L403) | `bool` | `False` | send a sanitized question to a configured cloud AI if local AI is offline |
| [`alert_analysis_cloud_fallback`](../../src/angerona/core/config.py#L404) | `bool` | `False` | send privacy-sanitized alert evidence only after a separate explicit opt-in |
| [`aria_mic_device`](../../src/angerona/core/config.py#L408) | `str` | `''` |  |
| [`aria_push_enabled`](../../src/angerona/core/config.py#L409) | `bool` | `False` | auto-brief a channel on criticals |
| [`aria_push_kind`](../../src/angerona/core/config.py#L410) | `str` | `'slack'` | slack \| teams \| ntfy \| webhook |
| [`aria_push_url`](../../src/angerona/core/config.py#L411) | `str` | `''` | channel webhook URL (blank = disabled) |
| [`aria_inbox_enabled`](../../src/angerona/core/config.py#L412) | `bool` | `False` | inbox phishing triage (background IMAP poller) |
| [`aria_imap_host`](../../src/angerona/core/config.py#L413) | `str` | `''` | IMAP server, e.g. imap.gmail.com |
| [`aria_imap_user`](../../src/angerona/core/config.py#L414) | `str` | `''` | mailbox address; password stays in the OS credential store |
| [`aria_inbox_interval_min`](../../src/angerona/core/config.py#L415) | `int` | `5` | how often to scan the mailbox (minutes) |
| [`aria_research_egress`](../../src/angerona/core/config.py#L416) | `bool` | `False` | allow headless research fetches (else browser-surface) |
| [`teams_bot_enabled`](../../src/angerona/core/config.py#L418) | `bool` | `False` |  |
| [`teams_app_id`](../../src/angerona/core/config.py#L419) | `str` | `''` | Azure Bot App ID; secret stays in the OS credential store |
| [`teams_allowed_users`](../../src/angerona/core/config.py#L420) | `str` | `''` | comma/semicolon-separated immutable Teams user IDs |
| [`teams_bot_port`](../../src/angerona/core/config.py#L421) | `int` | `3978` | local Bot Framework messaging-endpoint port |
| [`teams_bot_skip_auth`](../../src/angerona/core/config.py#L422) | `bool` | `False` | runtime-only dev switch; never persisted |
| [`ollama_keep_alive`](../../src/angerona/core/config.py#L424) | `str` | `'30m'` | Full mode lease; Chill overrides this to immediate release |
| [`ui_scale_mode`](../../src/angerona/core/config.py#L431) | `str` | `'auto'` | "auto" \| "fixed" |
| [`ui_scale_fixed`](../../src/angerona/core/config.py#L432) | `float` | `1.0` | honored only when mode == "fixed" |
| [`ui_motion_enabled`](../../src/angerona/core/config.py#L433) | `bool` | `True` | polished panel reveals; OS reduced-motion still wins |
| [`ui_compact_header`](../../src/angerona/core/config.py#L434) | `bool` | `True` | fold header destinations into hover-opening tree menus |
| [`adaptive_scan_pacing_enabled`](../../src/angerona/core/config.py#L435) | `bool` | `True` | pace routine scans when dashboard/host is busy |
| [`auto_scan_on_alert`](../../src/angerona/core/config.py#L436) | `bool` | `False` | opt-in local listener and network posture review |
| [`dashboard_display`](../../src/angerona/core/config.py#L437) | `str` | `'standard'` | "standard" \| "orbital" (optional visual overview) |
| [`dashboard_mode`](../../src/angerona/core/config.py#L438) | `str` | `'classic'` | "classic" \| "flow" (Local SOC workspace) |
| [`holographic_orb_enabled`](../../src/angerona/core/config.py#L439) | `bool` | `True` | minimized-window token + radial service controls |
| [`holographic_orb_x`](../../src/angerona/core/config.py#L442) | `int` | `-1` |  |
| [`holographic_orb_y`](../../src/angerona/core/config.py#L443) | `int` | `-1` |  |
| [`process_baseline_enabled`](../../src/angerona/core/config.py#L446) | `bool` | `False` |  |
| [`spyware_auto_contain`](../../src/angerona/core/config.py#L449) | `bool` | `True` |  |
| [`spyware_scan_native_enabled`](../../src/angerona/core/config.py#L450) | `bool` | `True` |  |
| [`spyware_scan_zero_breach_enabled`](../../src/angerona/core/config.py#L451) | `bool` | `True` |  |
| [`spyware_scan_auto_enabled`](../../src/angerona/core/config.py#L452) | `bool` | `True` |  |
| [`spyware_scan_auto_scope`](../../src/angerona/core/config.py#L453) | `str` | `'full'` |  |
| [`spyware_scan_priority`](../../src/angerona/core/config.py#L454) | `str` | `'above-normal'` |  |
| [`spyware_scan_cpu_percent`](../../src/angerona/core/config.py#L455) | `int` | `70` |  |
| [`spyware_scan_memory_mib`](../../src/angerona/core/config.py#L456) | `int` | `512` |  |
| [`spyware_scan_background_percent`](../../src/angerona/core/config.py#L457) | `int` | `10` |  |
| [`spyware_scan_verify_admin`](../../src/angerona/core/config.py#L458) | `bool` | `True` |  |
| [`breach_auto_isolate_enabled`](../../src/angerona/core/config.py#L459) | `bool` | `True` |  |
| [`breach_lifted_cases`](../../src/angerona/core/config.py#L460) | `list[str]` | `field(default_factory=list)` |  |
| [`spyware_network_enabled`](../../src/angerona/core/config.py#L461) | `bool` | `False` |  |
| [`spyware_memory_enabled`](../../src/angerona/core/config.py#L462) | `bool` | `False` |  |
| [`spyware_beacon_enabled`](../../src/angerona/core/config.py#L463) | `bool` | `False` |  |
| [`spyware_beacon_channel`](../../src/angerona/core/config.py#L464) | `bool` | `True` |  |
| [`spyware_beacon_signal`](../../src/angerona/core/config.py#L465) | `bool` | `False` |  |
| [`spyware_research_urls`](../../src/angerona/core/config.py#L466) | `list[str]` | `field(default_factory=list)` |  |
| [`ugcap_enabled`](../../src/angerona/core/config.py#L467) | `bool` | `False` |  |
| [`ugcap_cadence_hours`](../../src/angerona/core/config.py#L468) | `int` | `168` |  |
| [`ugcap_vault_path`](../../src/angerona/core/config.py#L469) | `str` | `''` |  |
| [`ugcap_key_name`](../../src/angerona/core/config.py#L470) | `str` | `'Angerona.UGCAP.v1'` |  |
| [`ugcap_lockdown`](../../src/angerona/core/config.py#L471) | `bool` | `True` |  |
| [`ugcap_witness_enabled`](../../src/angerona/core/config.py#L472) | `bool` | `False` |  |
| [`ugcap_witness_endpoint`](../../src/angerona/core/config.py#L473) | `str` | `''` |  |
| [`ugcap_witness_certificate_sha256`](../../src/angerona/core/config.py#L474) | `str` | `''` |  |
| [`ugcap_witness_authority_public_key`](../../src/angerona/core/config.py#L475) | `str` | `''` |  |
| [`ugcap_witness_installation_id`](../../src/angerona/core/config.py#L476) | `str` | `''` |  |
| [`ugcap_witness_client_id`](../../src/angerona/core/config.py#L477) | `str` | `''` |  |
| [`ugcap_witness_client_certificate_path`](../../src/angerona/core/config.py#L478) | `str` | `''` |  |
| [`ugcap_witness_client_key_path`](../../src/angerona/core/config.py#L479) | `str` | `''` |  |
| [`ugcap_witness_ca_bundle_path`](../../src/angerona/core/config.py#L480) | `str` | `''` |  |
| [`recorder_witness_enabled`](../../src/angerona/core/config.py#L483) | `bool` | `False` |  |
| [`recorder_witness_independent_host`](../../src/angerona/core/config.py#L484) | `bool` | `False` |  |
| [`recorder_witness_endpoint`](../../src/angerona/core/config.py#L485) | `str` | `''` |  |
| [`recorder_witness_certificate_sha256`](../../src/angerona/core/config.py#L486) | `str` | `''` |  |
| [`recorder_witness_authority_public_key`](../../src/angerona/core/config.py#L487) | `str` | `''` |  |
| [`recorder_witness_installation_id`](../../src/angerona/core/config.py#L488) | `str` | `''` |  |
| [`recorder_witness_client_id`](../../src/angerona/core/config.py#L489) | `str` | `''` |  |
| [`recorder_witness_client_certificate_path`](../../src/angerona/core/config.py#L490) | `str` | `''` |  |
| [`recorder_witness_client_key_path`](../../src/angerona/core/config.py#L491) | `str` | `''` |  |
| [`recorder_witness_ca_bundle_path`](../../src/angerona/core/config.py#L492) | `str` | `''` |  |
| [`recorder_witness_archive_mib`](../../src/angerona/core/config.py#L493) | `int` | `16` |  |
| [`adversary_combat_enabled`](../../src/angerona/core/config.py#L499) | `bool` | `True` |  |
| [`adversary_combat_mode`](../../src/angerona/core/config.py#L500) | `str` | `'maximum'` | contain \| aggressive \| maximum |
| [`adversary_combat_min_severity`](../../src/angerona/core/config.py#L501) | `str` | `'LOW'` | LOW \| MEDIUM \| HIGH \| CRITICAL |
| [`adversary_combat_block_network`](../../src/angerona/core/config.py#L502) | `bool` | `True` |  |
| [`adversary_combat_quarantine_files`](../../src/angerona/core/config.py#L503) | `bool` | `True` |  |
| [`adversary_combat_process_action`](../../src/angerona/core/config.py#L504) | `str` | `'terminate'` | suspend \| terminate |
| [`adversary_combat_isolate_host`](../../src/angerona/core/config.py#L505) | `bool` | `True` |  |
| [`adversary_combat_activate_honeypots`](../../src/angerona/core/config.py#L506) | `bool` | `True` |  |
| [`adversary_combat_isolation_threshold`](../../src/angerona/core/config.py#L507) | `int` | `3` |  |
| [`require_signed_aar`](../../src/angerona/core/config.py#L514) | `bool` | `True` |  |
| [`entropy_pool_enabled`](../../src/angerona/core/config.py#L518) | `bool` | `False` |  |
