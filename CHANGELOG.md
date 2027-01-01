# Changelog

## 1.17.8 — Module recovery, health review and evidence search (2026-12-31)

- Add **Review** to the Modules panel and show causes and next steps in
  the Capability Center. Keep overdue workers visible even with a high
  last-reported health score.
- Keep one pending replacement per retiring worker, report prolonged
  retirement, and verify sustained progress before clearing restart debt.
- Count malformed evidence separately, bound ingestion batches, roll back
  failed transactions and page search results on a consistent snapshot.
- Add aggregate worker measurements to Core runtime metrics. Long tests
  can require stable worker generations and record gaps between readings.
- See the [operator guide](docs/releases/v1.17.8.md) and
  [validation evidence](analysis/validation-1.17.8/README.md).

## 1.17.7 — Adaptive pacing and continuous stability checks (2026-12-31)

- Show the cause of routine slowdowns and recovery in the dashboard footer.
  Distinguish missing feedback, disabled pacing and paused monitoring.
- Expire old CPU and memory readings before accepting new feedback. Keep
  free memory and RAM percentage on separate clocks. Reject late System
  Pulse results.
- Require every scheduled observation for 8-hour, 24-hour and 7-day runs.
  Save hourly checkpoints and reject stale or inconsistent queue and GUI data.
- Record peak GUI timing, CPU and I/O coverage and end-of-run resource
  changes. Preserve the peak budget verdict after a spike subsides.
- See [operator notes](docs/releases/v1.17.7.md) and
  [validation scope](analysis/validation-1.17.7/README.md).

## 1.17.6 — Encrypted transfer review and process evidence (2026-12-30)

- December 31 follow-up. Connect the Review button when the dialog is created,
  refresh the audit view after rejected files and check all selected files
  for changes through the end of scoring and process matching.
- Give the four Windows Python jobs 90 minutes for setup, the full suite
  and cleanup. The Python 3.10 tests alone took over 72 minutes in
  [CI run 312](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52796408669).
- Review completed transfers in Flow Dashboard with normalized data or
  paired Zeek connection and TLS logs. Show policy exceptions, unmatched
  rows and corroborating local Sysmon observations separately.
- Require unique, current signed network observations for process matches.
  Bind the native XML to the original Sysmon Event ID 3 record and its
  log generation. Treat imported files as untrusted. Keep audits to summaries.
- Use complete, timed byte intervals before and after an unauthorized read
  to recognize shorter transfers. Reset on lost evidence and avoid assigning
  process totals to the last observed peer.
- Publish [the new blind transfer replay](analysis/validation-1.17.6/README.md)
  with all 77 misses, the unchanged false alarm and the scorer correction.

## 1.17.5 — Transfer evidence, host load and STOP controls (2026-12-30)

- Space out routine scans and dashboard refreshes when CPU or memory
  pressure rises. Keep critical event delivery and STOP responsive.
- Require a checkbox, an explicit unlock and a separate stop action on the
  dashboard, tray and detached engine console.
- Keep process counters attached to signed network events. Correlate
  smaller encrypted transfers with recent unauthorized sensitive access.
  Report when there is no usable encrypted counter telemetry.
- Add a read-only transfer policy checker for completed flow metadata.
- Check device-qualified advertising IDs and direct DesktopEditors launches.
- Publish [native file evidence, blind replays and the rejected first pass](analysis/validation-1.17.5/README.md).

## 1.17.4 — Detection coverage and Red Team evidence (2026-12-30)

- Recognize more document applications and script hosts using structured
  process fields. Reject lookalikes and command-line mentions.
- Check explicit cleartext advertising-ID aliases and typed UUIDs, omit raw
  identifiers and skip unexpanded templates, empty and opted-out values.
- Accumulate subsecond encrypted traffic samples over a full measurement
  interval. Keep the six-interval warmup and existing alert thresholds.
- Retain campaign and execution IDs in signed Red Team verdicts. Exercise
  repeated steps and verify file observations through the signed recorder.
  Wait for already accepted recorder writes within the existing report deadline.
- Publish the [blind replay and limitations](analysis/validation-1.17.4/README.md)
  and put the video, downloads and capabilities ahead of release news.

## 1.17.3 — Version badge, source updates and Apple Silicon CI (2026-12-29)

- Show the running version and update phase in a glass badge at the
  top left. Use the badge to check GitHub, review an update or inspect
  why it needs attention.
- Keep background download and automatic restart opt-in. Distinguish a
  prepared candidate, a queued review and a supervised Windows install.
- Allow the tracked 76 MB promotional video through source preparation,
  activation and recovery with a limit specific to that file. Recognize
  the updater's own bounded ledger and lock during storage review.
- Run the Apple Silicon platform and native installer checks in separate
  environments on one macOS 26 runner. Retain the Intel installer job.
- Read the [one-time upgrade steps](docs/github-updates.md#moving-from-1172)
  and [release notes](docs/releases/v1.17.3.md).

## 1.17.2 — Isolation status, subscriber timings and module recovery (2026-12-29)

- Show network isolation status in Respond and status reports. Treat
  isolation as unverified in Source Observe and when current enforcement
  authority cannot be confirmed.
- Report p95 and p99 callback durations for the latest 256 completions
  per EventBus subscription, including failed callbacks.
- Cancel queued watchdog restarts when STOP closes startup. Exercise
  crash limits, cooldowns, stalls and unrelated worker progress.
- Move the droplet from the dashboard to **Settings → General**. Search
  for **Blood** to find the current engine and the session toggle.
- Keep **Use experimental Blood** immediate and limited to the current
  session. Python remains the default and fallback for Flow counts.
- See [source setup and status indicators](docs/releases/v1.17.2.md).

## 1.17.1 — macOS Observe and native Blood trial (2026-12-29)

- Add opt-in macOS support for In-Memory Flight Cache, AI Model Integrity
  Guard and Scheduled AI Security Briefing. Keep Windows behavior and
  separate platform permissions.
- Compare the same Flow counter in Python, WebAssembly and native Blood in
  a developer benchmark. Keep native code out of the dashboard.
- See [setup, measurements and limits](docs/releases/v1.17.1.md).

## 1.17.0 — Flow rates and experimental Blood telemetry (2026-12-29)

- Count EventBus publications over one and ten seconds independently of
  retained event history. This removes the 40 events/second display ceiling.
- Show recorder queue and rejection counters when available. Retire the
  estimated pipeline delays and synthetic drop counter.
- Offer an optional Blood WebAssembly counter for Flow. Hover over the status
  bar droplet for its state or click to change engines for the session.
  Python remains the default and fallback. Protection decisions stay in Python.
- See [setup and validation](docs/releases/v1.17.0.md).

## 1.16.4 — Ollama startup compatibility (2026-12-29)

- Check registered Ollama directory names with the Windows path API on
  Python 3.13 and retain the earlier API on Python 3.10 through 3.12.
  Exercise valid and reserved names with deprecations treated as errors.

## 1.16.3 — scan and recovery fixes (2026-12-29)

- Reconcile restored containment across the queue and report. Wait for a
  signed receipt before offering to lift lockdown.
- Carry partial and cancelled scans consistently through the UI, export
  and case. Skip optional Defender work after a local cancellation.
- Report temporary file inventory and inspection gaps in module health.
  Preserve the last YARA feed cursor for retry.
- Keep tour navigation accessible when resizing, support Back and Escape
  and release closed tours. Refresh the operator references.

## 1.16.2 — homelab maintenance (2026-12-29)

- Link the breach report to the correct SOAR row, startup entry and fresh
  folder scan. Reopen reviewed timelines from Forensics. Update the Help
  tour for both dashboard layouts.
- Preserve per-target outcomes, quarantine undo and restart uncertainty.
  Refuse stale confirmations and hold case closure for pending responses.
  Attach qualifying late beacons as context for the same process only.
- Isolate worker failures, preserve shutdown requests, and restore selected AI
  modules when Full overlaps a temporary scanner wake.
- Refresh changed Capability Center cells, keep bulk changes out of search,
  and show device collection gaps without losing existing approvals.
- Reject redirected source dependencies and bound model metadata depth.
  Keep manual update requests busy during the daily-check handoff.
- Restore read access for pinned recovery files and offline integrity markers.
  Exercise Windows policy and recovery logic with isolated test fixtures.
- Include the [source changes since 1.16.1](docs/releases/v1.16.2.md) and
  [validation results](analysis/patch-validation-1.16.2.md).

## 1.16.1 — source-session STOP and optional controls (2026-11-16)

- Separate admitted ordinary-user Windows source STOP from signed, enrolled
  installed-service control. Source coordination grants no privileged authority
  and does not resist an attacker already controlling the same user or kernel.
- Carry captured source state and exact inherited epochs across the canonical
  launcher/readiness bridge.
  Accepted STOP inhibits that family's automatic recovery; explicit singleton
  ownership is required to admit a fresh epoch. Inherited old-family windows
  cannot silently follow a newer source session.
- Share one modeless dashboard STOP/tray Quit window, initially unlocked. Optional
  Lock STOP prevents accidental use; unlocking and confirming Stop are separate.
  This UI lock is not OS tamper protection or installed-service authorization.
- Retire exact owned process generations, private child Jobs and retained workers.
  Continue independent cleanup attempts after a component fails; missing native
  signal/close proof remains incomplete. Preserve unrelated Python applications,
  shared AI servers, downloaded models, preferences, alerts and evidence.
- Bound authenticated session/retirement storage. Reclaim only records with
  authenticated retirement and exact closing-Core exit proof; preserve unknown
  state. Read-only source presenters retire only themselves on accepted STOP or
  verified newer-family supersession.
- Make current readable-manual source notes reproducible through the exporter.
  Preserve the historical **1.15.0 / 9 November Word/PDF edition** and its body;
  current workflows and limits are in the [1.16.1 source companion](docs/releases/v1.16.1.md).

## 1.16.0 — network performance and maintained-tool updates (2026-11-15)

- Add a bounded cross-platform connection-speed estimate to System Pulse. It
  runs after startup and hourly, identifies the active interface type, and shows
  download/upload Mbps with live utilization percentages in the CPU performance
  card and detail view.
- Add an opt-in daily lifecycle for eight fixed canonical GitHub tool
  repositories. Reviewed managed scanners can be prepared and metadata-tested;
  inert data updates create immutable review requests; external products are
  monitored without silently replacing their servers or agents.
- Update the bundled Zero Breach Toolkit to reviewed v3.0.2 with its exact
  upstream asset, license, notices, signature material and SHA-256 pin. Preserve
  the recognized prior installation for rollback review and self-test the new
  managed copy in a supervised process.
- Document network egress, transfer bounds, configuration controls and the
  distinction between speed capacity, utilization and protection posture.
- Preserve Windows Protect versus macOS/Linux Observe or Detect boundaries.
  Passing a metadata self-test does not authorize a host scan or arbitrary
  upstream execution. See the [1.16.0 source-preview notes](docs/releases/v1.16.0.md).

## 1.15.1 — security maintenance and third-watchdog modes (2026-11-13)

- Offer an optional macOS support pack during guided macOS setup. Nothing is
  downloaded without consent; declining is remembered. The pack, published
  separately as Ag3nt47/Angerona-macOS-Support, adds seven macOS-only
  observe/detect modules that compensate for Windows-only capabilities and Mac
  counterparts of the Windows operational scripts. Every file is pinned by
  `release/macos-support-pack.json` and verified before installation. Its
  modules are unsigned, so they load only when the module folder matches the
  pin exactly, through the development override, with a reduced-security
  notice at every start. Manage it with `tools/macos_support_pack.py`.
- Add an explicit Intel macOS 13 unsupported developer/Observe install path.
  The guided launcher detects Ventura, reuses or prompts for host prerequisites,
  derives the compatible hash-locked wheel set, and builds pinned cryptography
  50 and YARA-X 1.19.0 from verified source for deployment target 13. Launchers
  retain a visible unsupported marker and never claim installed Protect authority.
- Keep the macOS source quickstart open while Intel Command Line Tools and
  Homebrew prerequisites are completed, and open Apple Software Update directly
  when the reviewed macOS 14+ runtime requirement is not met.
- Apply the reviewed recovery, source-update, authentication, alert and memory
  detection hardening described in the dated 29-item review below.
- Bundle the native third watchdog with an optional ordinary-user unsigned mode,
  off by default, explicit reduced-protection status and real heartbeat evidence.
- Require explicit signing and protected own-image enrollment before installed
  console or SCM supervision; signing alone grants no other service authority.
- Add Watchdog settings, exact-image signature indicators, safe selected-file
  inspection and untrusted signing-update requests. No source UAC or trust import.
- Retain unknown native handle/provider cleanup under a sticky quarantine;
  bound streamed observer source admission and keep independent unsigned
  recovery explicitly unavailable. A real signed positive deployment remains
  unaccepted by this maintenance review.
- Gate optional monitor native work on successful worker start through a single-use
  event; hold an uncertain owner while other Core workers continue. Queue scanner
  GUI quit only after authenticated STOP and successful cleanup.
- Ignore only transient Ready/Running/Queued changes in complete selected task
  records; preserve collected definition changes, unknown states, raw baselines
  and existing alerts. Ambiguous scheduled-task collection remains unknown.
- Include an explicit UTF-16 terminator in native atomic rename buffers without
  changing counted filenames or weakening custody. Preserve phase-specific OS
  errors and select one scalar Go compiler path for native builds.
- Recognize bounded harmless Python prefixes during maintenance ownership checks
  without treating -c commands or unknown entries as owned workers.
- Explain AI provider installation-custody failures accurately; required unverified
  write protection remains FAIL and does not establish malware or compromise.
- Put current source companions ahead of the preserved older Word/PDF manual
  body in the readable manual. No newly rendered 1.15.1 Word edition is claimed.
- Preserve the limitations and dated evidence in the
  [1.15.1 version notes](docs/releases/v1.15.1.md).

## 1.15.0 — community workspaces and security maintenance (2026-11-09)

### Security worklist review candidate (2026-11-13)

- Bind source archive staging to reconstructed Git tree objects and the exact
  file/blob inventory; hold historical-HEAD recovery when managed source lineage
  is present or uncertain. Canonical GitHub remains the supplier.
- Check all 55 recovery-profile members, manifest bytes and four launcher pins
  before publication; use fresh private bytecode paths on normal source startup.
- Harden local control custody, STOP/restart admission, bounded corrupt-state
  recovery, ring cursors and publish-before-ACK peer delivery.
- Add mutual IPC admission, persistent mobile PIN attempt limits, verified IMAP
  TLS, advisory inbox deduplication and exact expiring alert acknowledgements.
- Recognize executable-writable memory despite Windows protection modifiers,
  retain full raw flags and keep process-identity/response gates unchanged.
- Constrain model/feed rendering and reviewed background commands; harden Ollama
  model/package admission and retire broad legacy installation/kill helpers.
- Hold the dormant syscall bridge before packaging helpers or direct native
  compilation; preserve its defective historical implementation for review.
  Normal suite packaging and its explicitly degraded fallback are separate.
- Hold unsafe POSIX binary installation and new Windows deception mutations
  before effects; existing source setup and exact static monitoring remain
  separate capabilities. Held actions do not count as working protection.
- Accepted final offline selfcheck: 29 phases passed, 70 module passes and 16
  explicit module skips. Hosted CI, exact-revision live acceptance and the
  remaining architectural/native gaps retain their separate status. See the
  [29-item patch and residual exposure report](docs/releases/security-worklist-review-2026-11-13.md).

### Native third watchdog (2026-11-13; development build)

- Add a standalone Windows amd64 Go `watchdog3.exe`, with no Python runtime
  dependency, its own native process lifetime and a reproducible build record.
- Use the actual installed `AngeronaProtection` SCM service contract. The
  frozen application rejects a direct `--chill` launch, and its service graph
  deliberately has no legacy Python heartbeat pair. No entry, package, UAC or
  restricted-service admission guard was weakened to make recovery work.
- Verify the fixed service registration/account/SID/DACL, pinned image and
  retained native process identity. Only failed stopped services are eligible
  after grace; clean Windows exit code zero always stays stopped, even when a
  stale service-specific error remains. Pending/paused/unknown states block
  duplicate starts. There are no install, reconfigure, stop or terminate actions.
- Honor authenticated administrator STOP/epoch and the existing legacy format,
  recheck STOP and service state immediately before `StartService`, persist
  bounded authenticated pressure/backoff, and continue at a 60-second ceiling.
  Full or invalid alert outboxes preserve evidence and report gaps without
  permanently disabling otherwise approved recovery. Uncertain resource
  retirement holds further allocation rather than claiming cleanup succeeded.
- Add closed schema-2 installed configuration, separate native runtime/key
  custody, optional read-only Python status/alert adapters and a cached UI row.
  Source runs never auto-start the native binary. Public CI/release preparation
  produces unsigned artifacts; trusted publisher signing, final-byte pins and
  independent installer registration remain required for deployment.
- Go validation: 63 top-level tests and their subtests passed; one opt-in exporter
  skipped in the normal run. `go vet` and the legacy native console/STOP tests
  passed. The built executable ran with no Python on PATH and a nonexistent
  PYTHONHOME. The revised Python integration/frozen-entry cohort passed 74 tests;
  147 further Go/Python interoperability, recovery and release-policy cases passed.
  No live service activation, registration, signing or authority provisioning
  was performed. See `frz/watchdog3/README.md` for the supported contract.

### Restart-loop follow-up (2026-11-12)

Windows/Python 3.12 offline validation (2026-11-12): 151 unique focused
cases passed. The full run recorded 16,234 passed, 68 skipped and two
failures: an unchanged native beacon fixture read its JSON before the writer
closed, and an unchanged PowerShell logging fixture exceeded its 60-second
timeout. Both positive beacon tests now verify watcher retirement before
parsing, preserving their event, PID and engine-alive assertions. The complete
beacon file and exact PowerShell test then passed together (71 cases, exit 0),
with the PowerShell test and timeout unchanged. The full suite was not repeated
after this fixture-only synchronization fix.

Scoped Ruff 0.16.0, the 48-file recovery manifest and launcher pins, and
documentation-drift checks passed. These results do not establish live or
elevated host behavior; no STOP authority was provisioned or dead-man hold armed.

- Priority-sensor relaunch now actually triggers: the restart-pressure hint
  the watchdog sets for a relaunched Core was removed by the sidecar
  environment allow-list before it reached the Core.
- The crash sweep skips junctions and other reparse-point entries observed
  under the temp directory.
- The startup-recovery manifest and launcher pins match the hardened files
  again, so the source launcher's verifier no longer sees them as drift.
- Record the outline for the unbuilt third (Go) watchdog in
  `frz/THIRD_WATCHDOG_OUTLINE.md`.
- Forensic vault on Python 3.10 and 3.11: the evidence-directory pin compared
  a 128-bit native file identity with the narrower values `os.stat` reports
  before Python 3.12, so every capture was refused there. The pin now compares
  the same handle in that interpreter's widths. Verified on Python 3.12 with a
  forced legacy comparison; not run on 3.10 or 3.11 locally.
- CI: the Python 3.11 job gets the 75-minute limit Python 3.10 already has.
- Test fixture only: the native Ollama retirement test with an already-exited
  server now waits for that server's own console host to leave the Job before
  retirement starts. On hosted Python 3.11 and 3.13 it left between the cut
  and termination, and retirement correctly failed closed. Product behaviour
  is unchanged: a member leaving in that window still reports incomplete.

### Restart-loop and STOP hardening (2026-11-11)

Full local suite run on Windows (16,200 passed; six host-dependent failures
reproduced on unchanged code or passed on rerun). Not run against a live or
elevated instance.

- Watchdog alerts: the peer watchdog's supervisor events, including an
  unexpected Core stop, are written to an authenticated outbox and published
  by the Core when it returns. They were previously dropped.
- STOP: after a one-time elevated setup, STOP and resume require Windows
  administrator approval. Commands are signed, stored where only
  administrators can write, and a STOP captured before a resume no longer
  verifies. Hosts that have not run the setup behave as before.
- Restart loops: unexpected stops are counted over 10 minutes, one hour and
  one day and escalate to a High, then Critical alert. Under sustained
  pressure SAFE_MODE pauses for 15 seconds instead of 120, and the relaunched
  Core starts Process Monitor, Persistence Sweep and File Integrity Monitor
  first. Each relaunch reports the minimum unobserved interval.
- After an unexpected Core stop the watchdog records a bounded, read-only
  sweep of new processes, their remote endpoints, recent temp-folder scripts
  and executables, and the autorun values.
- Optional network hold, off by default: with an administrator-signed policy
  and an elevated watchdog, remote traffic is blocked while the Core stays
  down past a chosen threshold and released when it returns.
- Recovery: logon tasks restart up to Task Scheduler's limit of 999 instead of
  3; an installer step sets Windows service failure actions for
  `AngeronaProtection`.
- `tools/Stage-AngeronaAutoLogger.ps1` stages a boot-time process trace owned
  by Windows. Dry run by default; Angerona does not read the trace yet.
- Watchdog monitor: a Protection group shows STOP protection, restart
  pressure, the network hold and Windows service recovery in plain language.
- Test fixes: Red Team preflight and journal tests follow the serial-probe
  time budget, the live GUI test matches the isolated probe command, launcher
  tests use an absolute path, and two autonomy fakes accept the new argument.

### Live triage follow-up (2026-11-11; initial validation scope)

Initially these source changes passed Python syntax checks only; focused and
full gates had not run. Later Windows offline results for the combined tree
are recorded above; live and elevated behavior remains unverified.
Findings: `analysis/hardening-v1.15-2026-11-11-live-triage.md`.

- Packet Sniffer: allow worker startup before the capture window and give the
  module first-cycle/work budgets longer than one capture cycle. The 30-second
  defaults expired before any capture could finish, so the Watchdog replaced
  every generation about 34 seconds after launch.
- Alert volume: repeat an identical Forensics "capture held" reason at most
  every 15 minutes with a repeat count; repeat a Counter-Agentic inference-port
  alert for one process generation, peer host and role hourly; repeat a Memory
  Injection Scanner report hourly when a sweep finds only regions already
  reported for that generation. New generations, peer hosts, roles and regions
  report as before.
- Black Box: a separate 45-second not-responding budget applies only before
  the first event-loop beat; the 5-second threshold is unchanged afterwards.
- File Integrity Monitor: default Documents/Downloads roots come from the
  Windows known-folder record, so a redirected profile folder is watched.
- Ollama: the explicit startup wait is 90 seconds, 30-120 through
  `ANGERONA_OLLAMA_STARTUP_SECONDS`. `Start-Angerona-With-Ollama.bat` verifies
  the publisher signature, optionally upgrades through winget, starts Ollama on
  loopback and waits for its API. `-FixHostBinding` replaces a stored wildcard
  `OLLAMA_HOST`, which exposes the unauthenticated API to the network.
- SpywareGuard: an identical configuration-exposure finding (unquoted service
  path, startup entry in a transient directory) repeats every six hours
  instead of every five-minute sweep. Response-eligible and active findings
  keep the five-minute window. No test was added for this change.
- Kernel-Boundary Posture Ledger: an unchanged posture risk repeats its High
  alert every six hours, or at once when the risk set or a measured field
  changes. Every observation is still signed into the ledger and reflected in
  health. No test was added for this change.
- Resilience Supervisor: a supervised component found dead or suspended with
  no authenticated stand-down is now reported at High instead of Info. Crash,
  forced termination and suspension are not distinguished; restart behaviour
  is unchanged.
- README: project description, status badges and primary links first; the
  current-development status follows installation.

### Release entries

- Final staging removed one surplus terminal blank line from each of two new
  community-tool tests. ASTs, including line attributes, are unchanged; focused
  compilation and Ruff checks passed. The recorded full 1,581-file byte/hash
  result remains the dated pre-format snapshot, not a new post-format full gate.
- Add Suggested GitHub tools with explicit install/uninstall, constrained data
  adapters, per-tool self-checks, separate editable source copies and credits.
  External platform entries do not install upstream servers/agents or gain
  response authority. Preserve explicit Zero-Breach uninstall intent.
- Add Rules & Playbooks: pinned source discovery, batch drafts, guided X/O
  tactics, exact-draft checks, activation, disable and rollback. Community YARA
  and declarative SOAR runtime switches default off; existing response policy,
  original evidence and exact native target checks remain mandatory.
- Separate the Red Team tool window and fixed inert probes from Core's plan,
  detector enrollment, report keys and response authority. Bind IPC and queued
  work to the exact owner generation; retain native Job and marker custody.
- Add the interactive Suite Map with cached module, EventBus, drive/device and
  endpoint relationships. Distinguish architectural links, observed activity,
  losses and omissions from delivery, liveness or protection proof.
- Place the title, posture and Current Assessment above one grouped control
  row. Narrow windows scroll horizontally with Tab focus reveal; STOP remains
  fully labeled outside that viewport at the right edge. Preserve readable
  primary/SpywareGuard text and exactly-once action dispatch. The single-row header
  cohort passed 108 inert Qt cases. Earlier 91/205/265-case results overlap;
  the earlier unreproduced STOP-fixture failure remains separately recorded.
- Streamline the dashboard, SpywareGuard, Red Team, Suggested tools and Rules
  workspaces. Function accents mark monitoring/inspection blue, analysis/research
  violet, configuration/recovery amber and controlled response red, without
  replacing status/severity colors, permission checks or the single header row.
  Keep progress, hits, warnings and primary actions visible; fold secondary
  help/provenance. Preserve operator collapse choices during polling. The
  overlapping UI cohorts recorded 341 passes/four fixture failures, then five
  passes/one stale-caption failure, then the final focused case passed; all
  corrections after the first run were test-only. These are inert UI checks.
- Restore the Qt dashboard before optional orb motion. Add two bounded display
  attempts, closed private diagnostics and a nonmodal Retry display/Safe STOP
  notice. Preserve operator hide/STOP and saved preferences. Recheck Chill at
  initial staged startup admission; retain explicit wake and maintenance paths.
  Clarify held versus selected modules. The 205-case focused Qt/Chill cohort
  overlaps earlier routing checks and is separate from fresh live acceptance.
- Resolve source activation/publication storage through the actual Windows user
  token even under a synthetic helper profile. Keep background custody failures
  nonzero and logged without modal dialogs. Hide nested scanner/PowerShell
  consoles in the authenticated first-party worker without changing engine pins.
- Track standalone tool startup failures and pending/written/held private
  receipts through owned background work and STOP. Cache complete Black Box
  health rows, preserve selection/scroll and label invalid retained snapshots;
  these are diagnostic/UI improvements rather than sensor-success evidence.
- Separate a shared absolute 90-second source/bootstrap budget from 15 seconds
  of admitted Qt startup, under a 105-second whole-attempt cap. Retain both source
  checks, native admission and STOP fences. Bound advisory stderr records and
  persist their closed projection through the real writer with counted omissions.
  Optional query diagnostics cannot block mandatory cleanup; final receipt
  admission precedes shutdown quiescence. The 118-case inert startup cohort and
  two-case native execution/retirement gate passed; neither is a catch-rate test.
- Coalesce repeated alert-table resize/style requests, cache bounded intrinsic
  measurements and skip unchanged geometry writes. Preserve explicit fitting,
  optional columns, sort/content/style invalidation and selection. This does not
  establish the cause or resolution of an earlier live GUI delay.
- Preserve the first typed Red Team startup terminal before writer shutdown and
  retain known/unknown stop-request context in bounded private receipts. Convert
  nonempty history rows to JSON lists at the producer; keep strict IPC validation.
- Supply the required monotonic clock to production process-probe admission.
  Keep native identity, Job, prepared-plan and process-cap checks. Record bounded
  process-step counts, first failure phase and exception class without raw errors
  or a false claim that an empty bound-PID list proves no child was created.
  The earlier focused inert cohort passed 155 cases; a separate alerts cohort
  passed 55. These overlap earlier results and are not detection-rate evidence.
  Full Ruff and 1,577 in-memory syntax checks passed for the recorded snapshot.
  Controlled live results and the genuine Shark T1041 network-response gap remain
  separately reviewed; no all-pass or general attack-coverage claim is made.
- Pass the original validation-canary proof explicitly at the initial Combat
  lease; initial admission does not borrow ambient thread-local proof. Preserve
  original target, source, lease and response-policy checks. The Combat cohort
  passed 252 tests, with one expected skip and two deselected; all 24 new cases
  are included in that total, not added to it. A fresh authenticated APT run
  verified 37/37 controlled containment checks, with original native process
  commits before natural exit. Native-analytic credit is 0/37; this is simulation
  validation, not a general catch rate. The genuine Source Observe network-
  containment gap stays open in this preview.
- Let native SpywareGuard finish after the exact optional-tool free-space hold
  when no toolkit operation started. Keep the Zero-Breach 3 GiB reserve plus
  working allowance unchanged. The first validation helper failed before test
  bootstrap and ran zero tests. The corrected cohort passed 162 cases, with one
  failure caused by the private harness denying a bounded inert fixture and seven
  deselected. The exact failed node then passed after allowing only that fixed
  inert fixture; all 15 new
  cases had already passed. The earlier failed/partial scan remains retained. A
  fresh combined run ended in 47:49 within its one-hour budget; the toolkit
  returned findings (exit 2), not a timeout. Native completed in 14.5 s with explicit
  gaps; every toolkit reader retained unchecked areas. One historical HSTS trace
  overlaps the native advisory, alongside two contextual references; these do not
  prove execution/infection or grant response authority.
- Fit the Red Team window to available frame/client space on first show. Keep
  full readiness/warning text and Launch/Stop fixed while the middle and tall
  secondary pages scroll. Preserve later operator sizing and hide/close fences.
  The private 42-case UI gate and canonical-import 62-case gate passed; their
  cases overlap and are not a combined total or production-pixel acceptance.
- Preserve a completed native reader's workflow contribution when its detailed
  percentage becomes unavailable. Keep original stage counts, per-reader
  unknowns and coverage gaps; do not clamp the overall percentage to its old value.
- Keep complete header captions at their styled semantic budget using fractional
  font-width measurement; genuinely undersized controls still elide. For a known
  ready dedicated Spyware view without bound scan evidence, show the selected
  next-run budget instead of generic status-operation elapsed/time limits.
  Bound, held, partial, unknown and standalone timing remains unchanged.
  Separate private header81/81 and scan-presentation64/64 gates passed; the
  canonical-import30/30 gate passed after integration. These scopes overlap.
- Final frozen-code checks passed Ruff and 1,581 in-memory syntax checks with
  zero missing/failed files. Both whitespace-diff scopes and the unchanged
  48-input recovery manifest/bootstrap checks passed in their separate scopes.
  Private bootstrap failures and their targeted harness-only correction remain
  retained. Fresh UI observation and refreshed manual/media remain separate gates.
- Verify default normal Windows layouts after those fixes: full STOP/SELF-TEST
  captions and ready Spyware timing at the selected one-hour budget, without
  resize/maximize. The final session exited normally; 13 retained native
  generations retired, 12 source anchors were released, and all 161 saved
  preferences were byte-identical. This UI check started no new scan/drill.
- Harden opt-in encrypted Forensics with exact original native birth, retained
  read/query custody, bounded ciphertext and explicit plaintext export. Poison
  a failed AEAD frame attempt so later retries/receipts cannot reuse its nonce.
- Preserve AMSI's original native provenance without inventing pre-execution
  interception or response authority. Retain Signal invocation/executable custody,
  distinguish local CLI execution from recipient delivery, and preserve digest
  batches across failed sends. Harden SentinelLens stop/admission/snapshot recovery.
- Refresh operating guides, current manual indexes and 20 synthetic DEMO
  artifacts: 18 PNGs plus actual-themed 70-second application and 18-second
  community GIF tours. Capture fingerprints bind the reviewed source and style.
  Media QA also prompted top-aligned Suggested actions and balanced, resizable
  Auto Adapt columns with complete selected details; neither changes authority.
  Focused/static/native execution checks retain separate scopes; fresh full
  drills or combined coverage are not implied by them. Prepublication checkpoint
  (9 November 2026): guarded publication and all required exact-commit
  [GitHub Actions checks](https://github.com/Ag3nt47/AngeronaSuite/actions) remain
  release gates; this entry does not claim they have passed.
  [Source review and remaining gaps](analysis/hardening-v1.15-2026-11-09-community-workspaces.md).

### Earlier 1.15 maintenance — milestone introduced 29 October 2026

- 3 November. Show a pending count on the dashboard mail icon. Hover over a
  notification to preview it and click to open its own prompt. Rotate Current
  Assessment through review priorities and keep confirmed cases visible.
- Mark failed threat assessments unavailable and retained warnings stale.
  Scope the normal card to recent active HIGH/CRITICAL detections. Keep stale
  warnings visible until a fresh assessment arrives and confirmed breaches
  visible while their case remains active.
- 2 November: rework Auto Adapt with responsive before/after review, adjustable
  presets, transaction history and authenticated firewall rollback. Keep approval
  bound to the exact current plan and expose incomplete audits.
- Move Auto Adapt's signed history reads off the GUI thread into its existing
  coalesced reader. Refresh Activity updates transactions too; failed reads keep
  prior rows with visible errors. Preserve selections and operator edits, reject
  stale reopened results, and fix the Exceptions refresh button's false error.
- Stream CI test IDs and bounded wrapper stages; update stale modeless-window
  and response-custody fixtures. Add query-only inventory ownership observations
  with complete native Job membership and strict cleanup holds.
- Remove duplicate ordinary canary scope work while keeping mandatory current
  validation and exclusive handoff checks. Reject inapplicable process requests
  before authority work; preserve evidence freshness and explicit contracts.
- Support concurrent investigation workspaces with native window controls and
  F11 fullscreen; retain actual workers through close and reject stale callbacks.
- Show measured Spyware Scan task, file, reader and workflow progress. Separate
  its one-hour default budget from standalone runs. Preserve incomplete coverage
  and expose bounded complete-report Copy and Export.
- Restore only Settings' owned nonsecret environment values after a failed
  save, preserving unrelated updates and credential scrubbing. Bound crash
  capture and hold automatic recovery when traceback evidence is incomplete.
- Require original producer proof and actual target custody for response;
  expose optional per-session administrator consent in eligible signed Windows
  deployments. Refresh the manual, security report and demo.
- Bound optional legacy remediation-audit entries to 64 KiB of complete logical
  UTF-8 fields and fixed scalar accounting before INSERT. Reject custom binding
  paths that can change measured values; preserve accepted signatures and
  separate durable terminal/recovery writers. Expose rejected and uncertain
  optional writes in instance counters, console/status and remediation summaries
  without granting response authority or adding a startup capacity gate.
- Separate known-success recorder commits from insertion retry and dead-letter
  fallback. Capture revision identifiers before commit, publish committed
  high-water before pruning, and contain separate maintenance rollback without
  duplicating saved events or changing replay counts. Ambiguous commit errors,
  failed rollback and physical storage quotas remain separate limits.
- Require authenticated committed application receipts before Posture marks a
  finding PATCHED or emits verification proof. Preserve native observations
  when journal closure fails; reject uncommitted or inconsistent evidence.
- Count all three receipt writers toward existing prefix retention, with
  capability retirement after commit and separate best-effort maintenance.
  This is row retention, not a physical-byte or cross-restart quota.
- Remove synchronous disk spill from full recorder admission lanes. Count
  rejected recorder deliveries without blocking publishers; preserve admitted
  originals and distinguish nondurable gap counters from worker availability.
  Fence stop/restart generations and remove only retired wake tokens before
  reporting a completed queue drain.
- Qualify port-only Counter-Agentic leads as observations and SOAR burst counts
  as advisory aggregation. Preserve severity, thresholds, genuine active-event
  contracts, evidence and response-authorization boundaries.
- Map all three existing normal-log controls into Full Setup with their types,
  bounds, defaults and help; preserve logging behavior and validation.
- 1 November: bound normal Python/Qt messages and per-file/process-role logging
  admission; expose Block/Allow/change and pending live-apply states while
  preserving existing bytes and startup availability. Native/external writes
  and upstream allocations are outside these application limits.
- Refuse ineligible AI service requests before full model hashing while keeping
  final trust, hash TTL and transport admission unchanged; report cached stages
  without treating inline callbacks as isolated module cost.
- Distinguish mixed historical test runs from supervisor event rows, retain
  dates/losses and prevent old errors from creating a current exception overlay.
- Add one bounded readiness window for an exact owned launch; waiter errors
  remain unavailable evidence, not process exit or permission for duplicate spawn.
- Keep recovery deletion confirmation explicitly nonmodal and contain UGCAP
  refresh exceptions inside its timing boundary. Deletion still needs Yes.
- Mitigate the final Windows self-exit path after unchanged durable STOP and
  bounded cleanup. This neither replaces cleanup nor closes the native P0 cause.

- Separate kernel-provider canary observations from generic polling coverage;
  retain lifecycle, native probe custody and explicit missing-receipt outcomes.
- Correlate WER dump/suspend precursors using bounded source metadata and cached
  native-owned process generations. Precursor telemetry is distinct from a
  prevented dump, observed suspension or response permission.
- Retain process and executable identity across program-firewall transactions,
  including durable intent, postconditions and exact managed compensation.
- Bind configured independent freshness providers before audit/network state
  admission; exclude lookalike external classes from implicit service binding.
- Add optional independent recorder signatures over exact committed row bytes,
  remote append admission, protected request-key enrollment, bounded archives,
  explicit loss/change/backlog status and restart reconciliation. Defaults stay
  off; an unavailable witness never blocks local protection startup.
- Add the installed virtual-account engine admission boundary and status-only
  console. Keep service-private configuration, keys and sensors behind actual
  package, SCM, token and protected-root admission.
- Compose a managed driver-policy executor only for the explicitly provisioned
  v2 unsigned multiple-policy profile. Use fixed reviewed artifacts, server-owned
  plans, two independent OS-bound approvals, durable capabilities and bounded
  asynchronous jobs. Default v1 remains diagnostic-only.
- Add bounded registry-selected servicing-queue version review, issuer-pinned
  TPM certification verification and pure NV policy plans. Hardware provisioning,
  writes and native deployment acceptance remain separate.
- Preserve native pipe/process/token/SCM owners on uncertain completion or close;
  retain recorder reader/enrollment ownership through STOP before closing SQLite.
- Bound recorder historical reads using a freshly proved SQLite rowid alias and
  indexed seeks; remove legacy retrieval import-time file creation and bound its
  advisory output. Preserve existing user files and preferences.
- Describe Watchdog Monitor results as worker lifecycle/deadline observations,
  preserving independent critical, degraded and unavailable detector coverage.
- Describe Counter-Agentic inference-port records as observed socket state with
  bounded endpoints and role. A listener requires explicit LISTEN plus a matching
  local port; a port observation alone does not imply hijacking or initiation.
  Existing detection criteria, severity, approvals and deduplication remain.
- Report crash-log target/STARTUP results, hook arming and the selected native
  fault destination; retain partial/unavailable logging without blocking startup.
  The 55-pass observability gate does not repair the unresolved native Qt fault.
- Create new Windows recorder metadata with the current token user as owner
  and a protected private DACL before bytes are written. Verify opened-object
  identity and retain uncertain native/CRT cleanup; preserve existing held files.
  Parent-directory path checks are not retained directory leases.
- Expose optional recorder enrollment in Full Setup and keep protected request
  keys out of ordinary settings. Make release fixtures use explicit installed
  versions while retaining equal-version and downgrade rejection.
- Distinguish missing assurance from a proved pipeline regression, KEV review
  candidates from confirmed applicability, and configured startup references
  from observed execution. Preserve severity, evidence and approval boundaries.
- Admit WER ownership-cache publications against one post-acquisition clock
  shared with correlation. Preserve expiry/authentication/bounds and export
  fixed typed coverage reasons without private exception text.
- Add bounded fresh Windows birth maps for native AMD64/psutil 7.2.2 advisory
  inventory, raw-FILETIME consistency and explicit loss. Preserve two fresh
  process objects, source freshness, unsupported-platform legacy selection and
  existing response-authority boundaries.
- Remove posture copy that promised full security from a 100% score; scoring,
  bands and policy are unchanged.
- Publish immutable cached WER admission diagnostics through a memory-only
  JSON/TXT status projection. Recheck expiry/lifecycle without refreshing source
  evidence, extending leases or granting upstream delivery/response authority.
- Correct ETW guidance to keep mutable source unelevated and separate polling
  observations from accepted privileged-provider coverage; logic and health
  policy are unchanged.

Focused offline gates and a fresh Full-mode observation are recorded in the
[1.15 version notes](docs/releases/v1.15.0.md) and
[sanitized review](analysis/hardening-v1.15-2026-10-30.md). The broad selfcheck
retains an existing host Ollama listener-attestation failure. Kernel-provider,
signed-service, WDAC and physical-TPM acceptance are not established by that
capture; substantial CPU cost and intermittent UI delay remain follow-up work.
A later native shutdown access violation remains a P0 availability finding.
The final 120-second session exited zero but failed observation acceptance on a
bounded inventory guard; it does not prove the earlier crash fixed. Missing
post-STOP crash-log files have an unproved cause and preserved private evidence.
The [30 October follow-up](analysis/hardening-v1.15-2026-10-30-followup.md)
records local CI remediation, partial collector measurements and a later STOP
that retired normally but still failed observation acceptance on three timed
inventory samples. Local checks are separate from new hosted-CI acceptance;
the unresolved native crash and substantial collector cost remain visible.
The final changed-source Full/STOP observation met bounded lifecycle acceptance
and retired all 52 observed unique generations with unchanged source/preferences.
Worker health, unknown coverage, the fresh-status settling delay and the earlier
P0 crash remain explicit; this is not an all-detector or performance pass.
The [second inventory/WER follow-up](analysis/hardening-v1.15-2026-10-30-inventory-wer.md)
records the later 498-file lifecycle acceptance, partial native request results
and held paired comparison. Different live CPU contexts do not prove a causal
speedup. The prior published revision passed all 15 hosted checks; new-commit
publication/checks remain separate, as do actual WER availability and P0 repair.
The [later WER/status/CI review](analysis/hardening-v1.15-2026-10-30-wer-status-ci.md)
records copied admitted and expired WER views, partial thread-cost evidence,
normal retirement of 53 observed generations and missed fresh fault-log capture.
Its preceding hosted revision had eleven passes/four failures; new test-only
fixes and their recheck do not become fresh hosted results. Cached admission
does not prove current upstream telemetry or continuous coverage.
The [November runtime review](analysis/hardening-v1.15-2026-11-01.md) keeps the
earlier modal-held capture separate from its later normal STOP and the final
501-file Full/STOP lifecycle acceptance. No Optimus deletion/interference cause
or repaired native-crash root cause is established; new-commit hosted checks
remain separate from the prior published revision's 15 passes.
The [advisory/setup review](analysis/hardening-v1.15-2026-11-01-advisory-bursts.md)
separates advisory-rule runtime evidence from the combined post-setup capture.
The published revision's four Python failures were setup-schema assertions;
focused local remediation is separate from the next commit's hosted checks.

## 1.14.2 — curated tools, priority scans and breach review (2026-10-29)

- Add a GitHub Tools workspace and a shared SpywareGuard integration for the
  reviewed, pinned Zero-Breach Toolkit, with isolated jobs, bounded retention,
  settings, verification, revert and visible upstream credits.
- Coordinate native and selected toolkit scans through SpywareScan priority
  leases, copied resource observations and reduced routine background pacing.
  Preserve essential event intake, heartbeats, STOP and existing user settings.
- Add typed breach review, red/orange alert styling, detailed after-action
  reports and governed response controls. Source Observe, unavailable authority
  and unverified effective firewall policy keep host mutation held.
- Preserve review position in heartbeat details, improve bounded startup logs
  and isolate compiler scratch from critical startup output admission.
- Drain optional scan/review workers before closing shared stores on shutdown;
  preserve data and custody when native retirement cannot be proven.
- Fit the outer dashboard frame to scaled monitor work areas while keeping its
  sections open and scrollable. Create private Windows toolkit files and logs
  with explicit current-user ownership before writing; retain strict readers.
- Put the current startup-recovery reason before long saved repair history,
  label inspection as read-only and explain optional snapshot capacity holds.
- Organize SpywareScan into readable sections, add a red start button and
  stage-based progress ring with expandable explanations, and default to the
  supported Entire PC checks. Ignore accidental wheel changes to scan options;
  fit auxiliary windows to the display with scroll access and stable review.
- Add request-bound per-check and overall scan progress, current task/item,
  elapsed time, measured estimates and a separate per-run time budget. Retain
  timeout reasons and partial progress, honor longer configured budgets and
  keep native cancellation observable until the request owner settles.
- Repair the isolated engine's standard-library temporary-report path while
  retaining fresh descriptor, private-path and write-budget checks; verify
  actual pinned-engine positive/negative reports and browser-query progress.
- Open one shared after-action report automatically when a requested spyware
  scan has finished and its workers have stopped. Include cancelled, failed and
  incomplete results without granting third-party findings response authority.
- Allow an explicit per-run scan budget up to four hours for large profiles;
  retain the saved five-minute default and fifteen-minute saved-setting limit.
  Keep progress timing consistent with the selected allowance and show a
  finished scanner at 100% while another selected scanner is still working.
- Keep active scan storage accounting compatible with normal generated
  temporary-file deletion and atomic report writes. Retained evidence and
  installed-file inventories remain strict, with unchanged storage limits.
- Preserve toolkit finding/reference/withdrawn counts and bounded classification
  context in scan results and after-action review. Keep coverage gaps and
  unconfirmed external evidence explicit, including after early failures.
- Preserve the shared process-inventory worker's first failure through cleanup,
  reconcile cached owner readiness after provider failure, and expose bounded
  inventory lifecycle diagnostics without starting a replacement collector.
- Retain Defender source timestamps, exact threat/detection identifiers and
  available action/error/status fields in alerts and Live Debug. Describe an
  action as reported rather than inferring remediation success from its name.
- Preserve native Base64 mesh-signature metadata and generic SOAR triage input
  links through diagnostic export and offline review. Distinguish observed bus
  mode from the existing verification boolean; neither grants response authority.
- Accept strict bare loopback host-and-port settings at local AI runtime
  boundaries and matching previews. Keep saved preferences, cloud URL policy,
  consent checks and listener attestation unchanged.
- Refresh the manual, diagrams, browser-readable exports and synthetic demo
  media. Keep source version metadata consistent at 1.14.2; signed installed
  release acceptance remains separate.

See [version notes](docs/releases/v1.14.2.md) and
[scoped review evidence](analysis/curated-tools-breach-2026-10-29.md).

## 1.14.1 — startup, storage and dashboard reliability (2026-10-28)

- Bound Shadow Shield recovery data with aggregate capacity/free-space admission,
  visible storage warnings and Block/Delete/Change controls; keep destructive
  cleanup separate from settings, original files and retained security evidence.
- Add bounded Safe Startup alternatives, detailed phase/native diagnostics,
  independent recovery interfaces, exact-source preservation and reviewable
  recovery decisions. Repair the dependency closure and Windows runtime/capture
  boundaries found during a real clean rebuild.
- Make dashboard panels minimize individually, start everything except Module
  health open, and retain readable table columns across supported screen sizes.
- Paint the independent Windows startup dashboard before runtime checks. Give
  each dependency probe its own bounded wait, retain its complete native child
  tree through cancellation, and separate infrastructure holds from source faults.
  Allow read-only startup alongside shared-runtime diagnostics while retaining
  exclusive custody for source/runtime replacement.
- Add component heartbeat EKGs alongside resource status: real fresh heartbeats
  beat, while absent, expired or unavailable observations flatline red. Details
  distinguish liveness from detector coverage and response authority.
- Fix inherited-environment handling that blocked watchdog, scanner and Black
  Box launches. Add a bounded STOP-aware supervision check/recovery helper;
  preserve strict environment validation, disabled preferences and peer ownership.
- Bound retained source update candidates to two and 2 GiB aggregate data, with
  a separate 2 GiB volume reserve and no automatic deletion of earlier candidates.
- Make STOP/tray Quit persist authenticated intent, fence automatic restart/AI
  admission, unload configured model residency and retire owned helpers while
  preserving shared services and downloaded model files.
- Refresh the professional introduction, platform size estimates, security-flow
  manual and 45-second synthetic real-UI demonstration. Provide an online manual
  and PDF alongside the Word download for browser/mobile readers.
- Keep application/package versions consistent and preserve independently
  versioned components. Source availability and signed installed delivery remain
  separate: this maintenance publication does not create a trusted signed release.
- Observe delayed, verified practice-response receipts within the existing
  budget without repeating a native action. Retain exact event, signature,
  journal, lease, overflow and native postcondition checks before credit.

See [version notes and update availability](docs/releases/v1.14.1.md) and the
[scoped implementation evidence](analysis/startup-storage-recovery-2026-10-28.md).
Historical v1.14.0 validation entries below retain their original scope.

## 1.14.0 — model parser error normalization

- Normalize malformed manifest, inventory and approved-baseline parsing failures
  into the existing typed integrity error at three lower-level boundaries. Integer
  conversion limits, excessive JSON nesting and baseline timestamp overflow now
  follow the same refusal path. Hash, HMAC, approval and baseline-preservation
  checks remain in place; invalid evidence continues to block inference.
- Separate original/candidate comparison: 17 functions / 83 cases / 249 phases
  per mode; original 60 passed / 23 failed, corrected candidate 83 passed, with
  zero errors or skips. Preserve the rejected earlier run (candidate 74 passed /
  nine failed): its nine shared deep-fixture failures came from an assumed JSON
  depth and did not demonstrate a product recursion failure. A bounded real JSON
  probe established a failing depth of 4256 after three probes on this Python 3.12
  runtime without changing interpreter limits, mocking the parser or forcing skips.
- Fresh focused integration: 44 suites / 606 functions / 1263 cases, 1258 passed,
  zero failures/errors, five unchanged exact native availability skips and 3789
  phases. All 83 parser cases passed and all 13 configured product origins loaded.
  Default selfcheck passed all 29 phases: 68 module PASS, 18 module SKIP and one
  pipeline PASS; IPC was naturally unloaded, with no forced import credit.
- A real private AI Model Integrity Guard worker completed its first check during
  a 30.062-second observation with 119 observer heartbeats. An absent approved
  baseline produced approval-required state, health 25 and a verified signed
  MEDIUM availability event. Two expected health/interval gaps remain explicit:
  OBSERVED_WITH_GAPS is not healthy attestation. Normal cadence and default key
  handling were retained; no baseline was enrolled or host model/provider used.
- Preserve all 191 historical issue objects and old root values byte-for-byte;
  append only current_parser_normalization_review. The historical SEC-20 open
  record remains intact while the new descriptor resolves this scoped lower-level
  normalization gap. HOST-03/HOST-04 and older native/GUI causes remain open.
- The preceding published IPC revision passed all 15 Actions jobs, including
  8534 passes / 22 skips on each Python 3.10–3.13 job. That historical result
  neither certifies this parser revision nor explains the earlier GUI producer
  failure. This entry records scoped local validation; final-source offline checks,
  guarded publication and exact-head Actions are verified separately.

Exact scope: two code/test paths plus seven existing documents; no new module,
version bump or measured speedup. Product remains v1.14.0 maintenance; broader
v1.15 is incomplete. See [the current evidence and limits](analysis/live-debug-2026-10-22/README.md)
and [model integrity boundaries](docs/key-and-communication-integrity.md).

## 1.14.0 — IPC key custody and constructor recovery (historical checkpoint)

- Serialize cooperating scanner-ring key initialization through the existing
  public credential transaction. Permit two finite initialization rounds with
  bounded collision/custody reclassification; preserve an existing malformed or
  failed authority for explicit recovery instead of rotating it or deleting a
  potentially substituted winner. This reuses the lock namespace, not credential
  encryption or backend reads/writes.
- Admit at most 4096 key-file bytes; read the admitted size plus one through the
  retained descriptor and verify named/held identity before and after the read.
  Compare platform-compatible timestamps across APIs while keeping each API's
  raw change-time checks exact. Existing 32-byte keys, 64-hex representation,
  HMAC/AAD/frame/schema/layout and pressure/drop contracts remain unchanged.
- Close the constructor's owned file and mapping on failures after file-object
  acquisition. Real closed-state assertions run before fixture fallback cleanup;
  no persistent field leak or cleanup-error injection is claimed.
- Preserve baseline ten-case characterization and the rejected first candidate
  (26 passed / five failed). The corrected final 43-case comparison retained
  original eight passes / 35 failures versus candidate 43 passes, zero errors or
  skips, with 21 functions and 129 phases per mode. Short parameter labels keep
  the unchanged 4096-character ledger limit; values and assertions remain.
- A separate existing property passed once in native Windows namespace mode and
  once in a private Linux-namespace model: two cases / six passed phases. Both
  used actual Windows leases; this is not native POSIX, home-permission or ACL
  assurance, and is separate from the focused gate totals.
- Fresh focused gate: 43 suites / 589 functions / 1180 cases, 1175 passed,
  zero failures/errors and five exact native availability skips. All 13 configured
  origins loaded, including IPC; all 589 function counters and 3540 phases agree.
  Selfcheck: 29 phases passed, 68 module PASS plus pipeline PASS and 18 module
  SKIP. IPC was naturally unloaded in selfcheck; it adds no ring self-test credit.
- Fresh ordinary-user process-telemetry observation completed 30.172 s with
  31 scanner heartbeats, two raw sensor frames and 119 observer heartbeats;
  zero matrix errors/gap records/drops/pending threads. Original outer two
  generations and a separately held core retired. Its selected capture retains
  11 advisory coverage records and zero EventBus event records; that does not
  establish complete alert visibility, file scanning or a clean host. The
  unchanged offline summarizer grouped those 11 coverage notes into 11
  needs-review cases with zero parse omissions/overflow/identity conflicts;
  selected-input processing only, continuity unverified and no disposition or
  response-authority changes.
- Preserve all 188 historical raw issues and append IPC-01/IPC-02/IPC-03 with
  separate scoped review metadata. SEC-20 is unapplied; HOST-03/HOST-04 and
  historical native/GUI causes remain open. Published 89c708's Python 3.13 CI
  failure remains unresolved; the rerun request returned 403 with no new attempt.
- Current scope: three code/test paths and seven existing docs, one added test,
  no new module or document. Final-source offline checks, reviewed commit,
  unchanged guarded publication and current CI need separate fresh receipts.
  Product remains v1.14.0 maintenance; broader v1.15 remains incomplete.

See [key custody and recovery](docs/key-and-communication-integrity.md) and
[the current scoped review](analysis/live-debug-2026-10-22/README.md).

## 1.14.0 — SCN-06 ring self-test resource cleanup

- Nest the existing writer/reader contexts inside the self-test's outer cleanup
  so real mappings/files close before directory removal. Preserve the pressure
  getter, explicit synthetic key, layout, frame/drop semantics and assertions.
- Actual staged comparison: original zero passes / four failures / native exit 1;
  candidate four passes / native exit 0, both zero errors/skips. Three functions
  check normal return, genuine reader rejection before allocation and two body
  failures after genuine I/O. No internal post-acquisition constructor cleanup
  or historical field-residue/host-leak conclusion is claimed.
- Fresh gate: 42 suites / 568 functions / 1137 cases, 1132 passed, zero
  failures/errors and five exact native availability gaps. All four lifetime
  and 20 pressure cases passed; privacy 75 and nested seven are included subsets.
  Selfcheck: 29 phases / zero failures, 68 module PASS plus pipeline PASS and
  18 module SKIP. IPC was naturally unloaded in selfcheck; no import was forced.
- Independent process-creation telemetry ScannerHost 30 s completed 30.047 s with
  31 heartbeats and six raw sensor frames, zero matrix errors/gaps/drops/pending.
  Its selected capture retains 11 coverage records and zero EventBus event
  records. The selected 11 coverage records mapped to 11 needs-review groups, with zero parse omissions, overflow or identity conflicts. Processing is complete only for that input; continuity remains unverified, original statuses stay intact and no response authority is granted. No file scan, malware verdict, assumed 85%
  trigger, GUI, clean-host, field-efficacy or speed conclusion follows.
- Preserve all 187 historical issue objects/root values and append only SCN-06
  as issue 188 with a separate scoped review. Exact scope is eight paths: two
  code/test plus six existing docs, one added test and no new doc. Final-source
  offline checks, reviewed commit, unchanged canonical guarded publication and
  current CI each require their own fresh receipt; none is preclaimed here.
  Product v1.14.0 maintenance; broader v1.15 remains incomplete.
  [Current evidence and open findings](analysis/live-debug-2026-10-22/README.md).

## 1.14.0 — SCN-05 telemetry backpressure maintenance

- Re-evaluate live occupancy before the producer's shedding decision so a
  drained ring can resume without an otherwise impossible extra write. Keep
  producer-only pressure-flag updates, the 85% threshold, authenticated frame
  and sequence/layout checks, cadence and earlier shed/drop evidence. Malformed
  observed headers remain explicit errors; no atomic snapshot or race immunity.
- Separate staged comparison: original source 3 passed / 17 failed / native
  exit 1 versus candidate 20 passed / native exit 0, both zero errors/skips.
  Preserve baseline failures as negative controls. The actual ScannerHost.run
  fixture uses a private real ring and inert gated sensor; it is unit evidence.
- Fresh active-source gate: 41 suites / 565 functions / 1133 cases, 1128 passed,
  zero failures/errors and five exact native availability skips. All 20 new
  scanner cases passed; privacy 75 and seven named nested cases are included
  subsets. All 13 configured origins loaded, including IPC. Acceptance is
  complete; skipped native coverage and imported-byte limits remain.
- Fresh default selfcheck: 29 phases / zero failures, 68 module PASS plus
  pipeline PASS, 18 module SKIP; five required origins loaded, seven configured
  loaded / six unloaded. IPC was naturally unloaded: selfcheck adds no changed-
  IPC execution credit, and no import was forced to make it pass.
- Fresh process-creation ScannerHost observation: 30.031 s, 31 heartbeats and
  four raw sensor frames; zero matrix interval gaps, recorded errors/drops or
  pending threads. Original outer two generations and separately held core
  retired with their scoped native proofs. The selected 2751-byte capture
  separately retains 11 advisory coverage notes and zero EventBus event records;
  raw sensor frames are not alert-event records or complete alert visibility.
- The selected 11 coverage records mapped to 11 needs-review groups, with zero parse omissions, overflow or identity conflicts; processing is complete only for that input, while continuity remains unverified and original dispositions/response authority are unchanged.
- Preserve all 186 prior raw issues and old root/history/review values; append
  SCN-05 as issue 187. SCN-04 stays the unrelated Windows Run-view issue. SEC-20,
  HOST-03/HOST-04, earlier causes and all unadjudicated findings remain OPEN.
- Exact scope: two code/test paths plus six existing docs, one added test,
  1880 source / 1167 Python entries before final doc binding. Final-source
  offline checks, reviewed commit, canonical guarded publication and current CI
  need separate fresh receipts; no completion is attested here. Prior successful
  7b44dc3 CI is historical only. No file-malware verdict, passive 85% trigger,
  live-host efficacy, GUI/all-module coverage or speed gain is claimed.

See [the scoped review](analysis/live-debug-2026-10-22/README.md). Product remains
v1.14.0 maintenance; broader v1.15 remains incomplete.

## 1.14.0 — original-path model custody maintenance

- Check the original model-root leaf and each in-root component before canonical
  resolution; retain confinement and root/file identity snapshots. Trusted ambient
  ancestors retain their existing assumptions. No directory lease, atomic
  resolve/open, kernel resistance or previous SHA/HMAC bypass is claimed.
- Fresh 40-suite / 556-function / 1113-case gate: 1108 passed, zero failures/errors,
  five exact Windows availability skips. Three lexical native cases remain
  privilege gaps. Failed R2 acceptance remains preserved. All 29 selfcheck phases
  passed: 68 module PASS plus pipeline PASS, 18 module SKIP, five required origins.
- Fresh synthetic model-worker observation completed 30 s with one 117-byte read,
  two verified files and original-worker retirement. Separate SpywareGuard and
  independent process-creation telemetry ScannerHost observations completed
  30.172 s and 30.047 s. The ScannerHost case submits no file-scan request or
  file-malware verdict. The 15-module combined run completed 600.625 s with
  1723 heartbeats, 360 events and 18 retained interval gap strings across ten
  modules; it recorded zero errors, drops or pending threads.
- The selected combined capture mapped 371 records into 93 needs-review groups,
  with zero parse omissions, overflow or conflicts. Continuity is unverified;
  original dispositions and response authority are unchanged. Final-source
  offline validation and the unchanged canonical guarded publisher require
  separate receipts for the exact ten-path scope; this entry does not attest
  offline, commit, publication or CI completion.
- Preserve all 186 historical raw issue objects and the OPEN SEC-19 snapshot.
  Current scope is recorded separately; native, host and historical unknowns remain.

See [the model-integrity reference](analysis/live-debug-2026-10-22/model-integrity-review.md).
Product remains v1.14.0 maintenance; broader v1.15 remains incomplete.


## 1.14.0 — model-manifest reader maintenance

- PER-19: request an already-admitted manifest size plus one byte instead of the
  full 16 MiB cap plus one. Preserve growth/identity/length/cap, hashing, baseline
  and response checks. New reader parity/error controls and adjacent suites are
  included in the fresh 39-suite/544-function/1061-case gate: 1059 passed, zero
  failures/errors, two exact Windows availability skips; coverage is incomplete.
- SEC-19 remains OPEN: original lexical link aliases can be erased by canonical
  resolution before lower-level no-link checks. Full approved inventory rejects
  links and pinned digests still apply; no new lower-trust bypass is confirmed.
  SEC-20 remains OPEN: lower-level deep/malformed parser errors need consistent
  normalization. Outer callers hold on errors; no runtime fail-open/DoS reproduced.
- DBG-18: retain the first failed acceptance despite 1059 test passes/native zero;
  its private grader required the old 34-suite scope. The corrected grader was
  followed by a fresh accepted full run. Separate guarded observer controls are
  harness evidence, not product features or additions to the test count.
- Fresh 29-phase selfcheck passed with 68 module PASS, pipeline PASS and 18 module
  SKIP; five required origins loaded (seven configured loaded/five unloaded).
  Active model attestation was not part of that selfcheck.
- OBS-08: the 600.297-second default 15-module window recorded 463 events and zero
  errors/drops/pending threads, retaining 19 interval gaps (18 module strings
  across ten modules plus a 3.531-second heartbeat gap). The 3.2106547-second
  persistence stage already used durable=False without explicit fsync; its cause
  remains UNKNOWN. Final C2/Sysmon health 100 does not erase interval history.
- Separate 30-second actual model-worker observation used a synthetic baseline/key:
  one 117-byte reader return, two verified files, four ordered call/return records,
  120 snapshots and one event; original worker/two outer process generations
  retired. No real enrollment, key-custody, provider, GUI or speed proof follows.
- An 8192-byte synthetic fixture measured tracked Python allocation peaks of
  16,787,510 versus 18,873 bytes. This is not RSS/native/product performance.
  Preserve all 181 prior raw issue objects/order/status; append five IDs for 186.
  Product remains v1.14.0 maintenance; broader v1.15 is incomplete. Final offline
  validation and guarded publication remain separate mandatory proofs.

See [the model-integrity evidence reference](analysis/live-debug-2026-10-22/model-integrity-review.md).


## 1.14.0 — SpywareGuard evidence review and beacon lifecycle

The scoped R4 gate, fresh selfcheck and three serial observations are accepted
with explicit coverage gaps; final offline checks and publication remain gated.
This is 1.14 maintenance, not a 1.15 release or completed publication.

- SEC-18 (LOW): frozen IndicatorReviewIdentity binds literal/source/digest/times,
  CSPRNG store session/revision, and module session/lifecycle generation. Compare
  and assign under store → module lock order. No expiry revival, same-byte-refresh
  consent or duplicate-source substitution. Keep exact-receipt revocation/source
  removal, receipt-aware dedup and detached JSON/500-row snapshots. Runtime
  evidence is not a signature, actor attribution or permission from imported text.
- PER-17: skip only the pure LSASS matcher for an already-alerted existing key,
  after unchanged command/readability accounting. Preserve collection, identity
  gaps, health/counters, freshness, eviction, events and response scopes. Recheck
  negative commands. No native-query, benign-workload or wall-clock gain claimed.
- DBG-17: retain original beacon Popen/READY reader/cleanup worker/streams/primary
  handle through proved retirement; no snapshot wait/join, replacement overlap or
  production kill fallback. Continue after BrokenPipeError from stdin.close only
  if that same stream is closed, then require the unchanged wait/poll/reader/handle
  proofs and explicit closure of all streams. Generic/unclosed faults stay
  unresolved. Closed stdin does not prove authenticated stop-frame delivery.
  Intentional early detach remains; admitted graceful work cannot be unsent.
  Pipe I/O can block before finite waits, so total cleanup is NOT bounded; the
  startup READY five-second wait and heartbeat/instance locking remain.
- Test fixture: require live kernel-reported image admission, strict alias/PE/
  fingerprint checks and retained direct child handles. Terminal proof separately
  requires the same PID/raw FILETIME birth, WAIT0 and native exit agreement. A
  failed proof stays sticky after resource cleanup; cached Popen status cannot
  turn it into a pass. Test bootstrap explicitly supplies win32/win32/lib/Pythonwin
  and retains the pywin32_system32 DLL-directory handle. These are fixture-only
  changes; no unmodified production-launcher or unknown-descendant proof.
  The 12 private product controls and 38 fixture controls passed separately:
  a3738ecec2658723f5c0bc56296823f56c93e7bf95d7a5d6fe390c8b5cfdb740 / 3c26afc83e27b1e37f1bc136279e9175fe5ec8f48bcd8ee8f22d634534ee5e66.
- Actual R4: 34 suites, 491 function occurrences, 973 collected, 971 passed,
  zero failures/errors, two exact Windows availability skips; receipt
  78b36785802635147855f0cbc8ce1cba88cc35b483c0ebfb319547b97b773f29. Ledger 52fbfd2b117a64f8a87880a59eb2164f3aab3c4fab0e335add3be7c59d30ca1a; independent multiplicity counter
  3b1fb5396dc88316f56453600e351aefdf3cddf1d114bebf4debbe71c288ecde. All 75 privacy cases and seven named nested cases (including
  all five native beacon scenarios and their in-test retirement checks) passed.
  Exact independent outer attestation remains two generations: WAIT0/native0,
  four handles closed, MainThread/noQApp, source/HEAD/indices/runtime stable.
  This is not generalized independent attestation of every nested child.
- Only unavailable Windows 8.3 alias (Volume has no distinct short filename) and
  symlink creation (symlinks unavailable) skip. Acceptance is complete; coverage
  is not. Preserve precollection be111aa05ef19cc995ae0bbfe39b8b5892c47a766b02ef2ce8814dfb2225ddc1, R2 failed (944 passed / 1 failed / 4 setup errors / 2 skips)
  cf17c1f491117f540c0d73a2d8c3b60b96f4ba0d9c896628d8e19619529029c0, and R3 failed (944 passed / 1 failed / 4 setup errors / 2 skips) 38768982d0cd8d557b81c5c0636d831cd87086882931755ca1861e177d6a0b9e. R3 nested proof was absent,
  and its exact historical cleanup API cause stays UNKNOWN. A passing combined
  repair or isolated close mechanism cannot retroactively prove that cause.
- R4 tested pre-documentation inventory 87acb370d9e68a75244b29da3297c3496d3330dc22a3bc2dc2f68fc7b31d4f47; final
  documentation/source authority root-held final whole-source inventory after documentation review. New source cores are
  beacon 20c8dd1f / tests 22563b45 / fixture 47ea3f12; source 1876/Python 1164 and
  prospective 19 paths  = 11 code/test + 8 docs/two additions remain descriptors.
  Selfcheck ACCEPTED 29 phases / 0 failed, 18 module skips; ecd25a52f7731aeff24b071a2e68f1cbbbb5326ea9324586cfb6270fe65dc572; SpywareGuard 30 OBSERVED_WITH_GAPS 30.094s; 65a957fc5ff7d73e7ced9ae34b64b51f53ba6108b9b6d75fb4c72417c64fe58e; scanner 30-second
  OBSERVED 30.172s / 31 heartbeats; 840e5f87acecaec74b56ca8f8dfbcaa34f97953e3144f3c421906252f0b09fec; all-15 / 600-second OBSERVED_WITH_GAPS 600.312s / 1933 heartbeats / 369 events / 17 retained interval gap strings across nine modules; 42bc0a86bc8f3746c87aa82de109728e1a429c1294a7d7453da3bf22899c685f; offline REQUIRED after final documentation: fresh offline checks under root approval;
  publication REQUIRED after a reviewed completed commit: the unchanged canonical guarded publisher.
- PER-18 stays private-harness-only: 31 inert controls and one 8192-byte ABBA
  fixture, eight old requests 703.7053 ms/eight new 5.0245 ms. Root review
  8c3af5b0a8210e1be38ee58c734fc1c7e7a976ba1ea5668112062b0af97b388f. No product/whole-gate speed or earlier-failure cause.
- Registry 181 keeps all 176 prior raw issue objects/order/status and the original
  review_status unchanged under historical_review_status_before_spyware_lsass_beacon.
  New SEC-18/PER-17/DBG-17/PER-18/OBS-07 remain scoped; HOST-03/HOST-04, older
  failures, unknowns and gaps are not cleared. Broader 1.15 remains incomplete.


## 1.14.0 — AI broker authority and benchmark integrity

- SEC-17: refresh execution-enabled, finite-time and expiry checks after
  both broker waits, immediately before capability consumption and handler
  admission. Keep signed typed arguments, code custody and one-shot semantics.
  This LOW library/API finding has no current deployed broker consumer under src;
  it does not demonstrate a model-to-host response route. All 23 broker cases
  passed, including 14 new wait/race cases. Equality at expiry remains valid; no clock rollback,
  disable/re-enable epoch or atomic in-flight revocation guarantee is added.
- PER-16: repair the benchmark's stale list_processes fixture to supply the actual
  typed process_snapshot seam. Require complete reads/cohorts, latch guarded host
  access even when caught, and restore patched APIs/cache bindings/module entries.
  All seven functions/28 cases passed. This repairs measurement
  integrity, not production collectors; it proves no speed improvement. Use only
  a separate single-purpose interpreter. It is not a hostile-Python sandbox, and
  the optional CLI Git baseline retrieval remains outside the measured guard.
- Actual 15-suite/156-function gate: 254 collected, 253 passed, zero failures/errors
  and one exact Windows skip: Volume has no distinct short filename. Acceptance
  is complete, coverage is not. All 75 privacy cases remained passing; exact
  outer-two retirement and source/HEAD/both indices/runtime39 stability retained.
  A fresh 90.329 s passive 15-eligible/71-held observation completed with 17 gap
  strings across nine modules, 97 events and zero recorded errors/crashes/loss/
  pending threads. Exact outer/core retirement and frozen inputs were retained;
  this does not exercise real cloud/GUI privacy or prove host cleanliness/speed.
  Offline checks and guarded publication remain separate mandatory gates.
- Preserve all 174 earlier raw issue objects/order and prior review status; append
  SEC-17 and PER-16 for 176 unique IDs. Published 24ed22c privacy evidence
  (182 cases and 90.14 s) is historical and does not validate this later change.
  Development version remains v1.14.0; broader v1.15 remains incomplete.

## 1.14.0 — reviewed AI consultation privacy

- Prepare bounded sanitized system/user JSON before manual alert Research/SOAR
  consultation. Show provider/model/endpoints and eligible fallback order; require
  explicit Send for the initial request, retries and follow-ups. Editing invalidates
  the preview until re-sanitized. Bind submission/fallback to reviewed content,
  routes and exact credential binding; hold preparation/configuration failures.
- Reuse the shared sanitizer and retain cancellable provider workers through actual
  retirement. Redaction is best effort; GUI context gathering is still a latency
  candidate. No global computer-only setting, local-only toggle or universal AI deny.
- Preserve the actual first 182-case/180-pass/two-failure/zero-skip/native 1 cohort.
  Correct only the benign-text truncation fixture and strict migration fake; four
  production candidates remain unchanged. Repaired source passed 182 cases with
  zero failures/errors/skips across 12 suites, including 75 new cases and exact
  native retirement. A fresh 90.14 s passive 15-module observation retained 17
  coverage gaps across nine modules, 65 events and zero recorded errors/crashes/
  loss/pending threads. It does not test cloud/GUI requests or prove host cleanliness,
  redaction completeness or speed improvement.
- Add SEC-16 as effective resolution of SEC-15; all 173 prior raw issue objects/order
  and historical statuses remain unchanged. No real exfiltration, autonomous upload
  or authority bypass was demonstrated by the source finding.
- The published caf0 checkpoint and its 786/29/600 results remain historical.
  [Consultation privacy](docs/ai-consult-privacy.md) records scope and limitations.
  Version stays v1.14.0; broader v1.15 remains incomplete. Guarded publication is a
  separate mandatory gate, not a conclusion from test receipts.

## 1.14.0 — memory identity, private diagnostics and key integrity

- Bind executable-region metadata to the same retained Windows query handle.
  Partial, inconsistent or obsolete-owner evidence remains advisory; no memory
  contents, stronger VM rights or kernel inspection are added.
- Bound private Black Box exports in a retained cancellable worker, with redacted
  settings, explicit cap/cleanup gaps and create-only output. Preserve duplicate
  export and worker-retirement admission.
- Serialize protected-map updates and atomic first-key creation for seven
  consumers. Bridge migration fails closed, disabled mode avoids credential
  access, and the timestamp repair compares consistent path/descriptor clocks
  while retaining all custody/readback/cleanup holds. Explicit strong environment
  configuration remains supported.
- Linux first provisioning needs nonsecret absence proof and gdbus; native POSIX
  cases remain unavailable on Windows. SGX hints stay unverified, plain SQLite
  cannot report SQLCipher success, and helper/singleton key creation is locked.
- Current R5 passed 786 tests/zero failures with three exact POSIX skips across
  32 suites/451 functions. Acceptance is complete, coverage is not. Same-source
  selfcheck passed 29 phases: 68 module passes/18 explicit skips plus pipeline.
- Fresh SpywareGuard 30.203 s, scanner 30.079 s and 15-module 600.531 s observations
  completed. The combined run retained 17 coverage strings and 364 events, with
  zero recorded errors/crashes/loss/pending threads and exact outer/core retirement.
  It remains OBSERVED_WITH_GAPS; no host verdict, speed gain or all 86-sensor claim.
- Preserve all earlier failures, unknown R4 cause and open HOST-03/HOST-04.
  SEC-15 manual cloud-consult privacy remains open for a separate repair.
  See [scoped evidence](analysis/live-debug-2026-10-22/key-and-memory-review.md).
- Guarded GitHub publication is a separate mandatory gate; these receipts alone
  do not prove publication. The broader v1.15 integration remains incomplete.

## 1.14.0 — shared process inventory and measured worker CPU

- Enumerate public PIDs without unused cached iterator objects. Keep both fresh
  identity passes, parent-map bracket, collection bounds and 1.5-second freshness.
- Fourteen complete suites passed 452 tests with no failures, errors or skips.
  The default isolated self-check passed all 29 phases and reconciled 86 module
  rows: 68 passed and 18 explicitly skipped.
- A fresh 90.437-second run of 15 audited modules retired cleanly with 17 coverage
  gaps and no recorded errors or capture/export drops. Observed CPU was 55.59375
  seconds versus the earlier 52.46875; no speed gain is demonstrated.
- Add the sanitized worker CPU and interaction map. Preserve two optional
  profiler failures before scanning, all 162 earlier issue objects, open host
  findings and unknown historical causes. SpywareGuard’s guide now names its
  inclusion in v1.14.0. Current CI/publication require separate receipts.

## 1.14.0 — clearer live diagnostics

- Live Debug preserves the producer’s explicit `process_identity_complete` boolean
  in advisory views. Missing or malformed values stay unknown; original signed
  events and response authorization are unchanged.
- Publication staging failures expose bounded numeric `errno`/`winerror` codes
  without printing private filenames or raw OS error text. Copy/custody enforcement
  and the original private exception cause are retained.
- Twelve complete diagnostic/publication suites passed229 tests, with0 failures/errors and1 explicit Windows symlink skip (7a8884ab); both native interpreter generations retired cleanly. The initial 11 failures came from one new
  test fixture selecting the startup coverage row; that failed cohort is retained.
- The published e98ceaf snapshot completed a separate 90.282-second passive
  15-module run with no recorded crashes or dropped records and 17 coverage
  strings across nine modules. It remains OBSERVED_WITH_GAPS, not host assurance.
- One local publication staging failure was confirmed ENOSPC. Verified reversible
  cache offload provided limited headroom; disk health and older timeout causes
  remain open. HOST-03 and its native custody refusal remain unchanged.


## 1.14.0 — updater shared-deadline handoff

- Integrate the approved local5e4e5ba/remote14bc675 histories while retaining
  native inbox custody and HOST-03. UPD-06 clamps each transport handoff to the
  original scalar budget and rejects invalid worker budgets before child setup.
- The checksum and archive still share one absolute deadline; it is not reset
  per asset. Eleven deterministic cases cover rounding, elapsed/expired budget
  and malformed worker-budget rejection. Combined validation: 229 focused checks passed: 228 production cases and one actual native custody-refusal check, with no failures/errors/skips.
- The merged guide preserves remote historical CI/rerun claims and its unexplained
  staging-rename refusal. These are separate from the fresh combined-source gate.
  The earlier integration supervisor did not produce clean completion evidence;
  recovered exact source/index evidence is retained separately.
- HOST-03 remains open; the native validator and host ACL are unchanged. This
  does not bound metadata/filesystem/installer runtime, establish native install
  or restart health, close old timeout causes, or assert publication/CI success.

## 1.14.0 — verified updater integration and native custody

- Integrate the approved a156bdd/f848c01 histories and preserve both llms.txt
  additions. The local a156bdd checkpoint was not published independently.
- UPD-05 permits Windows servicing hardlinks only for canonical inbox PowerShell
  after native owner/DACL, ancestry and file-identity checks. Downloaded files,
  installed installer scripts and state retain strict single-link validation.
- Seven updater suites plus an actual read-only refusal check passed218 cases
  with exact process retirement. HOST-03 remains OPEN_NATIVE_OBSERVED: unsafe
  OS-volume-root permissions correctly hold installation. No host ACL changed.
- The detailed review retains the initial217/1 private expectation failure,
  diagnostic collection refusal, overlapping31-case capture, and a3 Python3.13
  timeout with cause UNKNOWN. Later archive/publication receipts have separate
  source scopes. No live UAC/install, source activation or restart health is claimed.

## 1.14.0 — Black Box admission and App Control observation

- Retain one firewall-detail dialog/query per Black Box tab, focus an existing
  dialog, hold replacement while its worker retires, and include detached
  retained workers during shutdown (SIDE-08). Four focused suites passed 41
  cases with actual Qt threads and inert providers; no PowerShell query or
  historical-watchdog cause is established.
- Admit only the reviewed normal App Control constructor in the isolated
  observation harness. Exact provider/key/checkpoint/correlator/cadence checks
  passed within 119 focused tests. Counts are 15 audited sensor paths, 71 held
  solos, 105 generated pairs and 123 eligible plan cases; plans are not observations.
- The single real App Control run completed 90.016 seconds as OBSERVED with 352
  samples, 44 scheduled module cycles and no events or recorded gaps/loss/crashes.
  Core and outer generations retired exactly. Policy presence and detection
  efficacy remain unknown; PER-07 whole-provider deadline/cancellation is OPEN.

The 41-case source snapshot is 1857/d68d; the 119-case gate and actual solo use
1857/0379. Their separate receipts retain exact scope and native retirement.
The preceding a3 checkpoint's unsigned archives retain the earlier 1857/60ee snapshot,
not current 0379 source; earlier 09c7 archives remain historical.
Published 36df CI ultimately passed 12/12 and Security 3/3, with 7757 passes/19 skips
on each Python version. At the prior 18:16:30 UTC snapshot, published a3 [CI](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/39999282235)
currently retains a Python 3.13 failure:27 setup errors from one 45-second
preflight timeout, cause UNKNOWN. Python 3.10 passed 7795/19;3.11/3.12 were still
running in the 18:16:30 UTC snapshot on 23 October. Security 3/3 and eight non-Python jobs
passed. These hosted runs do not validate the later 0379 test snapshot.

Later terminal a3 proof records **11 of 12 CI jobs passed** and **Security 3/3**. Python 3.10/3.11/3.12 each passed 7795 tests with 19 skips; reported times were 1004.28/1437.24/1409.50 seconds. Python 3.13 retains 7768 passes,19 skips and 27 setup errors from the same single 45-second preflight; its cause remains UNKNOWN. This terminal proof supersedes the earlier partial status without rewriting that snapshot.

## 1.14.0 — prior focused maintenance review

- Replace Resolve Center's empty-list "Secure" claim with neutral wording that
  keeps exposures and protection readiness separate (GUI-19).
- Apply nonblocking Black Box detail-dialog shutdown while retaining a busy
  worker's owner and dialog result; six actual-QThread controls passed within
  the 148-test focused gate (SIDE-07). This does not identify the historical five-second UI-stall cause.
- Admit calendar-valid dated CISA alerts while retaining existing undated
  categories, URL restrictions, publication freshness and advisory-only output
  (NEWS-02). All 32 new offline cases passed within the focused gate; live CISA
  availability remains unproved.

Prior checkpoint [36dfadf](https://github.com/Ag3nt47/AngeronaSuite/commit/36dfadf1052e5a2e656afa52376b2f310a092446) is published on public main
with all seven README assets verified. Its unsigned archives describe the historical
09c7 source snapshot, not these changed-source files. Exact-head [CI](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/39994972951)
and [Security](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/39994972961) at 17:33 UTC on
23 October showed Security 3/3 and eight non-Python CI jobs passed; four Python
jobs were still running.

Validation: six full suites passed **148 tests**, no failures/errors/skips, with
exact interpreter retirement and MainThread/no QApplication/zero-widget shutdown.
The unchanged tested code snapshot is 1857/ae402; 09c7 packages are historical.
The held-thread queries are inert, CISA cases offline, and no PowerShell, network,
full regression, selfcheck, signed release or physical-protection proof is claimed.

A later lint scan flagged six F821 references in the new test callbacks. The
callbacks now use weak references; the six affected cases passed separately
with exact retirement. These cases overlap the 148-test cohort. Product code
is unchanged; the initial lint failure and original test receipt are retained.

## 1.14.0 — 2026-10-23 published maintenance

- Read shared HKCU Run/RunOnce keys once, retaining separate HKLM views and
  missing/denied coverage. Original R7 findings remain unadjudicated.
- Bind CVE analyses and cached proposals to exact current records and accepted
  request order. Preserve distinct duplicate rows and retain live or unknown
  workers through startup failure, close and asynchronous retirement.
- Reconcile source-conflict resolutions after process interruption only for the
  same explicit choice and verified owned bytes. Partial, changed, replaced or
  unowned candidates remain held. POSIX retry opens require nonblocking/no-follow
  flags and descriptor checks before stream construction; this does not prove
  power-loss recovery or a universal device-I/O deadline.
- Add bounded release-fixture operation tracing without changing checks or
  deadlines. The hosted 6ead Python 3.11 timeout cause remains UNKNOWN.
- Require lossless native receipt review; corrections are advisory artifacts
  separate from authenticated originals.

Validation: initial **214-test cohort**, final **54-test follow-up**, **1,152 AST
checks** and **29-phase default selfcheck** passed. The test cohorts overlap;
68 module rows passed and 18 were explicitly skipped. Exact retirement was
verified. A **90.140-second pair observation completed with coverage gaps** and
352 status/heartbeat samples; all four exported events had
response_authorized=false. This checkpoint was published as 36dfadf; the
publication proof is separate from the retained test and observation receipts.

The [issue review](analysis/live-debug-2026-10-22/README.md) and
[validation record](analysis/live-debug-2026-10-22/validation.json) retain earlier
results, failures and limits. See the [v1.14 feature notes](docs/releases/v1.14.0.md)
for the wider feature set. Source publication does not grant release trust,
installed enforcement or source-activation authority.
