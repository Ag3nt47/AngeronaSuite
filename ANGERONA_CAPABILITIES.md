# Angerona Capabilities

Current development version: **v1.17.8**. This is a present-tense capability and boundary
summary. Operating detail is in the [online Master Manual](docs/master-manual.md)
or its [PDF](Angerona_Master_Manual.pdf);
engineering evidence is in
the [September 23 upgrade](analysis/upgrade-20260923/README.md) and historical
[`analysis/loop/`](analysis/loop/) records.

[1.17.8](docs/releases/v1.17.8.md) adds a filtered module review and
worker-specific next steps. The watchdog tracks pending replacements and
alerts on prolonged retirement. Local evidence hunts read bounded pages
and can run alongside writes in WAL mode. An optional
[continuity check](analysis/validation-1.17.8/README.md) tracks worker
interruptions during endurance tests.

[1.17.7](docs/releases/v1.17.7.md) shows why routine work is slowing
down and when adaptive pacing is recovering. Expired host observations
cannot renew a slowdown. The [continuous checks](analysis/validation-1.17.7/README.md)
require complete samples and track peak and final resource use separately.
Physical-host endurance remains unverified.

In [1.17.6](docs/releases/v1.17.6.md), **Flow Dashboard** checks completed
encrypted transfers against a separate local policy. Choose paired Zeek
`conn.log` and `ssl.log` files in JSON Lines format or normalized completed
flows. For Zeek logs, recent signed local Sysmon events can corroborate a
connection. Angerona records an audit summary. This review captures no
traffic, decrypts no payloads and triggers no containment.

Separately, [SpywareGuard](docs/spyware-guard.md#encrypted-transfers) can
flag increased encrypted traffic after an observed unauthorized read by
the same process. Missing counter or encryption evidence resets the
transfer history. Process totals cannot identify the receiving peer.
The [validation notes](analysis/validation-1.17.6/README.md) describe the
scope of the checks.

In [1.17.5](docs/releases/v1.17.5.md), SpywareGuard can flag an encrypted
upload that spans several samples. A separate [offline tool](tools/review_encrypted_transfers.py)
compares completed flows with a policy you supply. Both findings require
review. The [validation notes](analysis/validation-1.17.5/README.md) separate
blind detector replays from File Integrity Monitor evidence for inert files.

Dashboard **STOP**, tray **Quit** and the detached engine console require
local confirmation. Under CPU or memory pressure, Angerona slows selected
background work. Response tasks keep their usual schedule.

In [1.17.4](docs/releases/v1.17.4.md), SentinelLens checks direct process
relationships between document applications and script hosts across more
event formats. The spyware detector recognizes additional advertising ID
fields in cleartext HTTP. Both findings call for review. Offline Red Team
and Shark replays measure observations separately from verified detections
and containment. The release notes describe independent replay and its limits.

The [1.17.3 version badge](docs/releases/v1.17.3.md) shows the running
version and update progress in the top-left corner of the dashboard.
Background checks and downloads every 30 minutes are optional. Automatic
installation and restart require separate opt-in and a verified external
controller on a Windows source launch. macOS and Linux can check and
prepare candidates for manual review and application. See the
[one-time update from 1.17.2](docs/github-updates.md#moving-from-1172).

In [1.17.2](docs/releases/v1.17.2.md), **Flow → Respond** and status reports
show network isolation as unverified in Source Observe. **Capability
Center** and status reports show per-subscription p95 and p99 callback
times. STOP cancels queued module restarts as shutdown begins.

Open **Settings → General** or search Settings for **Blood**. Click the
droplet and select **Use experimental Blood** to try the WebAssembly
counter for this session.
Python remains the default and fallback for Flow counts and retains all
protection decisions.

The [1.17.1 macOS preview](docs/releases/v1.17.1.md) adds three optional
Observe modules for signed event caching, model integrity and scheduled
briefings. Native Blood runs only in a separate developer benchmark.

The [1.17.0 Flow update](docs/releases/v1.17.0.md) tracks one-second and
ten-second publication rates independently of event history. Recorder
rejections refer to that subscriber alone.

The [1.16.1 source-session STOP update](docs/releases/v1.16.1.md) separates
ordinary-user Windows shutdown from protected installed-service authority. The
canonical launcher bridge rechecks captured source state and preserves exact
inherited epochs; accepted STOP
inhibits that family's recovery. In 1.17.5, each local STOP request starts
locked. An optional session passphrase adds a check for dashboard and tray
controls. The same user, an administrator or the kernel can still end a process.
Cleanup targets owned processes and retains unknown exit/close proof. The bounded
authenticated session store preserves uncertain records. Current source notes
supplement the older **1.15.0 Word/PDF manual** without relabelling that edition.

The preceding [1.16.0 source preview](docs/releases/v1.16.0.md) adds bounded startup and
hourly connection-speed estimates to System Pulse, plus opt-in daily checks of
eight fixed maintained GitHub-tool repositories. It updates the reviewed managed
Zero Breach scanner to v3.0.2. Capacity and utilization are operational metrics,
not protection percentages. Managed scanner preparation requires an exact
reviewed release pin; inert data changes request review and external products are
never silently replaced. Windows Protect and macOS/Linux Observe or Detect retain
their existing authority boundaries.

The earlier [1.15.1 security maintenance update](docs/releases/v1.15.1.md) applies the
reviewed recovery, authentication, source-delivery and alert reliability fixes.
It adds an optional unsigned ordinary-user third-watchdog mode, off by default,
with explicit reduced-protection status and signing-review settings. Signed
installed operation still needs verified own-image signing and protected
enrollment; signature, liveness and response authority remain separate. The
optional observer shares the Core job lifetime and supplies no independent
recovery. Sticky native-cleanup holds and bounded source-input admission keep
unverified helper state explicit. A real signed positive deployment remains
unaccepted; the Word/PDF manual is the older 1.15.0 edition, supplemented by
the current source companions. Optional worker admission isolates failed starts,
scanner GUI quit follows authenticated STOP and cleanup, and bounded interpreter
prefix parsing preserves exact maintenance ownership. AI provider self-tests
explain required write-custody failures without hiding them or inferring malware.

The 1.15.0 hardening milestone adds provider-specific canary context, WER
precursor correlation, program-firewall identity custody, independent freshness
composition, [independently signed recorder epochs](docs/recorder-integrity.md),
an installed virtual-account engine boundary and status-only console, bounded
servicing-queue review and TPM certification verification. The explicitly
enrolled [managed driver-policy service](docs/managed-driver-policy.md) adds a
reviewed unsigned deny-policy workflow; default v1 remains diagnostic-only.
Its [version notes](docs/releases/v1.15.0.md) distinguish implemented source
controls from signed deployment, physical enrollment and native acceptance.
The [fresh Full-mode review](analysis/hardening-v1.15-2026-10-30.md) keeps actual
coverage gaps, CPU/UI pressure and the host AI attestation failure visible.
Native shutdown availability remains a P0 unresolved finding: one later normal
exit does not establish a fix for a prior PySide access violation. Crash-log
arming now has explicit coverage receipts, but later missing diagnostic files
have an unproved cause. See the current release notes before deployment claims.

The preceding 1.14.2 source update added [GitHub Tools and pinned Zero-Breach integration](docs/zero-breach-toolkit.md),
a shared priority SpywareScan workflow, visible tool credits and typed breach
review with scoped response controls. Source Observe mode does not authorize
host mutation. Elevated toolkit execution, optional advanced dependencies and
signed-release acceptance have explicit limits in the
[1.14.2 version notes](docs/releases/v1.14.2.md).

The v1.14.0 update adds [Live AI Review](docs/live-debug-harness.md), a bounded
read-only local alert/error stream for authorised AI-assisted debugging,
SpywareGuard's dedicated top-right window, responsive header controls and
governed bulk module startup. The [interaction map](analysis/live-debug-2026-10-22/interaction-map.md)
records shared dependencies, fixes and unresolved observations.

All nine requested upgrades are part of the
[v1.14 integration and acceptance register](docs/releases/v1.14-security-integration.md).
Their current implementation includes expiring four-stage readiness, an enrolled
independent-witness protocol, an isolated diagnostic response service,
authenticated operator approval contracts, opt-in native identity/browser
collectors, staged Windows prevention, isolated recovery and exact-payload
holdout evaluation. Deployment and efficacy remain separate acceptance gates:
the native process-bound egress adapter, independent authorities and signed
installed-service deployment are not supplied by passing source tests.

The active-development integrity preview combines
[UGCAP and the rotating Enclave Mesh](docs/ugcap-enclave-mesh.md): explicit
offline baseline enrollment, Windows TPM key proof, BLAKE3 source verification,
reviewed recovery and authenticated local producer/handler traffic. Its own tab
shows the challenge, diff and readiness state. Strict source bootstrap requires
enabling the feature and restarting; missing proof keeps managed workers held.
Fresh X25519 exchange rotates local traffic keys every ten seconds. These are
process-held capabilities, with the limits described in the guide.

[SpywareGuard](docs/spyware-guard.md) is also a new preview, with its own
dashboard, bounded persistence/memory audits, telemetry heuristics, reviewed
research indicators, single-rule exact-target response requests, inert sandbox,
dated intelligence strip and opt-in independent emergency watcher. The Windows
catalog now discovers **86 capabilities**. Encrypted forensic copies supplement
the existing plaintext journaled quarantine; kernel hooks, arbitrary API
interception, mobile device scanning and automatic persistence deletion remain
outside this preview's implemented scope.

Users may edit the MIT-licensed implementation and add security features of
their own choosing. [Contributing](CONTRIBUTING.md) and
[Writing modules](docs/writing-modules.md) explain the extension contracts.
Intentional source changes require a reviewed new UGCAP baseline; an existing
baseline is never silently replaced or updated to accept drift.
When an independent witness is required, changed vault/baseline identities also
need separately reviewed witness enrollment or reconciliation. The **UGCAP >
Independent Witness** tab uses a private-PKI/mTLS endpoint ending in
`/v1/ugcap-witness`, an exact TLS certificate pin and authority Ed25519 public
PEM, with separate host/witness signing roles. The panel deploys no external
witness; disabling the gate or deleting/resetting its retained state cannot
establish freshness.

## Core proposition

Angerona is a local-first EDR/NDR/SOAR and digital-forensics workbench for
Windows-focused home labs, defensive research, purple-team practice, and
security-engineering portfolios. It brings telemetry, detection, correlation,
investigation, governed response, recovery, local AI, and non-destructive
validation into one PySide6 desktop application.

The [October 18 maintenance](analysis/hardware-adaptation-2026-10-18/README.md)
extends routine pacing to RAM pressure, pauses selected unattended presentation
timers, reduces idle processing, and adds per-module contract checks with
independent self-check challenges and recorded timing evidence. The
[operator guide](docs/hardware-and-selfcheck.md) explains the settings and
limits. That maintenance left the then-current catalog size and platform
declarations unchanged.

The [Chill follow-up](analysis/chill-efficiency-2026-10-18/README.md) adds an
explicit optional-work budget, slower presentation, suspended idle cosmetics,
and longer empty recorder waits with immediate arrival wakeups. Local Ollama
startup and model requests remain blocked in every Chill state, including alert
escalation, until the operator manually switches Chill off. Self-check records
the blocked AI capability as a skip, without starting the service.

The source [Safe Startup supervisor](docs/safe-startup.md) can invoke one
bounded verified repair for recognized runtime, dependency and Tk/Qt failures,
preserve the old environment, and repeat the complete checks. Checkout/helper
locks exclude concurrent startup; durable transaction identities gate recovery
after interruption. Repair uses fixed signed/hash-locked tools, preserves
operator state and evidence, and retries in Chill without starting Ollama.
Unknown failures and missing trust, custody or persistent storage stop startup.
The signed package retains its installer repair boundary.

The current security model separates four kinds of claims:

- **Integrated:** a production path is connected to the application and covered
  by its local contract.
- **Observe-only:** a module evaluates evidence but cannot mutate the host.
- **Injected authority:** a caller must supply a trusted producer, verifier, or
  separately privileged adapter.
- **Deployment-dependent:** the repository supplies code and fail-closed
  configuration gates, but cannot create external custody, publisher trust,
  hardware state, or an independent failure domain.

## v12 capability contract and operator surfaces

- Exactly **86** built-in capabilities are present in the current
  Windows-target inventory. Every capability receives the same validated v12
  contract and operational lifecycle/freshness/loss snapshot.
- Contract fields cover implementation version, platform, mode, permissions,
  inputs/outputs, egress, retention, response authority, dependencies,
  conflicts, settings, self-test, restart/loss behavior, and resource budget.
- The current inventory contains **13 native declarations** and **73 explicit
  compatibility adapters**. Process Monitor and Adversary Combat now declare
  their actual platforms, budgets, inputs, retention and response boundaries.
  The historical 84-capability inventory had 9 native contracts and 75 adapters;
  SpywareGuard and UGCAP added capabilities. Declaration completeness creates
  no new authority or collection, detection or response evidence.
  Compatibility metadata gaps remain visible and lower assurance
  while module implementation versions remain independent of the application
  release version. Neither label implies equal platform support, evidence
  completeness, response authority, or independent efficacy.
- Capability Center and Module Inspector provide search, filter, typed sorting,
  bounded details, source/dependency/path information, and live operational
  evidence. Contract export remains machine-readable.

## September 23 maintenance capabilities

- **Automatic file containment:** a real YARA scan supplies typed positive
  evidence and the observed file digest to the live response worker. Native
  Windows inert file/ZIP checks verified quarantine, signed outcomes and Undo
  without Ollama or manual dispatch. Shark native credit now verifies the
  exact registered producer and its current scan receipt. This evidence covers
  the tested path, not every Shark step or all real-world attacks.
- **Bounded background work:** rich shared process collection preserves loss
  and process birth identity; YARA caches unchanged files and bounds archive
  metadata before expansion. Partial archives retain real findings and explicit
  coverage gaps. Component benchmarks are separate from whole-host stability.
- **Alert retention:** a background writer rotates disposable runtime alerts
  at 4 MiB. Configurable age/size cleanup defaults to 30 days / 256 MiB and
  excludes active or pinned segments, signed records, cases and recovery data.
  Protected or inaccessible files can leave usage above the target.
- **Detached engine:** an optional ordinary-user protection process survives
  closure of its console. Authenticated bounded IPC carries live events,
  readiness and typed controls; native per-user startup definitions are
  available. Privileged Windows service deployment remains a signing and
  native-acceptance gate.
- **Integrated AI file integrity:** explicitly enrolled instruction, memory
  and tool-definition digests gate mapped Assistant/broker actions. Windows
  retains approved file custody; POSIX withholds mapped mutations when it
  cannot provide immutable custody. This does not enforce arbitrary external
  agents' tools or socket traffic.
- **Recovery and detection evaluation:** CLI workflows create and verify a
  real encrypted restore drill and replay labelled rule-quality cohorts.
  Local restoration is not independent backup assurance; replay does not
  execute attacks or measure unlabelled field false-positive rates.

These extend existing modules and core workflows without increasing the catalog.
[Commands, settings and evidence](analysis/upgrade-20260923/usage.md).

## Endpoint, network, and evidence visibility

- Windows Event Tracing for Windows, Windows Management
  Instrumentation/Common Information Model, Antimalware Scan Interface, Windows
  Filtering Platform, Defender, Security log, Code Integrity, OpenSSH, and
  Sysmon telemetry.
- Process lineage, file integrity, persistence, memory injection, LSASS-access
  indicators, shadow-copy tamper, ransomware, command-and-control cadence,
  removable media, vulnerable-driver posture, deception, YARA/YARA-X, and
  network behavior detection.
- Community ID v1, OCSF 1.8 mappings, Suricata and Zeek evidence, guarded
  read-only osquery snapshots, cases, causal timelines, Evidence Lattice
  correlation, Telemetry Expectation Contracts, and MITRE ATT&CK mapping.
- **SentinelLens** accepts bounded live EventBus evidence plus explicit Syslog,
  Windows Event, NetFlow, JSON, JSONL, and array imports. Its local graph maps
  process, network, file, technique, correlation, and proof relationships;
  clickable nodes and sortable anomaly rows expose exact evidence identity,
  deterministic selection reason, path fields, attack-chain narrative, and
  proposal-only remediation. An app-owned background service uses a bounded
  non-blocking queue and exposes drop/parser/analysis health without slowing
  EventBus producers. Optional language-model narrative is restricted to a
  strict loopback endpoint; there is no cloud fallback, public/LAN listener, or
  telemetry export.
- Authenticated local EventBus persistence protects record bytes. The
  **Sensor Provenance Broker** separately authenticates enrolled producer
  identity, exact event schema, sequence continuity, replay state, and loss
  metadata before a fixed-schema consumer can advance trusted state.
- Source completeness, freshness, loss, overflow, platform, and privilege
  remain explicit. Unknown or incomplete evidence never silently becomes
  healthy.

## Advanced actor-neutral defensive hardening

### SSH, tunnels, and ordered tradecraft

- **SSH Surface / Key / Tunnel Guard** inventories bounded OpenSSH configuration
  and Include graphs, configured key/CA/principals sources, public-key
  fingerprints, file and parent custody, services, listeners, authentication
  evidence, and normalized forwarding activity.
- Live SSH evidence is admitted only through a broker-authenticated
  `OpenSSH Auth Event Collector` identity with an exact event type, fixed
  provider/channel/message schema, and loss-aware sequence continuity.
  Consumer-schema rejection occurs before continuity state advances.
- The guard never reads a private key or credential, attempts a login, probes a
  listener, opens a tunnel, or changes configuration. It does not retain or
  publish full command lines, full commands, or raw endpoints.
- **Temporal Tradecraft Correlator** performs bounded, restart-aware ordered
  correlation across SSH persistence, sessions/tunnels, network-path drift, and
  event-log clear evidence. Supplied evidence without broker provenance is
  confidence-capped and cannot silently seed trusted producer history.

### Event-log clearing and recovery

- **Audit Log Integrity Guard** observes explicit clear/tamper event identities,
  logging-service and audit-policy changes, continuity and generation gaps,
  record reuse, retention regression, provider/channel mismatch, and
  authenticated cursor damage.
- Generation-consistent staging and bounded replay detect clear/refill races.
  The module never clears, changes, exports, or restores an operating-system log.
- **Immutable Recovery Assurance Guard** evaluates externally signed backup
  statements for exact revision/archive/manifest cohorts, copy and
  failure-domain diversity, signer separation, recency, encryption,
  immutability, offline/offsite posture, and digest-bound restore tests.
- Excessive future timestamps, mixed cohorts, unreadable or linked evidence,
  unbounded directories, and unstable files fail closed. Angerona cannot
  recreate log entries or other evidence deleted before collection.

### Identity, platform, drivers, and peripherals

- **Identity Session Guard** performs privacy-tokenized LUID/session,
  device-code, new-device, browser-store, remote-management, and privilege-
  transition analytics over structured supplied evidence. It does not acquire
  credentials, tokens, browser contents, or cloud sessions.
- **Driver Provenance Guard** joins bounded driver image hashes,
  Authenticode/catalog evidence, blocklist disposition, Hypervisor-Protected
  Code Integrity, and Secure Boot posture. Overflow is explicit and missing
  evidence remains unknown. It is read-only and cannot unload, disable, delete,
  or quarantine a driver.
- **Platform Attestation Guard** evaluates Secure Boot, virtualization-based
  security, code integrity, boot flags, and Trusted Platform Module presence.
  It reports hardware attestation only when an injected verifier validates a
  fresh nonce-bound quote; the default collector does not fabricate one.
- **Peripheral and DMA Posture Guard** observes Kernel DMA/IOMMU, Thunderbolt,
  USB4, removable-storage, and device-install posture without changing device
  state. Linux removable absence is complete only when every enumerated flag is
  a stable, no-follow, valid zero.
- These local posture sensors do not prove device firmware, a physical
  transmitter, a malicious kernel, or hardware outside the evidence boundary.

## Zero trust and Personal Sentinel

Intended topology:

```text
Angerona host
  -> operator-controlled Personal Sentinel gateway/firewall
  -> upstream/ISP router
  -> Internet
```

- **Zero-Trust Network Path Monitor** treats every active physical Wi-Fi and
  Ethernet path as untrusted regardless of private address, profile, or
  location. Purpose-specific tokens preserve restart-safe Domain Name System,
  Dynamic Host Configuration Protocol, route, gateway, profile, interface, and
  path-addition drift without retaining raw local identifiers.
- The enrolled **Personal Sentinel gateway client** can attest one exact private
  HTTPS default gateway with ordinary certificate/hostname validation, a leaf
  certificate pin, nonce/freshness, expected policy digest, optional mutual TLS,
  complete IPv4/IPv6 route evidence, and unchanged pre/post route context.
- Introduced in v1.11.0, Angerona supplies a separately operated **Personal Sentinel reference
  authority/server** for mTLS-authenticated requests, Ed25519 response/state
  receipts, trusted time, and monotonic compare-and-swap evidence. The service
  has bounded pre-authentication and authenticated workers, an OS singleton
  lease, durable sequence floors, and an irreversible shutdown lifecycle.
- The reference server is not a bundled appliance or managed service. Operators
  must provision its private host, certificates, key roles, protected state,
  enrollment, monitoring, backup, and recovery.
- Neither Sentinel component performs router discovery, router configuration,
  credential storage, route changes, firewall mutation, remote administration,
  or firmware trust. A positive result labels only the exact observed first-hop
  path and grants no implicit endpoint, identity, application, destination, or
  upstream-router trust.
- Local authenticated floors resist ordinary corruption/replay but not
  privileged whole-host snapshot rollback. That attacker model requires a
  policy-bound Trusted Platform Module or a separately administered witness
  outside the restorable host.

## Guided Host Adaptation and recovery

- **Guided Auto Adapt** presents the closed Balanced, Public, and Emergency
  Lockdown profiles with explicit apply and baseline-enrollment choices.
- The workflow performs one audit, rejects incomplete evidence, constructs an
  immutable plan, and runs a no-write simulation. Accepted choices are copied
  immutably before background work. An optional mutation requires a separate
  confirmation of the exact plan; contextual automation remains proposal-only.
- The explicitly enrolled recovery baseline is HMAC-authenticated, host-bound,
  non-replaceable, and required before mutation. It restores the complete
  Windows Firewall policy, which is the complete mutation scope of Host
  Adaptation. Hardware, services, ports, applications, and network context are
  observations, not whole-host rollback state.
- Every apply also captures a pre-change snapshot. An HMAC transaction journal,
  exact postcondition verification, compensation, startup reconciliation, and
  circuit breaker cover interrupted or failed firewall changes.
- **Run safe automatic checkup** audits once and simulates all registered
  profiles without writing.
- Remote-session anti-lockout uses fresh bounded SSH/current-session evidence,
  Windows Terminal Services enumeration, and common third-party remote-control
  agent process checks. Unknown or failed evidence cannot authorize a mutation.
- **Windows Prevention** adds bounded background inspection and staged plans
  for the fixed native Logon audit subcategory, with a durable authenticated
  prior-state journal, exact separately approved restore and independent
  native readback. The protected backend requires two independently enrolled
  operator proofs and a single-use capability. The source UI and diagnostic
  service have no mutation consumer; apply remains held without deployment.
  HVCI, driver blocking, LSA, App Control and Secure Boot have compatibility and
  recovery guidance, not deployed writers or inferred runtime enforcement.
- **Independent Recovery** imports explicitly selected authenticated encrypted
  archives and enrolled signed backup-copy statements through **Adaptation >
  Independent Recovery**. Its running guard and an open UGCAP workspace gate
  are required. Enroll an independently trusted 32-byte Ed25519 public key as
  base64 and select the local ciphertext and signed statement explicitly.
  Original 32-byte encryption/audit keys or existing protected OS-store keys
  unlock a fresh private extraction and byte reread; no replacement keys are
  generated. The revision is the signer's association with that tested archive,
  not proof of a Git checkout or full-system reconstruction. Checked age and
  measured duration remain separate observations.
- Recovery keeps up to **16** private decrypted test directories for rechecks;
  capacity requires operator review without automatic deletion. Recurrence is
  opt-in at **1–720 hours** on the existing guard worker, needs reusable protected
  keys and resets when the worker/process stops. One-shot unlock material is
  never retained for scheduling. Local drills do not establish physical
  separation, host-loss survival or independently administered backup custody.

## Governed defensive response

- Adversary Combat supports exact-peer blocks, exact-executable isolation,
  verified process suspension/termination, exact-file quarantine, bounded
  deception, and explicit host isolation.
- Signed response contracts and capability tokens bind action type, process
  birth, executable/file identity, peer, lifetime, sequence, and escalation
  scope. Durable epochs/high-water state prevent ordinary capability reuse
  across authority restart.
- Durable fsynced intents, verified postconditions, exact Undo, startup
  recovery, idempotency, compensation, and mutation-circuit breakers make
  state changes visible and recoverable.
- Protected/system processes, stale identities, ambiguous evidence, and weak
  cross-entity signals fail closed. SOAR surfaces reconcile signed receipts;
  submitted work is never displayed as verified success.
- The **Process Egress Lease Broker** can authorize/audit narrow, short-lived
  process/start/user/destination/path/budget decisions. The shipped
  **Process Egress Lease Guard** is observe-only. Socket enforcement requires a
  separately privileged injected connection-admission adapter and a retained
  OS process/executable identity lease.
- Enrolled issuer/subject/key proofs bind high-impact broker, policy and safe
  session approvals to the exact operation. Labels alone cannot authorize
  these operations, aliases count once, and revocation/freshness are checked
  before execution. Not every existing critical settings or baseline-change
  call site is connected to these contracts yet.
- The isolated Windows response-service transport authenticates native pipe
  users and verifies the actual signed installed service before sending data.
  Its shipped operations are status, operator-proof checking and candidate
  inspection. It exposes no host-mutation endpoint; signed frozen deployment,
  publisher pins and protected enrolled state remain prerequisites.

## Release and supply-chain trust

- The only supported **public first-install** Windows contract is a signed,
  full-trust x64 MSIX. Windows validates the package block map and provisioned
  publisher identity before activation.
- Building a public MSIX requires an exact externally configured package name
  and publisher distinguished name, protected publisher certificate, pinned
  Windows SDK toolchain, and clean release gates. The repository makes no
  Microsoft Store deployment claim; enterprise/App Installer trust policy and
  clean-VM acceptance remain deployment work.
- Classic Inno Setup is non-public and prior-approved-install migration-only.
  It performs unelevated preflight and delegates UAC/mutation to the protected
  installed updater; it is not a public asset or first-install trust bootstrap.
- The portable ZIP is upgrade-only. Its installed native verifier reconstructs
  threshold release authorization, validates exact payload manifest/catalog,
  software bill of materials and provenance digests, enforces separately
  enrolled 2-of-2 Ed25519 roots, compares numeric version/sequence floors, and
  advances protected state before target mutation.
- Signer responses contain a signer label, statement digest, and signature—not
  a replacement public root. Finalization requires the exact externally
  supplied root policy and its protected SHA-256 digest.
- Windows access-control lists protect the local portable floor, but a
  privileged whole-host rollback can restore it with the filesystem unless a
  hardware or independent monotonic witness anchors freshness.
- **Release Transparency / Anti-Rollback Guard** remains an observe-only runtime
  verification layer; first-install authenticity is an operating-system
  package/deployment responsibility, not a post-start module claim.

## ARIA, retrieval, and operator visibility

- Local Ollama-backed triage, runbook retrieval, defensive briefings, typed
  assistant tools, and explicit provider controls.
- Typed keyboard confirmation is required for consequential ARIA actions.
  Voice, gestures, callbacks, retrieved text, model output, and untrusted
  content cannot confirm host mutation.
- The governed `aria-defense-llama3` pack uses exact manifest/blob checks,
  bounded resource admission, evaluation, activation, rollback, and removal.
  Knowledge packs and model output are non-executable data.
- **ARIA Defense Memory v1.1.0** is an 18-entry capability, usage, defensive-
  measure, and actor-neutral tradecraft reference. Strict schema, stable
  non-reparse reads, structural/text budgets, and the canonical pinned digest
  `sha256:97a7771a9ce38ac66c6889dc90e0d591b64e07c2f169a0cebd7a57c119d67d57`
  gate admission.
- Defense Memory defines no tool and grants no authority. Local retrieval can
  use the full admitted reference; an already enabled cloud fallback may
  receive at most one highest-ranked canonical excerpt after bounded redaction.
- **RAG Provenance Guard** validates explicitly configured, root-confined,
  digest-bound future retrieval sources and emits inert taint/trust labels. It
  does not mutate an index or Defense Memory and requires a caller-owned
  verifier for publisher-signed tiers.
- **Live Defense Activity** displays five or fewer sanitized public EventBus
  summaries plus coarse module state. It never reads raw event details, source
  code, executing code, private model reasoning, or chain-of-thought.

## Investigation, validation, and operations

- Live Alerts, Resolve Center, SOAR Queue, Scan Center, Top Talkers, cases,
  bounded hunts, legal hold, custody verification, threat intelligence, local
  asset/software-inventory views, audit export, and detection-content lifecycle.
- Flow Dashboard / Local SOC, ATT&CK heat/coverage views, Upgrade Console,
  watchdog, telemetry, AI/model management, and tab-aware Source Sandbox.
- Non-destructive Red Team and Shark Attack campaigns use bounded reversible
  markers rather than exploits, credential theft, persistence, or remote
  infrastructure.
- Maximum Adversary Combat validation exercises detector admission, signed
  response authority, verified closure, Undo/cleanup, and journal integrity.
- Shared tables sort severity and risk by typed values. Live Defense, alert,
  Context Info, adaptation, CVE, capability, and governed-path rows open bounded
  details rather than implying unavailable evidence.
- Alert analysis is bounded to two active workers and six queued exact event
  identities. Temporary suppression is exact-rule, confirmed, 15-minute,
  audited, undoable, and unavailable to integrity alerts.
- SOAR clear is an atomic recoverable archive/restore operation with a digest
  manifest. The digest is not represented as an independent signature. CVE
  detail work is owned, interruption-aware, and nonblocking.

## Delivery, mutation, and standards contracts

- SIEM and Remote Bridge use durable bounded outboxes, revision cursors,
  drain-stage-drain ordering, explicit gap receipts, leases/retry/dead-letter,
  persistent idempotency tombstones, and HMAC-authenticated mutable state. The
  durable queue key is independent of transport-key rotation.
- Settings and protected credentials use atomic replacement and compensation
  across exact settings bytes, secure-store values, environment projection,
  and autostart. Intel Sync uses atomic generation/cancel/status publication.
- Evolution, mitigation tuning, contextual adaptation, and unapproved
  behavioral learning remain proposal-only. Behavioral activation requires an
  exact SHA-256 approval and returns to pending review on hash drift.
- Process, driver, and direction-specific firewall remediation binds exact
  identity, return codes, postconditions, and rollback. Ambiguous ACL lockdown
  is not a production automatic action.
- The curated standards contract is ATT&CK **19.2** across **15 Enterprise
  tactics**, Navigator **5.3.2** / layer **4.5**, constrained-preview OCSF
  **1.8.0**, and a deliberately limited Sigma evaluator with atomic bounded
  admission/refusal receipts.
- IPC Guard is a protected-store authenticated loopback diagnostic admission
  preview. It is not a production payload consumer, remote channel, or
  TPM-backed transport.

## Platform contract and module discovery

The current shared catalog has **86** identities. Platform declarations do not
prove that an optional hardware backend or response adapter is available.
UGCAP's implemented hardware backend is Windows TPM; its other platform entries
surface unsupported prerequisites instead of substituting software keys.

The following declaration counts are the historical 84-capability snapshot,
before the SpywareGuard and UGCAP additions:

| Platform | Product scope | Historical entries declaring support |
| --- | --- | ---: |
| Windows | **Protect** depends on installed trusted authority and each action's prerequisites; ordinary-user source remains Observe/development scope. | **81** |
| Linux | **Observe + optional eBPF:** rootless shared-core visibility with an explicit privileged BCC/eBPF supplement. | **20** |
| macOS | **Observe preview:** privacy-minimized shared-core visibility; no native enforcement claim. | **19** |

These overlapping historical declaration counts are not active module counts. Runtime
running/enabled counts exclude unsupported, disabled and unconfigured optional
integrations. Failed expected sensors remain visible; quiet telemetry alone is
not grounds to disable a sensor or conceal a coverage gap.

## Best-fit use cases

- Advanced Windows home lab and self-hosted defensive workstation.
- Blue-team, SOC, incident-response, detection-engineering, and ATT&CK learning.
- Safe purple-team validation of detections and response/recovery contracts.
- Defensive investigation of SSH persistence/tunnels, erased or discontinuous
  Windows logs, identity/session anomalies, vulnerable-driver posture, and
  suspicious Wi-Fi/Ethernet path drift without actor attribution.
- Local-AI security research with explicit provenance and authority boundaries.
- Operator-controlled intermediate gateway/firewall experiments with the
  supplied Sentinel contracts and a separately administered reference service.
- Security-engineering portfolio demonstrating GUI, telemetry, response,
  recovery, secure release design, tests, and honest platform boundaries.

## Validation snapshot

- The current v1.14 [issue register](analysis/live-debug-2026-10-22/README.md)
  records independently retested witness, recovery, readiness, pipe lifecycle
  and approval boundaries.
  The earlier broad snapshot (5,991 passed / 5 failed / 32 skipped) ran while
  source changed; exact-node rechecks passed but do not make it current-tree
  proof. A 29-phase selfcheck accounted for 86 modules and exited normally before
  the last small fixes. The first frozen-tree full run was aborted at a legacy
  recovery fixture that did not terminate. Its corrected-fixture full rerun,
  refreshed selfcheck and longer observations remain pending in the
  [validation record](analysis/live-debug-2026-10-22/validation.json).
- Local complete regression (October 21, commit `306911a`): **5,107 passed / 25 skipped /
  0 failures or errors**, 2,639.339 seconds in JUnit. All 994 Python source
  files matched before and after; original containment and sandbox deadline
  cases passed. [Verified record](analysis/timeout-rootcause-2026-10-21/README.md).
- The later [hosted CI follow-up](analysis/ci-scan-followup-2026-10-21/README.md)
  corrects the test observation phase and inherited coordinator priority,
  adds CI exit diagnostics, fixes presentation-timer access to destroyed native
  windows and history-worker signal ownership, and narrowly accounts for
  secret-scan false positives. The historical regression record is preserved;
  subsequent local and hosted results have their own source boundary.
  Code commit `5919c67` passed all four hosted Python versions (5,150 passed /
  12 skipped each), all eight other CI jobs and all three security jobs, with
  clean native interpreter exits.
- Historical September upgrade serial regression suite after code freeze:
  **4,303 passed / 20 skipped / 0 failed**, 478.73 seconds. See the linked
  upgrade validation record below for that scope and separate native acceptance.
- Current catalog: **86 capabilities**, including the new SpywareGuard and
  UGCAP previews. The historical read-only 84-capability inventory contained
  **9 native contracts** and **75 compatibility adapters**, without duplicate
  identity. The exporter starts no module workers.
- Corrected startup-repair full regression (October 21): **5,230 passed / 25 skipped**,
  clean native/session/SystemExit status, completed unconfigure and atexit;
  1,018 source/lock inputs unchanged, including 1,002 Python files.
- Pre-preview isolated **Chill-locked** selfcheck (October 21): **28 phases passed / 0 failed**.
  Its 84 module rows reconcile to **66 PASS / 18 prerequisite SKIP** results;
  the separate event-pipeline check also passed, as did all nine independent
  verifier checks. Earlier Full-mode diagnostics correctly refused an existing
  wildcard Ollama listener; that module failure remains recorded. Skips are not
  live sensor passes. [Corrective startup-repair evidence](analysis/startup-repair-2026-10-21/hosted-followup.json).
- The subsequent [Self-Test / Red Team button review](docs/selftest-redteam-button-review.md)
  records its 28-phase, 85-module checkpoint before UGCAP was added. The
  [Adaptation review](docs/adaptation-button-review.md) documents a 4.321×
  median ratio for injected probe scheduling; the Red Team review records an
  approximately 34× faster PID-count query on its host. These are component
  measurements, not whole-program speed or attack-detection efficacy.
- Native scan-to-containment, detached-engine lifetime, encrypted recovery and
  the regression-run results are recorded with their scopes in the
  [upgrade validation record](analysis/upgrade-20260923/validation.md).
- Prior source-launcher native CI passed on Intel and Apple Silicon macOS and
  Ubuntu; that evidence does not establish new service deployment or signed
  installer acceptance. [Native CI record](analysis/deep-review-20260923/publication-followup.md).

Focused groups overlap. They are not a final-suite total or clean-machine
publisher/deployment proof.

## Honest limits and residuals

- Not independently certified, externally benchmarked, or validated at
  commercial fleet scale; not a drop-in replacement for a supported enterprise
  EDR/XDR product.
- Publisher identity, protected signing environments, enrolled root custody,
  App Installer/enterprise policy, clean-VM release acceptance, external
  backup/witness failure domains, and hardware monotonic state are not created
  by repository code.
- Personal Sentinel is a supplied reference service and client contract—not a
  turnkey appliance, router manager, firmware attestor, or remote-control plane.
- Appraisal and observe-only modules cannot prove truth after Administrator,
  SYSTEM, kernel, firmware, producer, verifier, or external-authority compromise
  inside their declared trust boundary.
- The immutable Host Adaptation baseline is complete for Windows Firewall
  policy only; it is not whole-host configuration or disaster recovery.
- Durable outbox HMACs do not independently witness row deletion or rollback of
  the entire local database. Delivery is at least once and can duplicate;
  transport-key coordination still uses restart epochs.
- The ATT&CK catalog is curated, OCSF/Sigma support is constrained, and IPC
  Guard is diagnostic admission rather than a production transport.
- Event-log continuity evidence cannot reconstruct data already erased.
- In-process admitted extensions retain the suite token; legacy trusted
  PowerShell collectors still have a broad policy surface; path-wide firewall
  mutation still lacks the preferred retained OS process/executable-file lease.
- Long elevated soaks, physical sleep/resume, clean-machine
  install/upgrade/uninstall, native Linux/macOS artifact acceptance, field
  false-positive baselines, and independent defensive efficacy remain external
  gates.
- No offensive payload, hack-back, remote exploitation, credential theft,
  arbitrary response shell, log deletion/evasion, automatic router mutation,
  downloaded executable skill, unverified model, or unsigned kernel component.

## Primary references

- [Velociraptor client monitoring](https://docs.velociraptor.app/docs/clients/monitoring/)
- [Wazuh Active Response](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html)
- [Fleet GitOps YAML policies](https://fleetdm.com/docs/configuration/yaml-files)
- [osquery configuration and packs](https://osquery.readthedocs.io/en/5.12.1/deployment/configuration/)
- [Elastic detection-rules](https://github.com/elastic/detection-rules)
- [Velociraptor Artifact Exchange](https://docs.velociraptor.app/docs/artifacts/exchange_reference/)
- [MITRE ATT&CK version history](https://attack.mitre.org/resources/versions/)
- [ATT&CK Navigator layer 4.5](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)
- [OCSF 1.8 observables](https://raw.githubusercontent.com/ocsf/ocsf-schema/1.8.0/objects/observable.json)
- [Sigma rule specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
- [CISA AA25-239A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-239a)
- [NIST SP 800-207 Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [MITRE ATT&CK T1070.001 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)
- [Microsoft OpenSSH Server configuration for Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)
- [Microsoft Storm-2372 device-code phishing](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)
- [Microsoft Kernel DMA Protection](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [Microsoft Windows measured boot and health attestation](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/protect-high-value-assets-by-controlling-the-health-of-windows-10-based-devices)
- [IETF RFC 9334 RATS architecture](https://datatracker.ietf.org/doc/html/rfc9334)

These references guide actor-neutral defensive engineering and do not support
state or agency attribution.
