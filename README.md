![Angerona Security Suite: open-source EDR, NDR and SOAR. Detect, stop, remove, recover.](assets/angerona-intro.png)

# Angerona Security Suite

Angerona brings endpoint detection and response (EDR), network detection and
response (NDR), and security orchestration, automation, and response (SOAR)
to a local desktop. Investigate alerts, scan files, follow a process tree
and review a proposed response from one dashboard.

Built for home labs and security research. Core checks run locally. Optional
AI explains findings. Sensor coverage and permission to act depend on your
platform and installation.

[![CI](https://github.com/Ag3nt47/AngeronaSuite/actions/workflows/ci.yml/badge.svg)](https://github.com/Ag3nt47/AngeronaSuite/actions/workflows/ci.yml)
[![Security](https://github.com/Ag3nt47/AngeronaSuite/actions/workflows/security.yml/badge.svg)](https://github.com/Ag3nt47/AngeronaSuite/actions/workflows/security.yml)
![License](https://img.shields.io/badge/License-MIT-green)

**Source preview 1.17.8** · [Downloads](#downloads) · [Capabilities](#capabilities) · [What's new](#whats-new-in-1178) · [Benchmarks](#measured-results) · [Manual](docs/master-manual.md)

<a id="see-angerona-in-action"></a>

## Video overview

[![Angerona promotional video: a quick feature tour, then a simulated breach with synthetic data and no host actions](docs/media/promo/angerona-promo-poster.png)](docs/media/promo/angerona-promo.mp4)

[Watch on YouTube](https://youtu.be/STuzIoArZh4) · [Download the narrated tour](docs/media/promo/angerona-promo.mp4) (3½ minutes, 73 MiB) · [30-second preview](docs/media/promo/angerona-promo-preview.gif) · [Captions](docs/media/promo/angerona-promo.en.srt)

The video follows a simulated breach using synthetic data. No host actions
take place. [Follow the walkthrough](docs/video-walkthrough.md) or open
**Help → Take the interactive tour**. [View screenshots](#more-application-views)
or [play the title animation](assets/angerona-intro.gif).

## Downloads

[Download the current source ZIP](https://github.com/Ag3nt47/AngeronaSuite/archive/refs/heads/main.zip) ·
[Release downloads](https://github.com/Ag3nt47/AngeronaSuite/releases)

### Choose your installation

| Platform and purpose | Start here | Authority and availability |
| --- | --- | --- |
| Windows signed installed release | [Check Releases for an accepted signed package](https://github.com/Ag3nt47/AngeronaSuite/releases) | Use an available trusted-publisher `Angerona-<version>-win64.msix` and its adjacent SHA-256 file. It needs no Python or terminal setup. Signed Protect, native service acceptance and clean-VM release gates remain separate requirements. |
| Windows source development | [Clone this repository](https://github.com/Ag3nt47/AngeronaSuite), then run `Install-Angerona.bat` as your ordinary user | Unelevated Observe/development in Chill Mode. Source startup cannot create signed installed Protect authority. |
| macOS 14+ source | [Start-Angerona-macOS.command](Start-Angerona-macOS.command) | Observe preview; Intel, Apple Silicon and Rosetta detection. [Prerequisites](docs/NATIVE_INSTALL.md). |
| Intel macOS 13 source development | [Start-Angerona-macOS.command](Start-Angerona-macOS.command) | Explicitly unsupported Observe/test build. The guided launcher offers compensating pinned YARA-X and cryptography source builds; it never claims installed Protect authority. [Limits and prerequisites](docs/NATIVE_INSTALL.md#intel-macos-13-ventura-unsupported-development-path). |
| Linux source | [Start-Angerona-Linux.sh](Start-Angerona-Linux.sh) | Observe with optional explicitly configured eBPF. [Prerequisites and native scope](docs/NATIVE_INSTALL.md). |

<details>
<summary>Estimated download and disk space</summary>

These planning ranges cover the app and
its runtime in decimal gigabytes (GB). Optional models, accumulated security data
and separate installation staging require additional space.

| Installation | Estimated first download | Estimated app/runtime disk use |
| --- | --- | --- |
| Windows signed package, when available | Pending a measured release build; use the accepted asset's listed size | Pending measurement; allow several GB for separate runtime extraction and installation/upgrade staging |
| Windows source setup | 0.35–0.60 GB | 1–2 GB |
| macOS source setup | 0.50–0.75 GB | 1.5–3 GB |
| Linux source setup | 0.30–0.50 GB | 1–2 GB |

</details>

<a id="suite-at-a-glance"></a>

## Capabilities

| Task | Tools and coverage |
| --- | --- |
| Monitor a device | Follow processes, files, persistence, identity and removable media. [Check module health](#check-module-health) for gaps. |
| Inspect the network | Review connections, beacon patterns and wireless changes. [Check encrypted transfers](analysis/validation-1.17.6/README.md#review-a-zeek-capture) against your local policy. |
| Scan files and devices | Use Scan Center, YARA, memory checks, [SpywareGuard](docs/spyware-guard.md) and the [Mini Scanner companion](docs/mini-scanner.md). |
| Investigate a case | Follow evidence through SentinelLens, MITRE ATT&CK, breach timelines and [after-action reports](docs/security-flow.md). |
| Review a response | Use the SOAR queue for target-specific actions and available rollback. Managed lockdown requires installed authority. |
| Validate defenses | Run fixed inert Red Team checks. Review observations, authenticated detections and verified containment separately. |
| Customize the suite | Review [rules and playbooks](docs/rules-playbooks.md), [tool adapters](docs/zero-breach-toolkit.md), [desktop themes and local AI](#desktop-and-local-ai-on-main). |

Static discovery includes **86 modules**. Declared platforms, modes, dependencies,
response authority and actual live coverage differ.
[Capability register](ANGERONA_CAPABILITIES.md) ·
[Complete built-in source inventory](docs/security-flow.md#built-in-capability-source-inventory).

<details>
<summary>More about modules, governance and recovery</summary>

- **Endpoint evidence:** process, file, memory, identity, persistence and
  removable-media observations, with explicit missing or stale coverage.
- **Network visibility:** connection, protocol, wireless, ARP and beacon
  analysis through the available platform sensors.
- **Scans and detection:** Scan Center, YARA matching, memory-injection checks,
  behavioral rules and correlated exposure or tradecraft evidence.
- **Investigation and forensics:** SentinelLens graphs, MITRE ATT&CK technique
  and evidence views, cases, timelines and supported captures connect observations.
- **Governed response.** SOAR queues supported quarantine, process and network
  actions for specific targets under policy and records outcomes and available
  undo actions.
- **SpywareGuard:** surveillanceware evidence review and governed response,
  subject to its published preview and platform prerequisites.
- **GitHub Tools:** daily maintained-repository checks, suggested compatible
  adapters, pinned scanners, source review, self-checks, editable copies,
  managed uninstall/revert and credits.
- **Rules & Playbooks:** review and batch-import compatible YARA data and
  declarative SOAR tactics; validate, sample-test, activate and roll back.
- **Suite Map · 3D:** orbit, zoom and select modules, EventBus, drives,
  host-visible devices and observed endpoints, then open their owning controls.
- **Spyware Scan:** selected native and toolkit checks with priority, resource
  and privilege-coverage controls; unavailable collection remains visible.
- **Breach review:** qualified native evidence, persistent case visibility and
  Investigate/Trace/Isolate/Patch/Kill next steps with explicit action holds.
  Managed network lockdown and Lift require the accepted installed authority.
- **Integrity and provenance:** source, model, audit, IPC and enrolled UGCAP
  checks; independent witness authority requires its own deployment.
- **Independent Red Team:** a separate tool window runs fixed inert probes
  while Core retains detector validation, response policy and report authority.
  Native evidence and exact enrolled canary proofs govern credited actions.
- **Optional AI:** local Ollama explanations and manual sanitized preview/Send
  assist review; model text has no response authority.
- **Operations and recovery:** resource controls, watchdogs, storage warnings,
  component heartbeat EKGs, safe startup alternatives and preserved-edit recovery
  decisions.
- **Integration and review:** module contracts, optional intelligence/fleet/SIEM
  connections and bounded read-only Live AI Review.

</details>

## What's new in 1.17.8

- **Find the module that needs attention.** Choose **Review** beside
  **Modules** to see overdue workers, failed starts and evidence gaps.
  The Capability Center explains what to check for each issue.
- **Recover without overlapping workers.** A slow shutdown no longer uses
  up the same worker's restart budget on successive checks. Angerona flags
  a replacement still waiting after two minutes.
- **Keep evidence flowing during a hunt.** Searches use bounded pages.
  The ingestion worker isolates malformed inputs so their neighbors can
  still reach the local evidence database.
- **Check worker continuity.** The optional long-run check catches a worker
  that crashed and recovered between readings, even with normal resource use.

[Release notes and screenshot](docs/releases/v1.17.8.md) · [Stability tests and measurements](analysis/validation-1.17.8/README.md) · [Changelog](CHANGELOG.md) · [Updating](docs/github-updates.md) · [Development status](#current-development-v1178)

## Measured results

### Local evidence on 1.17.8

With a synthetic 100,000-row store at capacity, median time to append one
event fell from **4.40 ms to 0.095 ms**. A separate search returned the
same 200 large records with **89.8% less peak Python allocation**. These
figures cover the local evidence database. [See the workloads, limits and
four paired runs](analysis/validation-1.17.8/README.md).

### Encrypted transfers on 1.17.6

**23 of 100 detected on a fresh blind replay, up from 0.** Both versions
flagged the same one benign sequence. The new rule still missed **77**.
These synthetic cases include process counters and access history.
The detector never sees the labels. Live Windows detection is unmeasured.

| Transfer sequences | 1.17.5 detected | 1.17.6 detected | 1.17.6 missed | False alarms in each version |
| --- | ---: | ---: | ---: | ---: |
| [Fresh blind set](analysis/validation-1.17.6/detection/holdout-1.17.6.json) | 0/100 | **23/100** | 77 | 1/100 |
| [Published access set](analysis/validation-1.17.6/detection/access-1.17.6.json) | 18/64 | 30/64 | 34 | 5/64 |
| [Published paired set](analysis/validation-1.17.6/detection/paired-1.17.6.json) | 0/60 | 8/60 | 52 | 0/60 |

The [case-by-case comparison](analysis/validation-1.17.6/README.md)
shows no lost detections or new false alarms on these sets. Flagging
every post-access increase would catch 91 positives and flag 20 controls.
[See the 77 misses](analysis/validation-1.17.6/README.md#why-77-cases-were-missed).

The separate policy checker reproduced all 160 earlier decisions across
2,466 synthetic flows converted to paired Zeek logs. That test supplied
the network policy. A [mock Windows record](tests/test_sysmon_network_xml.py)
also reached the reviewer through the signed local bus.

### Three-family replay on 1.17.6

**48.32% recall, zero new false alarms.** 1.17.6 reproduced the 1.17.4 and
1.17.5 results with 72 of 149 positives and none of 173 controls flagged
on the [previously published blind set](analysis/validation-1.17.5/detection/independent-1.17.5.json).
The goal of exceeding 90% remains open. With only time and volume, the
detector missed all 60 unauthorized encrypted transfers.

| Blind input | Detected | Missed | False alarms |
| --- | ---: | ---: | ---: |
| Document launching a script host | 18/29 | 11 | 0/53 |
| Advertising ID in cleartext HTTP | 54/60 | 6 | 0/60 |
| Encrypted process byte counters | 0/60 | 60 | 0/60 |
| **All non-overlapping cases** | **72/149** | **77** | **0/173** |

The [full 360-case replay](analysis/validation-1.17.5/detection/all-independent-1.17.5.json)
includes 38 repeated inputs. All three versions scored 100/180 with 0/180 false
alarms. An earlier candidate caught five more transfers and flagged five
more benign transfers on a different set. We rejected that change.
[Paired results and rerun instructions](analysis/validation-1.17.5/README.md)
include the failed experiment.

### What extra evidence changed on 1.17.5

- **Process access history.** In a [development replay](analysis/validation-1.17.5/detection/access-1.17.5.json),
  transfer hits rose from 7/64 to 18/64 with 5/64 false alarms in each version.
  On a [fresh follow-up](analysis/validation-1.17.5/detection/paired-1.17.5.json),
  both versions missed all 60 transfers and flagged none of 60 controls.
- **Known transfer policy.** Given the actual endpoints, ports, encrypted
  flow sizes and a separate policy, the [offline checker](analysis/validation-1.17.5/policy/report.json)
  identified **80/80** violating sequences with **0/80** false alarms. This
  measures adherence to declared rules. It cannot infer an unknown policy.
- **Enrolled files.** In a [controlled Linux scan](tests/test_native_file_evidence.py),
  File Integrity Monitor verified **48/48** creations with authenticated
  receipts. Three controls earned no native campaign credit. A separate
  ordinary file modification was observed. Two process checks were
  unmeasured. This test also passed with the original 1.17.4 file pipeline.

These checks have different inputs and denominators. They are scored
separately from the three-rule blind replay.

### Work under pressure

[1.17.7 stability checks](analysis/validation-1.17.7/README.md) cover
late readings, low memory and recovery. The dashboard percentage describes
the requested pace for routine work. Critical events use a separate path.

In a [simulated workload](tests/test_host_overload_pacing.py), sustained high
CPU or low available memory slowed 128 routine items from 500 to about 69
per simulated second. All 128 critical events arrived in order. Routine
dashboard views refreshed 10 times instead of 30 in a simulated minute
of high CPU. Live activity and response receipts still refreshed 30 times.
Host CPU and memory savings and resistance to freezes remain unmeasured.

### Red Team validation

The [1.17.5 Windows campaign check](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52788724283/job/163396323734#step:9:1) also passed.
Its two-cycle test requires 50/50 simulation validations and verified
responses. The complete breakdown below is from 1.17.4.

**Windows two-cycle simulation passed all 50 checks.** The
[Windows CI campaign step](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52775645102/job/163351384968#step:9:1)
passed on [1.17.4 source](https://github.com/Ag3nt47/AngeronaSuite/commit/81048d137456bcf0cc5ba3eb5f5ec54e1a6594b4).
The [test](tests/test_redteam_live_scoring_regression.py) requires both
authenticated simulation validations and verified response
outcomes for every expected-positive step.

| Inert Windows campaign | Simulation validations | Verified responses | Native analytic detections | Unmonitored steps |
| --- | ---: | ---: | ---: | ---: |
| Base, one cycle | 13/13 | 13/13 | 0 | 1 |
| Comprehensive, one cycle | 37/37 | 37/37 | 0 | 1 |
| Comprehensive, two cycles | **50/50** | **50/50** | **0** | 2 |

The [Windows log counts](analysis/validation-1.17.4/simulation/windows.json)
show all detection credit came from simulation contracts.
The plans overlap. The two-cycle test covers 48 files and two process
steps across 37 distinct contracts. It uses fixed inert markers, owned
test processes, zero jitter and no random noise. The result measures the
simulation pipeline. Real-world attack detection remains unmeasured.

<details>
<summary>Linux file verification, passive replay and benign controls</summary>

The [isolated file test](tests/test_guard_file_pipeline.py) verified **48/48**
file markers through Purple Guard, the signed bus, the recorder and the report
evaluator. None of **48 controls** triggered. A repeat scan added zero events.
Releasing the lease removed all 48 validation credits. This Linux test
supplied empty process inventory, left the two process checks unmeasured
and ran no response worker.

A separate [passive replay](analysis/validation-1.17.4/simulation/observations.json)
observed **50/50** planned Red Team inputs, including two synthetic process
records. Those observations earned **zero** authenticated detections. Shark
matched all six file checks. Its two network checks remain unmeasured.
There were no alerts on 50 paired Red Team controls, seven Shark controls or
[130 independent benign inputs](analysis/validation-1.17.4/simulation/neutral.jsonl).

</details>

<details>
<summary>Earlier blind detection results for 1.17.4</summary>

On the [sealed set](analysis/validation-1.17.4/detection/sealed-1.17.4.json),
recall rose from **14.67% to 50.67%**, below the 90% target. Precision was
**38/39 (97.44%)**. Of 37 misses, 30 were encrypted transfers. The input
provides byte counts and timing without the destination or permission to
send. The only false alarm was new, an approved Access export that looked
like an unexpected script launch.

| Synthetic set | 1.17.3 recall | 1.17.4 recall | False positives before | False positives after |
| --- | ---: | ---: | ---: | ---: |
| [Original](analysis/validation-1.17.4/detection/initial-1.17.4.json) | 16/24 (66.67%) | 18/24 (75.00%) | 9/48 (18.75%) | 7/48 (14.58%) |
| [Previous holdout](analysis/validation-1.17.4/detection/previous-1.17.4.json) | 6/17 (35.29%) | 10/17 (58.82%) | 1/17 (5.88%) | 1/17 (5.88%) |
| [Development A](analysis/validation-1.17.4/detection/fresh-1.17.4.json) | 6/42 (14.29%) | 22/42 (52.38%) | 4/41 (9.76%) | 1/41 (2.44%) |
| [Development B](analysis/validation-1.17.4/detection/final-1.17.4.json) | 11/51 (21.57%) | 29/51 (56.86%) | 5/58 (8.62%) | 4/58 (6.90%) |
| [Sealed blind](analysis/validation-1.17.4/detection/sealed-1.17.4.json) | 11/75 (14.67%) | 38/75 (50.67%) | 4/78 (5.13%) | 1/78 (1.28%) |

Each comparison used identical inputs. Only the last set stayed unseen
through the final changes. Two development rounds exposed ambiguous ad
identifiers and unfilled templates. [First-pass results, exclusions and rerun instructions](analysis/validation-1.17.4/README.md)
are available for review. These are three specific rules tested on synthetic
data. Accuracy on real endpoints remains unknown.

</details>

<details>
<summary>Earlier measurements from 1.17.3, including performance, detection and stability</summary>

**Exporting all 86 module contracts took 69.16% less time** in the median
paired comparison. The new implementation was faster in all 20 pairs.
The evidence falls short of a 50% improvement across the suite.

### Performance

[Baseline cea2d7e](https://github.com/Ag3nt47/AngeronaSuite/commit/cea2d7e0048e8974499309c98686c6a04bd51cf4)
and [candidate c88c278](https://github.com/Ag3nt47/AngeronaSuite/commit/c88c278fc78262605ae7f4fc6390fd4768fe8910)
ran in alternating order on a shared Linux x86-64 host with Python 3.12.16
and offscreen Qt 6.11.1. Each side used 20 fresh processes.

| Component and unit | Baseline median | Candidate median | Median paired change | Favorable pairs |
| --- | ---: | ---: | ---: | ---: |
| All 86 contract exports (µs) | 3,028.77 | 866.71 | -69.16% | 20/20 |
| Worker CPU per fixed workload (ms) | 331.33 | 220.66 | -31.51% | 19/20 |
| Worker peak RSS (MiB) | 121.30 | 120.62 | -0.56% | 20/20 |
| Signed in-memory event delivery p95 (µs) | 64.04 | 64.68 | -5.72% | 12/20 |
| JSON subprocess pipe round trip p95 (µs) | 390.01 | 304.53 | -12.42% | 12/20 |
| Offscreen heartbeat widget grab p95 (µs) | 898.81 | 655.78 | +24.55% | 8/20 |
| SentinelLens process records per second | 40,227.04 | 41,795.51 | +5.45% | 12/20 |

Lower is better except for records per second. Each percentage is calculated
within pairs before taking the median. The two standalone medians can point in
the other direction. The final four paths were unchanged in the timed work
and varied widely. In particular, paired widget latency **rose 24.55%**.
These controls illustrate measurement noise. The workload emphasizes exports
and excludes live collection, whole-desktop frames and file scanning.

[Reproduce the measurements](analysis/validation-1.17.3/performance/method.md) · [All 20 pairs and spread](analysis/validation-1.17.3/performance/paired.json)

### Detection quality

Three shipped rules reviewed synthetic Office process relationships,
cleartext advertising identifiers and encrypted transfer volumes. Separate AI
reviewers reproduced all 106 scored decisions.

| Fixed set | Recall | False-positive rate | Precision | Missed positives |
| --- | ---: | ---: | ---: | ---: |
| [Initial challenge](analysis/validation-1.17.3/detection/results.json) | 16/24 (66.67%) | 9/48 (18.75%) | 16/25 (64.00%) | 8 |
| [Separate blind set](analysis/validation-1.17.3/detection/holdout-results.json) | 6/17 (35.29%) | 1/17 (5.88%) | 6/7 (85.71%) | 11 |

The second AI author saw neither rules nor prior cases. Two overlapping inputs
were removed before scoring. **Encrypted egress missed all six positives**
in the second set. Byte counters alone do not reveal whether a transfer was
authorized. The sets differ in difficulty and prevalence. Both used the
same code. Field accuracy and independent human adjudication remain open.

[Cases, exclusions and per-rule results](analysis/validation-1.17.3/detection/method.md) · [Independent replay](analysis/validation-1.17.3/detection/verification.md)

### Red Team Simulation

The [offline default-plan check](analysis/validation-1.17.3/simulation/method.md)
found **58 expected-positive checks** across both profiles. Purple Guard
recognized all 50 Red Team fixture inputs. YARA-X matched seven benign inputs
across six Shark file checks. Two Shark network checks remain untested.
Raw observations alone earned zero detection or containment credit.

An [attribution test](tests/test_simulation_accounting.py) found that the report
could assign later detections to an earlier step sharing the same path.
With ten distinct synthetic detections, correct attribution went from
**1/10 to 10/10**. Replacing one with a duplicate yielded **9/10**. These
numbers measure report accounting only. The live catch rate remains unknown.

The console now labels live containment separately from final detection.
In the after-action report, select **Diagnostics / Explain failures**
to distinguish missing observations,
observed misses and detections without verified containment. Interrupted
checks appear as withheld. Existing consent and evidence requirements apply.

### Stability, Consilium and review

- **Stability.** A [300.017-second component run](analysis/validation-1.17.3/performance/component-smoke.json)
  verified all 95,920 signed events across 5,995 cycles. Peak sampled RSS rose
  0.46 MiB above the first sample. The [continuous 30-day test](analysis/validation-1.17.3/30-day-soak.md)
  requires 43,201 observations on one persistent host and remains unrun.
- **Consilium.** The [controlled incident](analysis/validation-1.17.3/consilium/incident-walkthrough.md)
  used Consilium's frontend parser and Angerona's MCP and approval handlers.
  Three of five synthetic signals counted. The denied follow-up started zero
  network reviews. The Rust client, pairing and operator clicks were simulated.
- **Code review.** A [separate AI review](analysis/validation-1.17.3/architecture-review.md)
  led to corrections in discovery health reporting and ARIA cloud consent.
  The [external review packet](analysis/validation-1.17.3/independent-review.md)
  lists remaining evidence gaps. No external audit has been completed.

</details>

## Desktop and local AI on main

**Choose your workspace.** Open **Settings → General → Appearance** or the
setup wizard to try GlassOS, Retro '84 or Netrunner from Consilium. The
original Modern Cyber, Retro CRT Terminal and Dark Slate choices are still
available. Pick a swatch and save. The current theme and custom accent stay
in place until you change them.

| GlassOS | Retro '84 | Netrunner |
| --- | --- | --- |
| ![GlassOS settings with blue glass panels](docs/media/themes/glass.png) | ![Retro 84 settings with violet panels and pink borders](docs/media/themes/retro84.png) | ![Netrunner settings with dark panels and cyan details](docs/media/themes/netrunner.png) |

*Settings overview, captured offscreen with an isolated Qt test profile.
The native themes use local fonts and painted effects.*

- **Find a setting.** Search for “USB PIN”, “live debug” or “Netrunner”.
  Enter navigates without saving. The Overview table shows what each area
  controls and when saved changes apply.
- **Ask ARIA.** Type `security guide`, `Ollama offline` or `review an alert`
  for an immediate local checklist. These exact matches require no model.
  For optional AI Triage explanations, critical events go first. The original
  evidence remains available even when an explanation is skipped.
- **Review with Consilium.** The approved `angerona_read` analysis operation
  returns aggregate counts and coverage limits from a bounded sample.
  It cannot authorize containment. Review the [local consent and data
  sharing rules](docs/operator-review.md) before pairing.
- **Check module health.** A failed binding holds the affected module out
  of the runnable set. Inspect the reported stage and verify recovery
  before relying on that module.

See the [source changes after 1.17.3](docs/releases/unreleased.md) for
implementation details and validation limits. An update to main does
not install a signed desktop package.

## Check module health

1. Open **Capability Center** and select **Review all needing attention**.
   This clears other filters so a previous search cannot hide a problem.
2. Select a module or type its name and press **Enter** to focus the first match.
   Press **Enter** on the selected cell to open its details. Choose **Health**
   or **Assurance** to inspect the evidence. **Clear filters** restores the full list.
3. Check the worker and its latest results separately. **Offline** means the
   module reported running but no live worker was observed. **Unavailable**
   can mean that a check could not report its state. A running thread alone
   cannot confirm detection coverage.

**Returning from Chill.** Alerts can temporarily wake deep scanners. Select
**Full** to resume selected local AI modules, including AI Triage for Ollama.
If an alert wake is in progress, Angerona waits for that worker to exit before
starting the remaining modules. Check the Ollama status separately for service
and model availability.

**Device checks.** An incomplete USB inventory pauses automatic media review
and preserves existing approval requirements. The USB PIN controls Angerona
scans only. Check the reported Windows policy state for AutoRun and AutoPlay.
Wi-Fi approval requires a current connected observation with the network name,
access point, authentication and cipher. If collection fails, refresh the
observation before approving.

## Current development: v1.17.8

This open-source homelab build includes worker recovery, device checks and
operator controls. Source Observe still has a known network containment gap.
See the [earlier review](docs/releases/v1.16.1.md) for the evidence and limits.

Further reading: [13 November security review and remaining exposure](docs/releases/security-worklist-review-2026-11-13.md) · [current release notes](docs/releases/v1.17.8.md) · [earlier 1.15 security summary (Word)](https://github.com/Ag3nt47/AngeronaSuite/raw/refs/heads/main/docs/releases/Angerona_1.15_Security_Patch_Summary.docx) · [Master Manual (Word)](https://github.com/Ag3nt47/AngeronaSuite/raw/refs/heads/main/Angerona_Master_Manual.docx)

The downloadable Word/PDF manual is the earlier **1.15.0 / 9 November** edition.
The [current source companion](docs/releases/v1.17.8.md) and
[readable manual introduction](docs/master-manual.md) explain the current source changes.

<details>
<summary>Earlier updates from 1.17.7 through 1.15.1</summary>

## What's new in 1.17.7

- **See why scans slow down.** The dashboard footer now shows CPU, RAM,
  UI lag or recovery beside the requested background pace. Missing or
  paused feedback no longer looks like full speed.
- **Resume at the right pace.** Old System Pulse readings expire. A new
  RAM percentage alone cannot erase a recent low-memory warning.
- **Spot gaps in long runs.** The 8-hour, 24-hour and 7-day tests check
  every observation and record hourly progress. Reports distinguish a
  temporary resource spike from growth still present at the end.

[Release notes](docs/releases/v1.17.7.md) · [Stability tests](analysis/validation-1.17.7/README.md) · [Changelog](CHANGELOG.md) · [Updating](docs/github-updates.md)

## What's new in 1.17.6

- **Review encrypted transfers** in **Flow Dashboard → Parity & Interop**.
  Choose a policy and a pair of Zeek JSON logs. See which connections
  exceeded their byte budget or went outside the allowed destinations.
  The review lists gaps and counts matches to signed local Sysmon events
  when available. Use stable copies of the files. If a file changes during
  review, check the audit summary and retry with a fresh copy. Angerona
  never decrypts traffic or triggers a response during review.
- **SpywareGuard** can flag a sustained increase in encrypted bytes after
  the same process reads a file or uses an API without authorization.
  It now breaks the calculation when telemetry is lost and keeps
  process-wide totals separate from individual destinations.

[Release notes](docs/releases/v1.17.6.md) · [Changelog](CHANGELOG.md) · [Updating](docs/github-updates.md)

## What's new in 1.17.5

- **Under heavy load** Angerona spaces out routine scans and panel refreshes.
  Live activity and response checks keep their usual schedule.
- **To stop from the dashboard or tray**, check the box, choose **Unlock**
  and press **Stop Angerona**. The [optional passphrase](docs/operator-review.md#lock-the-stop-controls)
  adds a session lock. OS and supervisor controls remain available.
- **Encrypted transfers** now show whether process counters are available.
  Smaller transfers require evidence of recent unauthorized access
  before triggering the new alerts. A separate [offline policy check](analysis/validation-1.17.5/README.md#offline-policy-check)
  reviews destinations and byte limits in completed flows.
- **Native file evidence** now has its own test. The report distinguishes
  a signed file change from an inert simulation signature.

[Release notes](docs/releases/v1.17.5.md) · [Changelog](CHANGELOG.md) · [Updating from 1.17.2](docs/github-updates.md#moving-from-1172)

## What's new in 1.17.4

- **Red Team reports** identify each occurrence in a repeated or shuffled
  campaign. Before reading the ledger, the session waits for the recorder
  to finish its last batch within the existing deadline.
- **SentinelLens** recognizes more direct document-to-script launches across
  Windows, macOS and Linux telemetry formats.
- **SpywareGuard** checks more cleartext advertising-ID fields, filters empty
  and opted-out values, and accumulates encrypted traffic from fast collectors.
- **Desktop and AI** include three Consilium themes, settings search and
  ARIA checklists that work without a running model.

## What's new in 1.17.3

**Updating from 1.17.2?** The older updater can reject the repository's
76 MB video before it can apply the fix. Use the
[one-time manual update](docs/github-updates.md#moving-from-1172) with
a reviewed, clean checkout or a separate fresh clone. Keep your edits
and data.

- The **glass badge at the top left** always shows the running version.
  Click it to check GitHub, review a new update or see why progress stopped.
  It shows download, verification, installation and restart progress.
- **Settings → General → Updates** offers two separate choices. Turn on
  background checks and downloads every 30 minutes. For supervised Windows
  source sessions, you can also enable automatic install and restart.
  Both options start off. macOS and Linux can prepare updates for manual use.
- Source updates now accommodate the tracked video and recognize Angerona's
  own update records during storage review.
- One Apple Silicon CI job runs both the platform tests and native installer
  checks. The Intel Mac installer still has its own job.

[Update guide](docs/github-updates.md) · [What changed and how to check it](docs/releases/v1.17.3.md)

## Previous source preview: 1.17.2

- **Network isolation** status appears in Flow → Respond and status reports.
  Source Observe reports isolation as unverified. A past receipt alone
  cannot establish current enforcement.
- **EventBus timings** in Capability Center and status reports show p95
  and p99 callback times for up to 256 recent completions per subscription.
- **STOP** now cancels a queued watchdog restart even if a stalled worker
  finishes during shutdown.
- **Experimental Blood** moved from the dashboard to **Settings → General**.
  Search Settings for **Blood**, hover over the droplet to check the engine,
  then click it and select **Use experimental Blood**. The change takes
  effect immediately and survives closing Settings. Clear the check mark
  to switch back to Python. Each new session starts on Python.

[Release notes and Blood setup](docs/releases/v1.17.2.md)

## Previous source preview: 1.17.1

- **macOS Observe** adds three optional modules. Enable In-Memory Flight
  Cache, AI Model Integrity Guard or Scheduled AI Security Briefing in the
  module list. All three work without Blood.
- **Native Blood trial** compares the Flow counter on Apple Silicon and
  Linux in a separate benchmark. The dashboard continues to use Python
  by default and offers the portable Blood WebAssembly option on Windows,
  macOS and Linux.

[Mac module limits and benchmark results](docs/releases/v1.17.1.md)

## Previous source preview: 1.17.0

- **Flow** shows the 10-second publication rate and 1-second bursts even
  when new events have pushed older ones out of history. Recorder rejections
  are reported separately so you can see when the recorder refused an event.
- **Experimental Blood** uses WebAssembly to calculate Flow counts only.
  Python handles the counts by default and takes over if the optional
  runtime is unavailable.

[Setup and benchmark results](docs/releases/v1.17.0.md)

## Previous source preview: 1.16.4

- **Ollama startup** checks registered Windows installation paths without
  triggering Python 3.13 deprecation warnings. Reserved device names still
  block discovery. No model downloads or settings changes are required.

[1.16.4 release notes](docs/releases/v1.16.4.md)

## Previous source preview: 1.16.3

- **Scan Center** shows the same result as the case timeline and export.
  Stopping the local scan also skips the optional Defender step.
- **Lockdown recovery** keeps the queue and case in sync after a restart.
  Lift stays unavailable until the signed journal confirms the restriction.
- **File Integrity Monitor and YARA** flag incomplete temporary file
  coverage, including files that disappear before inspection.
- **Interactive tour** keeps navigation in view when you resize the window.
  Use **Back** to revisit a step or **Escape** to close the tour.

[1.16.3 release notes and checks](docs/releases/v1.16.3.md)

## Previous source preview: 1.16.2

- **Breach review.** Follow Detect, Stop, Remove and Recover from one case.
  A late beacon can add evidence about the same process. Each confirmed
  action keeps its receipt even if another target fails or needs review.
  The timeline records a linked folder scan and verified quarantine undo.
- **Recovery and Chill Mode.** One failed worker no longer interrupts checks
  on other modules. Choosing Full during an alert wake resumes selected AI
  workers after the scanner wake finishes.
- **Capability Center.** Search focuses results without applying a bulk
  change. [Review module health](#check-module-health) to see missing coverage.
- **Device checks.** Partial USB observations retain approval requirements.
  Wi-Fi approval requires fresh connection and security details.
- **Startup and updates.** Required source paths reject redirects. Manual
  update controls stay busy across an automatic-to-manual handoff.
- **Local models.** Manifest and baseline readers reject excessive JSON
  nesting consistently across Python versions.

[Full change list](docs/releases/v1.16.2.md) · [Previous source controls](docs/releases/v1.16.1.md)

## Previous source preview: 1.16.0

- **Cross-platform connection performance:** System Pulse now identifies the
  active Wi-Fi, Ethernet or other interface and makes a bounded speed estimate
  after startup and once per hour. The CPU performance card shows download and
  upload Mbps plus live utilization relative to the last measured capacity.
- **Daily maintained-tool review:** an opt-in daily check follows eight fixed
  canonical GitHub repositories. Angerona records immutable review requests for
  newer supported data and reports external products without silently replacing
  their servers or agents.
- **Reviewed managed scanner update:** Zero Breach Toolkit v3.0.2 is bundled by
  exact commit, asset size and SHA-256. Angerona may prepare and metadata-test it
  automatically only while GitHub's stable release matches that reviewed pin;
  an unreviewed future release remains held for a new Angerona review.
- **Visible privacy and traffic limits:** speed-test and GitHub metadata egress,
  bounded transfer sizes, opt-in settings and the environment disable switch are
  documented in [Privacy](PRIVACY.md) and the [1.16.0 notes](docs/releases/v1.16.0.md).
- **Platform scope remains explicit:** the shared feature code supports Windows,
  macOS and Linux, while Windows Protect and macOS/Linux Observe or Detect retain
  their existing authority differences. A speed result or tool self-test is not
  a protection percentage, host-clean verdict or blanket integration claim.

## Previous maintenance: 1.15.1

- **Third-watchdog choices:** optional ordinary-user monitoring is off by default
  and clearly marked reduced protection. A separate signature check opens new
  Watchdog settings for signer details and reviewed signing-update requests.
  Installed protection still requires explicit signing and enrollment. The
  optional observer shares the Core job and does not provide independent recovery.
- **Clearer failure handling:** an optional watchdog worker cannot perform native
  work before successful thread admission; an uncertain start holds that helper
  while other Core workers continue. Scanner GUI shutdown follows authenticated
  STOP and verified cleanup. AI provider self-tests explain unverified installation
  write custody and retain FAIL; that result is not a malware verdict.
- **Quieter persistence review:** ordinary scheduled-task runtime-state changes
  no longer repeat configuration alerts when every selected definition field
  matches. Real definition changes and uncertain evidence remain visible.
- **Stronger alert classification:** incomplete file or network collection stays
  a visible High coverage warning when its exact typed record identifies a
  measurement gap. Real detections retain their threat handling. Filenames or
  evidence text containing lifecycle phrases cannot hide genuine file changes.
- **Accurate STOP notices:** an authorization hold explains that Angerona has
  not exited and the notice cannot verify protection. It does not assume a
  declined Windows prompt or bypass the protected shutdown boundary.
- **Consistent scan evidence:** current file-scan coverage is validated at both
  receipt issuance and historical Red Team review. Missing or incomplete roots
  retain their coverage gap. Mobile send failures remain visible beside separate
  authorization holds, and Watchdog settings now have contextual help.
- **Native file reliability:** corrected the Windows rename-buffer boundary
  used for atomic private-file updates. Diagnostics retain the original OS
  error, and native build discovery selects one compiler path.
- **Security review candidate:** stronger source-archive checks, recovery-profile
  parity, local control and IPC admission, mobile PIN attempt accounting and
  exact expiring acknowledgements. Unsafe POSIX binary installation and new
  Windows deception writes are held pending reviewed replacements. Focused
  offline checks and a fresh Source Observe session have separate acceptance
  records; installed protection remains unverified. The CI badge reports hosted
  status for the public revision. Native cleanup uncertainty holds further
  admission, and streamed
  source-input checks bound optional helper preparation. A real signed positive
  deployment remains unverified. [Patches and remaining exposure](docs/releases/security-worklist-review-2026-11-13.md).
- **Native third watchdog:** a separate Windows Go executable monitors the
  installed protection service, honors authenticated STOP and normal SCM stops,
  and uses bounded recovery attempts after failed exits. It needs no Python runtime. Development builds are
  unsigned; protected publisher signing and installer registration are required
  before protected deployment. Optional unsigned user-session monitoring is
  separately enabled in Watchdog settings and is off by default.
  [Build, behavior and deployment limits](frz/watchdog3/README.md) ·
  [Windows signing and service setup](docs/enterprise/WINDOWS_SERVICE_ONBOARDING.md).
- **Authenticated shutdown and bounded recovery:** enrolled administrator STOP
  and resume use the installed authority boundary. Local epoch and nonce checks
  reject stale commands within that boundary; whole-store rollback and same-user
  source keys remain limits. Source helpers cannot elevate the mutable checkout. Repeated
  forced restarts are counted over minutes, hours and a day, raise a Critical
  restart-loop alert and bring the key sensors back first; every restart
  reports how long protection was down. The Watchdog monitor shows this
  posture in a new Protection group. Optional and off by default: a network
  hold while Angerona stays down. Not yet run elevated or against a live instance.
- **Live-triage noise and startup fixes:** unchanged Counter-Agentic, memory
  injection, forensics-hold, SpywareGuard and kernel-posture findings now repeat
  on a bounded cadence (15 minutes to 6 hours) instead of every sweep, while a
  new process generation, peer, region or risk still alerts immediately. The
  Ollama startup budget is 90 seconds (30–120 via `ANGERONA_OLLAMA_STARTUP_SECONDS`),
  Black Box allows 45 seconds before its first UI beat, the packet-sniffer worker
  and module budgets fit a full 30-second capture, and FIM resolves Documents and
  Downloads from the shell known-folder record.
  [Triage record](analysis/hardening-v1.15-2026-11-11-live-triage.md).
- **Community tools and tactics:** Suggested tools adds explicit install,
  uninstall, self-check, source-copy editing and credits. Rules & Playbooks adds
  pinned source discovery, batch drafts, a guided X/O tactics board and reviewed
  activation/rollback. Both community runtime switches default off.
  [Supported adapters and limits](docs/community-tools.md) ·
  [Rules and settings](docs/rules-playbooks.md).
- **Interactive Suite Map:** a software-rendered 3D view connects cached module,
  host, drive/device and endpoint observations to existing controls. Its activity
  particles represent observed publications, not proof of delivery or protection.
  [Map controls and coverage](docs/suite-map.md).
- **Separate Red Team application:** the dashboard button launches an ordinary-user
  tool with a process-bound private channel. Core owns plans, validation leases,
  signing and response authority; the tool cannot submit arbitrary commands or
  grant itself catch credit. [Execution boundary](docs/community-tools.md#standalone-red-team).
- **Quieter, accurate helper startup:** background failures remain nonzero and
  logged without opening modal native dialogs. Source and publication storage
  resolve from the actual Windows user token even under a private helper profile.
  Windows scanner workers also hide background toolkit and PowerShell consoles.
- **One-row dashboard controls:** the title, posture and Current Assessment sit
  above one row of grouped actions. Narrow windows scroll the controls
  horizontally; STOP stays fully labeled at the right edge. Tab reveals the
  focused control, and optional animation cannot consume or duplicate an action.
- **Clearer, compact workspaces:** blue cues mark monitoring, violet analysis,
  amber configuration/recovery and red controlled response. Existing severity
  colors and permission checks remain separate. Progress, findings and warnings
  stay visible; secondary help, source metadata and technical records expand
  on demand. [Workspace controls](docs/community-tools.md#compact-workspace-controls).
- **Separate tool-startup budgets:** Red Team retains both source checks within
  a shared 90-second verification allowance, then allows 15 seconds for Qt
  presentation, with a 105-second overall cap. Bounded diagnostics preserve
  failure details and explicit gaps. These checks do not prove detection coverage.
- **Smoother alerts and clearer Red Team failures:** coalesce repeated alert-table
  sizing and reuse unchanged measurements. Preserve the first typed startup
  failure, support nonempty report history through the strict JSON channel, and
  restore clock-checked process-probe admission. A failed process step now shows
  bounded phase/count details instead of an empty explanation.
  [Source fixes and proof limits](analysis/hardening-v1.15-2026-11-09-community-workspaces.md#later-alerts-and-red-team-source-follow-up).
- **Explicit canary response proof:** the first Combat lease receives the
  original validation-canary proof explicitly. Initial admission cannot borrow
  ambient thread-local proof; existing target and policy checks
  still apply. A fresh authenticated drill verified 37/37 controlled containment
  checks, with native-analytic credit of 0/37. Controlled probes do not establish
  real-world detection coverage.
- **Native scans continue through an optional toolkit storage hold:** if no
  Zero-Breach operation started, that exact free-space hold leaves native checks
  running to their own finish. The toolkit reserve of 3 GiB plus its working
  allowance remains enforced. A fresh combined run finished within its one-hour
  budget with one historical browser-contact trace and two contextual references;
  every toolkit reader retained coverage gaps. Findings do not establish infection
  or grant response authority. Completed native-reader work keeps its workflow
  contribution when detailed percentages become unavailable; coverage gaps remain
  visible.
- **Red Team fits the available screen:** keep readiness, warnings, progress and
  Launch/Stop visible while setup and tall secondary pages scroll. Initial fit
  respects the window frame, enlarged text and later operator geometry. Inert
  checks passed, and a fresh default normal-window observation confirmed
  readable readiness and Launch/Stop without manual resize or maximize. This
  verifies that layout observation, not detection coverage.
- **Reliable header labels and idle scan timing:** full-budget controls retain
  their complete captions with fractional font widths. A known ready Spyware
  view shows the selected next-run budget; current and retained scan timing keeps
  its own request budget. Unknown or incomplete observations stay explicit.
- **Bounded display recovery and clearer Chill state:** tray/orb restore shows
  the Qt window before animation, retries once without owned visual effects,
  and offers a nonmodal recovery notice if paint remains unconfirmed. Initial
  startup rechecks Chill intent; selected modules can remain checked while held.
  [Recovery paths and limits](docs/resilience-recovery.md#dashboard-presentation-recovery).
- **Watchdog hardening (8 November):** process-bound heartbeat progress,
  supervision-work deadlines, source-change launch holds and an expanded
  48-file pinned GitHub recovery bundle. Intentional code edits remain
  reviewable. [Recovery behavior and limits](docs/resilience-recovery.md) ·
  [Validation and remaining attack surface](analysis/hardening-v1.15-2026-11-08-mutual-recovery.md).

- **Red Team progress and diagnosis:** overall progress, a caught/missed bar,
  provisional and final outcome badges, and verified step-by-step failure reasons
  with a read-only review harness.
- **Reviewable Auto Adapt:** responsive before/after details, recent history,
  transaction inspection, rollback access and profile adjustments. Changes require
  a fresh preview; incomplete audits remain visible and hold Apply.
- **Concurrent workspaces:** supported content windows have native window
  controls and F11 fullscreen; reports and Settings retain their workers safely.
- **Daily Spyware Scan.** Entire PC is the default automatic scope. Save the
  switch and scope in Scan setup. Due runs wait for an available scanner,
  and their results appear in Notifications.
- **Scan evidence and review.** Progress, the current item and Hits appear
  above setup. A plain-English report separates native advisories, toolkit
  matches and coverage gaps. Report counts default to Unlimited with separate
  disk and inventory limits.
- **Connected devices and automation.** Review bounded results for approved
  Windows storage, host-visible accessory functions and process-linked
  automation observations.
- **Dashboard and research links.** The inbox collects device, setup, storage,
  update and scan notices. Current Assessment opens the relevant view, and
  SpywareGuard's Research Wire shows dated briefs and source status.
- **Current proof for response:** native observed hashes, current producer
  evidence and retained target identities constrain automatic actions.
- **Administrator access per session:** the signed Windows startup path opens
  an ordinary read-only status console. Its Settings checkbox starts off and
  requests Windows consent for the current session. Signed-package and UAC
  acceptance remain pending.
- **Bounded evidence storage:** crash-snapshot admission and visible storage
  holds preserve existing history; held writes do not establish complete coverage.

</details>

## Installation details

The current Windows dependency wheels total about **300 MB downloaded / 840 MB
expanded**; source estimates also allow for the checkout. The platform inputs
are listed in the [Linux](release/locks/posix/source/linux-x86_64.manifest.json),
[Apple Silicon](release/locks/posix/source/macos-arm64.manifest.json) and
[Intel macOS](release/locks/posix/source/macos-x86_64-base.manifest.json)
wheel manifests. OS prerequisites, Intel macOS
Xcode/Rust/OpenSSL builds, Git history, retained backups and evidence are extra.
Windows source repair requires **5 GiB free**: a 2 GiB reserve plus 3 GiB working
capacity. Its one retained previous runtime can add another runtime's disk use.
The bundled Zero Breach v3.0.2 engine is about **7.9 MB**, plus its retained licenses
and notices. Optional managed scans require a separate **3 GiB free-space
reserve plus the working-data allowance**; a scanner storage hold does not block
normal Angerona startup.

**Optional models are separate:** [Llama 3 8B](https://ollama.com/library/llama3:8b)
adds about **4.7 GB** for model weights alone, plus the Ollama runtime. Other
models vary. The [small English Vosk speech model](https://alphacephei.com/vosk/models)
adds about **40 MB of download** when not already bundled. No LLM is required
for deterministic defense.

When an accepted signed release is available, its Windows package is
`Angerona-<version>-win64.msix`. Protect requires the signed installed authority
and per-session administrator approval. For development, unelevated source
runs in Observe/development scope. **Settings → General → Integrity & Performance**
explains why administrator access is held for the unsigned checkout.

A release tag or unsigned download does not establish publisher trust. A trusted
signed release needs no Python or terminal setup. Portable ZIPs
are upgrade-only; the classic Setup wrapper is not a public first-install path.
The project does not claim Microsoft Store distribution.

For Windows source:

1. Clone the canonical repository into your development directory.
2. Run `Install-Angerona.bat` without elevation to create the reviewed runtime.
3. Run `start-angerona.bat`. Start with the dashboard's actual coverage state,
   then enable the modules and integrations you need.

Use dashboard **STOP** or **Quit** from the tray for a clean stop; closing the
window can leave the engine running. A shared Ollama server and downloaded
models remain; configured model residency is unloaded. Automatic recovery stays
stopped until an explicit launch. [Startup recovery](docs/safe-startup-recovery.md) explains safe
alternatives, logs and held conditions.

## How the security flow works

[![Verified startup, evidence collection, governed response and independent recovery with Ring 3 limits](assets/security-flow-overview.png)](docs/security-flow.md)

The [full flow and attack-surface matrix](docs/security-flow.md) connect each
boundary to implementation and regression entry points. A visible dashboard,
fresh sensor evidence and authority to act are separate states. Imported logs,
URLs, AI prose and review notes remain untrusted data.

| Curated scanner boundary | Breach and response boundary |
| --- | --- |
| [![Pinned toolkit preparation, separate execution and report review](assets/security-flow-tools.png)](docs/zero-breach-toolkit.md) | [![Verified native breach, governed lockdown and managed Lift flow](assets/security-flow-breach.png)](docs/security-flow.md#verified-breach-review-and-lockdown) |

Angerona is user-mode and ships no production kernel driver. Ring 3 code does
not gain kernel immunity through UAC, signing or cryptographic checks. Hostile
administrator, kernel, firmware, hypervisor and compromised-OS threats remain
outside any universal protection claim. Windows Filtering Platform (WFP) and
other OS integrations still require their actual platform, privilege and
deployment prerequisites. [Architecture](docs/architecture.md) · [Security](SECURITY.md).

## Privacy, recovery and drive usage

Cloud integrations are optional and off by default. Optional AI, intelligence,
fleet and witness integrations have their own endpoint and consent boundaries.
System Pulse makes a bounded 2 MiB download / 512 KiB zero-byte upload speed
estimate at dashboard startup and hourly; it can be disabled with
`ANGERONA_SPEED_TEST_DISABLED=1` as documented in [Privacy](PRIVACY.md).
When the daily GitHub preference is enabled, Angerona also checks every
maintained GitHub-tool repository. The exact reviewed Zero Breach release may
be prepared and self-tested automatically; newer inert data commits create a
review request, while external server products are reported rather than replaced.
The separately controlled public GitHub fallback for source startup defaults on;
it downloads verified public code and uploads no host evidence or preserved edits.
Manual AI consultation shows a bounded sanitized preview before explicit Send.
[AI privacy](docs/ai-consult-privacy.md).

Normal Windows source data is under
`%LOCALAPPDATA%\Angerona\SourceData`. Historical protected elevated-source
custody uses the checkout's sibling `AngeronaData` directory; the normal source
launcher refuses elevation. Packaged Windows data prefers `D:\AngeronaData`,
with protected `%ProgramData%\Angerona` fallback according to installed authority.
Credentials, baselines, audit journals, cases and disposable caches have separate
retention. Hash-based Message Authentication Code (HMAC) verification of record
bytes does not alone establish producer truth.
[Data and key boundaries](docs/key-and-communication-integrity.md).

File recovery has configurable cache/reserve controls and visible storage
warnings. Windows source Safe Startup treats retained diagnostic history and
recommended reserves as advisory, with private bounded launcher work and actual
I/O checks. Optional repairs and scans keep their own admission limits. Full
capacity never
justifies silently evicting unreviewed edits or clearing protected evidence.
Some direct dashboard/native-installer logs still need retention review.
[Storage budgets and limits](docs/safe-startup-recovery.md#capacity-and-retention).

Safe Startup tries fixed verified alternatives and keeps a separate recovery
interface available when app code or Qt fails. Automatic recovery and GitHub
source fetches are individually controlled in Settings. Every candidate repeats
trust/runtime/readiness gates; an open recovery window does not mean protection
is active. [Recovery guide](docs/safe-startup-recovery.md).

## More application views

| Investigation and response | Capability views |
| --- | --- |
| [![SentinelLens synthetic hunt graph](docs/screenshots/angerona-v1.12-sentinel-lens.png)](docs/screenshots/angerona-v1.12-sentinel-lens.png) | [![Local SOC Fleet Center DetectionForge and AegisPath synthetic views](docs/screenshots/angerona-v1.13-enterprise-programs.png)](docs/screenshots/angerona-v1.13-enterprise-programs.png) |
| [![Main dashboard public synthetic demonstration](docs/screenshots/dashboard-public-demo.png)](docs/screenshots/dashboard-public-demo.png) | [![SpywareGuard application with synthetic DEMO detections](docs/screenshots/angerona-spywareguard-preview.png)](docs/screenshots/angerona-spywareguard-preview.png) |
| [![Human-reviewed SOAR queue](docs/screenshots/angerona-v1.11-soar-review.png)](docs/screenshots/angerona-v1.11-soar-review.png) | [![Scan Center](docs/screenshots/angerona-v1.11-scan-center.png)](docs/screenshots/angerona-v1.11-scan-center.png) |
| [![Optional orbital dashboard with synthetic data](docs/screenshots/dashboard-orbital-demo.png)](docs/screenshots/dashboard-orbital-demo.png) | All views use synthetic public demonstrations. They are not live coverage, efficacy or scale benchmarks. |

To find the tools in the video, open **Help → Take the interactive tour**.
When the dashboard turns red, click **Breached** for the case report.
Use **Timeline** to check the leads, **SOAR Queue** to review containment and
**Review file** to check the quarantine target. **Startup entries** shows the
location for manual review. **Re-scan** opens Scan Center so you can choose
the folder and start the check. The case stays open until you review it.
Find closed cases in **Defense → Forensics → After-action reports**.
The [walkthrough](docs/video-walkthrough.md) lists prerequisites for each step.

[![Angerona dashboard demonstration with fixed synthetic data and no host actions](assets/screenshots/dashboard-demo.png)](assets/demo/angerona-demo.gif)

The demo covers Current Assessment, the notification badge, scrolling alerts,
SpywareGuard and Research Wire, MITRE ATT&CK, curated tools, breach review,
Settings, scan progress, Auto Adapt, Red Team scoring and component heartbeats.
[Play the 70-second application demonstration](assets/demo/angerona-demo.gif)
(9.3 MiB GIF).

**Demo data.** All displayed telemetry, identifiers, timestamps and counts are
synthetic.

| Suggested community tools | Rules & Playbooks | Suite Map · 3D |
| --- | --- | --- |
| [![DEMO: Suggested GitHub tools with install, uninstall, self-check and credits controls](docs/screenshots/suggested-tools-demo.png)](docs/community-tools.md) | [![DEMO: YARA and SOAR authoring with the X/O tactics board and explicit validation controls](docs/screenshots/rules-playbooks-demo.png)](docs/rules-playbooks.md) | [![DEMO: interactive 3D modules, EventBus, local volumes and observed endpoints](docs/screenshots/suite-map-3d-demo.png)](docs/suite-map.md) |

[Play the 18-second community workspace tour](docs/media/community-suite-tour-demo.gif):
Suggested tools, separate editable source copies, Rules & Playbooks and the
3D Suite Map (371 KiB GIF). All four chapters use synthetic DEMO data and
perform no host actions.

| Curated tools | Integrated toolkit |
| --- | --- |
| [![GitHub Tools hub with synthetic demonstration state](assets/screenshots/github-tools-demo.png)](docs/zero-breach-toolkit.md) | [![Native Zero Breach Toolkit tab with synthetic demonstration state](assets/screenshots/zero-breach-demo.png)](docs/zero-breach-toolkit.md) |
| [![Priority Spyware Scan controls with synthetic resource and privilege state](assets/screenshots/spyware-scan-demo.png)](docs/zero-breach-toolkit.md#priority-spyware-scan) | [![Synthetic verified-breach and network-lockdown review demonstration](assets/screenshots/breach-lockdown-demo.png)](docs/security-flow.md#verified-breach-review-and-lockdown) |
| [![After-action investigation and response choices using a synthetic case](assets/screenshots/after-action-demo.png)](docs/security-flow.md#verified-breach-review-and-lockdown) | [![Auto Adapt change review, history and rollback with synthetic data](assets/screenshots/auto-adapt-demo.png)](docs/security-flow.md) |
| [![Independent recorder integrity controls with synthetic signed-history and bounded-storage status](assets/screenshots/recorder-integrity-demo.png)](docs/releases/v1.15.0.md) | [![Read-only installed protection service console with synthetic lifecycle status and explicitly unverified detector coverage](assets/screenshots/protection-service-console-demo.png)](docs/releases/v1.15.0.md) |
| [![Telemetry storage controls with synthetic DEMO sizes, pending work and explicit gaps](assets/screenshots/telemetry-storage-demo.png)](docs/releases/v1.15.0.md#telemetry-storage-and-dialog-recovery) | DEMO only: synthetic data; no recorded history or host policy changed. |

| Red Team progress | Verified step diagnostics |
| --- | --- |
| [![Red Team overall progress and caught versus missed checks with synthetic demonstration data](assets/screenshots/red-team-progress-demo.png)](docs/security-flow.md) | [![Verified step diagnostics and proposed next steps with synthetic demonstration data](assets/screenshots/red-team-diagnostics-demo.png)](docs/security-flow.md) |
| [![Final Red Team outcome badge with synthetic demonstration data](assets/screenshots/red-team-passing-demo.png)](docs/security-flow.md) | [![Component heartbeat EKGs with synthetic demonstration data](assets/screenshots/component-heartbeats-demo.png)](docs/live-debug-harness.md) |
| [![Stable heartbeat detail review with synthetic demonstration data](assets/screenshots/heartbeat-details-demo.png)](docs/live-debug-harness.md) | DEMO only: simulation outcomes do not establish real-world detection coverage. |

### Mini Scanner companion in SpywareGuard

Run the standalone companion’s scanners from **SpywareGuard → Mini Scanner**
or open the companion for detailed review and response.
[Install and link Mini Scanner](docs/mini-scanner.md).

[![Synthetic Mini Scanner progress in the Angerona SpywareGuard menu](assets/screenshots/mini-scanner-spywareguard-demo.png)](docs/mini-scanner.md)

<details>
<summary>Session STOP, lock and Unlock controls on main (DEMO)</summary>

[![Synthetic Angerona STOP controls: modeless session lock, separate unlock and stop confirmation, and owned-process shutdown scope](assets/screenshots/stop-controls-demo.png)](docs/operator-review.md#lock-the-stop-controls)

This earlier synthetic preview shows the session passphrase. In 1.17.5,
the stop button starts locked even without a passphrase. Check the box,
select **Unlock** and confirm the stop. The prompt cannot verify physical
presence or restrict operating-system termination.

</details>

<details>
<summary>New in 1.15.1: optional watchdog heartbeat and signing controls (DEMO)</summary>

[![Synthetic 1.15.1 watchdog demo with an opted-in unsigned monitor, separate heartbeat and signature indicator, explicit reduced protection and signing-review controls](assets/screenshots/watchdog-signing-demo.png)](docs/releases/v1.15.1.md#third-watchdog-modes)

Synthetic values only. The unsigned monitor is off by default and has no independent Core recovery or privileged authority.

</details>

## Guides and current work

- [Master Manual online](docs/master-manual.md) and [PDF](Angerona_Master_Manual.pdf): operating reference, complete
  security flow, all built-in source entries and recovery decisions.
- [Safe Startup](docs/safe-startup-recovery.md): alternatives, diagnostics,
  preserved edits, optional GitHub egress and honest storage limits.
- [Video walkthrough, step by step](docs/video-walkthrough.md): the simulated
  breach mapped to detectors, the multi-stage case rule, approval-gated
  response and the differences from the animation.
- [Live AI Review](docs/live-debug-harness.md): opt-in bounded read-only diagnosis;
  [interaction map](analysis/live-debug-2026-10-22/interaction-map.md).
- [UGCAP and Enclave Mesh](docs/ugcap-enclave-mesh.md): explicit known-clean
  enrollment, fresh integrity evidence and separately deployed witness authority.
- [SpywareGuard](docs/spyware-guard.md): surveillanceware evidence review and
  governed response with explicit preview/prerequisite limits.
- [GitHub Tools and Zero Breach](docs/zero-breach-toolkit.md): pinned engine,
  integrated and held modes, priority scans, private reports and retained credits.
- [Community tools and standalone Red Team](docs/community-tools.md): exact
  adapter capabilities, source copies, uninstall and execution boundaries.
- [Rules & Playbooks](docs/rules-playbooks.md): every authoring/routing control,
  default-off settings, sample results and rollback.
- [Suite Map · 3D](docs/suite-map.md): camera, selection, navigation, cached
  status and the meaning of observed flow.
- [Hardware and self-check](docs/hardware-and-selfcheck.md), [native setup](docs/NATIVE_INSTALL.md),
  [v1.14 acceptance register](docs/releases/v1.14-security-integration.md).

Native process-bound egress, signed privileged-service deployment and independent
witness/backup authorities retain separate acceptance gates. Passing source
tests cannot deploy those authorities or prove field detection rates.
Broader v1.15 remains incomplete.

## Validation and contributing

Historical release evidence: **Final Cycle 34 verification.** The gate on
`7eef1f0a0c400b34f170cbd1463cd3c6a454de3b` passes **2882 tests with 15 intentional platform skips**.
This is a dated checkpoint, not the current revision's result or live coverage.
[Retained maintenance history](analysis/public-maintenance-history.md) preserves
the previous README and its scoped measurements;
[the issue map](analysis/live-debug-2026-10-22/README.md) records further evidence
and remaining work.
The [v1.14.2 review map](analysis/curated-tools-breach-2026-10-29.md) records the
new integration and breach-control checks with their scope and remaining holds.

For a configured development environment, run the focused checks relevant to
your change, then the required integration/self-check gates. Preserve skips and
coverage gaps. Maintainer publication must verify canonical public `main`, a
clean worktree and byte-identical tracked README assets.

[Contributing](CONTRIBUTING.md) · [Writing modules](docs/writing-modules.md) ·
[Report security issues](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)

Third-party components retain their own terms. Zero Breach Toolkit code is
Apache-2.0; its research data and optional rules retain their separate licenses
and author notices. [Credits and bundled notices](docs/zero-breach-toolkit.md#credits-licenses-and-integrity).

## Detailed v1.15 hardening notes

**Development status:** source preview. Historical native runtime/shutdown
failures, coverage gaps and CPU/UI pressure remain documented. Later normal
exits do not establish fixes for their initiating causes; signed deployment and
hardware acceptance are separate.

[Telemetry storage, dialog recovery and validation limits](analysis/hardening-v1.15-2026-11-01-telemetry-storage-dialogs.md).

[What changed, validation and current limits](docs/releases/v1.15.0.md) ·
[Reviewed observation](analysis/hardening-v1.15-2026-10-30.md) ·
[Follow-up fixes and observation](analysis/hardening-v1.15-2026-10-30-followup.md) ·
[Runtime and shutdown review](analysis/hardening-v1.15-2026-11-01.md) ·
[Advisory and setup review](analysis/hardening-v1.15-2026-11-01-advisory-bursts.md) ·
[Recorder and storage review](analysis/hardening-v1.15-2026-11-01-recorder-admission.md) ·
[Remediation custody review](analysis/hardening-v1.15-2026-11-01-remediation-custody.md) ·
[Recorder commit review](analysis/hardening-v1.15-2026-11-01-recorder-commit-boundary.md) ·
[Latest optional audit review](analysis/hardening-v1.15-2026-11-01-optional-audit-admission.md) ·
[Workspace, Auto Adapt and scan review](analysis/hardening-v1.15-2026-11-02-workspaces-and-scan-review.md) ·
[CI diagnostics and response verification](analysis/hardening-v1.15-2026-11-02-ci-response-verification.md) ·
[Toolkit modes, credits and downloads](docs/zero-breach-toolkit.md).

Angerona combines Endpoint Detection and Response
(EDR), Network Detection and Response (NDR), Security Orchestration, Automation,
and Response (SOAR), forensics and defensive practice in one desktop application.

v1.15.0 strengthens telemetry assurance, tampering review and containment
identity custody. Existing **GitHub Tools**, **Spyware Scan** and after-action
review remain available.

- **Telemetry assurance:** separate kernel-provider canary observations,
  polling coverage and process liveness.
- **Tampering review:** bounded WER precursor correlation with current owned
  process context, consistent cache timing and read-only cached availability.
- **Advisory identity reads:** bounded, compatibility-gated Windows birth maps
  retain fresh observations and explicit partial coverage.
- **Containment custody:** retained process and executable identities across
  program-firewall operations and managed rollback.
- **Independent freshness:** configured authorities reach integrity consumers
  before their persisted state is admitted.
- **Recorder history:** optional independent signatures, bounded receipt storage,
  explicit missing-history gaps and protected public-key enrollment controls.
- **Service separation:** an installed virtual-account engine boundary and a
  status-only desktop console, subject to signed deployment and enrollment.
- **Managed driver policy:** a separately enrolled installed profile with
  reviewed materials, two independent approvals and verified configuration
  readback; default source and diagnostic profiles cannot activate it.
- **Rollback review:** bounded servicing-queue version checks and a policy-bound
  TPM certification verifier; physical enrollment and hardware writes are separate.
- **Operational accuracy:** lifecycle-scoped watchdog wording, retained native
  cleanup ownership and bounded recorder verification; optional failures and
  actual coverage gaps stay visible.
- **November reliability fixes:** bounded normal logging, early AI refusal,
  accurate historical reports, owned-startup readiness and nonmodal recovery
  confirmation improve review and keep that decision from blocking STOP.
- **Advisory accuracy:** port-only leads and SOAR burst counts retain their
  advisory scope; Full Setup exposes the existing normal-log controls.
- **Recorder responsiveness:** exhausted recorder queues report rejected
  deliveries without publisher disk waits; STOP and restart preserve owned
  queues and expose process-lifetime admission gaps.
- **Remediation custody:** finding closure requires authenticated committed
  evidence; durable receipt writers follow the existing audit retention policy.
- **Recorder storage accuracy:** housekeeping errors after a successful save
  cannot retry or spill those committed events as another copy.
- **Optional audit limits:** oversized new entries are rejected with visible
  omission counts; durable action and recovery journals retain separate rules.
- **Telemetry storage controls:** worker-observed database, WAL and free-space
  targets hold new event writes while preserving history and exposing pending
  work, rejections and gaps. Apply now and Save have separate effects.
- **Window recovery:** interrupted reveal transitions restore queued windows
  and release their temporary masks.
- **Persistence evidence:** pre-existing startup entries retain urgent review
  priority as observations; enrollment alone grants no trust or attack verdict.

<!-- ANGERONA_DOC_STATUS tests=2882 skips=15 modules=86 -->
