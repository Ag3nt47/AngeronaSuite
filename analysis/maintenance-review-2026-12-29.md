# Angerona maintenance review · December 29, 2026

**Source update, pending native validation.** The highest-impact issues found
were a failed worker that could still appear to be running, a missed transition
out of Chill, and device observations that could be mistaken for verified
coverage. The full Linux test run still has failures. Use the results below
when deciding whether to package this revision.

## Scope and findings

The review covered the built-in capability inventory, the Python test suite,
module lifecycle and supervision, desktop and independent engine transitions,
device monitoring, quarantine recovery, operator controls and documentation.
Manual review concentrated on shared code and the failure paths below.
The comparison point was [the previous main revision](https://github.com/Ag3nt47/AngeronaSuite/commit/e89591e710265a5dc41566d17b9f59ffc5a1ecac).

| Area | Observed problem | Change and verification |
| --- | --- | --- |
| Startup and shutdown | A thread launch failure left a running label. A late crash could race an explicit stop. | Mark the failed launch, respect a pending stop and continue unrelated startup and cleanup. Required integrity checks retain their admission rules. [Fault isolation tests](../tests/test_module_fault_isolation.py) |
| Watchdog | One invalid sample could interrupt supervision. Self-test temporarily borrowed the live supervisor's state. | Keep the restart budget, isolate unavailable samples and run the simulated recovery on a separate instance. [Supervisor](../src/angerona/modules/watchdog_monitor.py) |
| Chill and Full | Selecting Full during a scanner-only alert wake could leave selected AI modules paused. A scanner on a maintenance pass could miss the independent engine's resume list. | Wait for the retiring wake worker, discard outdated callbacks and recover the paused list after maintenance ends. Retry failed admissions separately. [Desktop tests](../tests/test_eco_native_retirement.py) · [Engine tests](../tests/test_persistent_engine.py) |
| Capability Center | Pressing Enter in search could activate a bulk change. A refresh could leave a menu pointing at a different module. | Focus a matching result, validate the target again before acting, and keep unknown or offline workers visible. [Operator tests](../tests/test_modules_turn_all_on.py) |
| USB | A partial inventory could look like a removal. Policy messages could overstate enforcement. | Retain pending approvals and pause automatic review when inventory is incomplete. Report the Windows policy result separately. The PIN governs Angerona scans only. [Collection tests](../tests/test_usb_collection_coverage.py) |
| Wi-Fi | Multiple adapter records could be mixed. A previous observation could outlive a disconnect or failed read. | Use the first connected interface and require current security details for approval. Repeat prompts for an unchanged pending network are limited to one per 15 minutes. Changes and reconnections prompt again. [Reconnect tests](../tests/test_cycle29_wlan_reconnect_baseline.py) |
| Recovery | The POSIX file-move implementation lacked the read-only descriptor needed by recovery. Opening a pipe could wait for a writer. | Reject non-regular files without waiting for a writer and duplicate the pinned file after identity and link checks. POSIX descriptors do not exclude other writers. [File identity tests](../tests/test_posix_pinned_read.py) |

## Measured work

- In an offscreen table with 84 modules and nine columns, changing one health
  value went from **756 cell updates to 3**. This measures table work for one
  change. A new inventory or a different filter can still require a rebuild.
- A healthy POSIX USB poll uses **one partition enumeration** for the
  inventory and volume identities. Offline fixtures exercised missing and
  partial samples. No device throughput or host CPU claim follows from this.
- The Windows-target inventory export found **86** built-ins declaring
  module-specific self-tests. **13** have native contracts and **73** use
  compatibility adapters. For 73 entries resource budgets, restart policy and
  loss behavior lack explicit declarations. **54** have unknown mode. These
  figures describe metadata. Exporting the inventory starts no workers.

## Validation

Linux, Python 3.12 and Qt 6.11.1 with the offscreen platform. Tests used
temporary data and simulated devices. The focused run overlaps the full run.

| Check | Passed | Skipped | Failed | Errors |
| --- | ---: | ---: | ---: | ---: |
| Focused regression tests across 72 files | 1,063 | 61 | 0 | 0 |
| Python suite across 1,038 files, run in 34 batches | 17,205 | 1,305 | 122 | 114 |
| Headless self-check phases | 28 | 2 | 0 | 0 |

All 236 failing or errored test IDs also failed or errored in targeted runs
on the comparison revision. The comparison used the same Linux environment.
Twelve previously failing IDs passed, including nine recovery cases. Two
renamed decoy tests now check for preserved file identity on POSIX and still
require native cleanup on Windows. A separate Qt fixture now releases its
patch before the widget is destroyed.

The two skipped self-check phases require Windows native controls or module
discovery. The offline persistence classifier still ran. The nested module
drill accounted for all 16 discovered Linux modules and skipped optional
Ollama, eBPF and bridge checks. The teardown check observed 13 widget owners
and 13 readers and confirmed retirement of eight Python workers.

## Before packaging

1. Review Windows CI for service, driver, native command and response checks.
   Repeat the device checks with removable media and multiple wireless
   adapters on a test machine. Verify the UI during disconnect and reconnect.
2. Run the Linux recovery and enrollment cases with an unlocked test Secret
   Service. Review remaining failures individually, including model parser
   fixtures where this interpreter did not raise the expected recursion error.
   Preserve the refusal to overwrite unreadable secrets.
3. Exercise both Chill wake paths with an installed Ollama service and an
   approved model. Confirm completion of a real work cycle after Full, check
   shutdown during wake and verify no old worker remains. This review used
   simulated workers and did not establish live model readiness.
4. Check native macOS behavior and profile an extended session with the
   operator's normal workload. Prioritize explicit capability contracts for
   modules with missing resource limits and coverage-loss behavior.

No live host protection, driver enforcement, packaged installation or
long-duration stability was certified by this review.
