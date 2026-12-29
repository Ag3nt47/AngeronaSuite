# Angerona 1.16.2 patch validation

The [December maintenance run](maintenance-review-2026-12-29.md) on Linux
reported 122 failed tests and 114 errors. The separate Windows Python 3.12
run on [the previous revision](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52558772614)
timed out waiting for a manual update check to finish. This patch tests both
the immediate response and the retry-limited response.

## Results by final test outcome

| Linux check | Passed | Skipped | Failed | Errors |
| --- | ---: | ---: | ---: | ---: |
| Python suite, 1,044 test files in 34 groups | 17,494 | 1,319 | 0 | 0 |
| Desktop tour, breach, recovery and SOAR selection | 257 | 4 | 0 | 0 |
| Startup, packaging and documentation selection | 143 | 74 | 0 | 0 |
| Headless self-check phases | 28 | 2 | 0 | 0 |

The focused selections overlap the suite. Counts use the final run of
each group after fixes. For example, two isolated IPC tests previously
contended for an account-wide lock when groups ran together. Each private
test store now has its own directory for the real file lease. All 288 tests
in that group passed on rerun.

A loaded runner also missed a fixed 100 ms dashboard heartbeat check.
The test now observes three distinct timer deliveries while the worker
remains blocked, with a one-second deadline. Its 283-test group passed,
and all nine snapshot checks passed in three more fresh processes.
The response replay now checks that a reviewed case refuses a new request
immediately and leaves the timeline unchanged.

Of the 236 previous failures and errors, **222 passed** and **14 required
an unavailable feature**. The separate rerun reported 224 passes because
one source path test now covers three redirects (root, package and file).
Ten local socket exchanges were blocked by the host, one test requires
Windows named pipes and caller tokens, and three require Windows child
process custody. All 14 remain enabled where supported.

## Following the video

The [desktop guide](../docs/video-walkthrough.md) maps the video chapters
to the controls. Tests exercised both header layouts, six detector classes,
the red case indicator, queue selection, stale approval rejection, receipt
handling, startup lookup, a local scan of a temporary folder, lockdown lift,
separate review and reopening the timeline. A simulated clock also exercised
the fourth callback after three minutes. Its later evidence changed neither
the original action targets nor their permissions.

Detector inputs were supplied locally. The response replay used a test
firewall, disposable child processes and temporary files. The four skipped
walkthrough checks require native Windows process custody. No live malicious
sample, installed Windows protection policy or physical network isolation
was tested here. A successful replay cannot guarantee detection on a host
with different sensors, rules or permissions.

## Test conditions

- The desktop tests run on Linux using offscreen Qt with temporary data.
- Key wrapping, rollback anchors and service controls use test-only fixtures
  where native Windows APIs are unavailable. The actual Windows code paths
  still require Windows. The PowerShell Core deployment checks on Linux use
  a temporary preview command that rejects any attempt to mirror files.
- Real Consilium IPC exchanges require local sockets. On restricted Linux
  hosts the tests verify that denial prevents pairing. Separate Qt checks
  cover one-time approval, rejection, lock, expiration and revocation.
- The model parser tests cover deeply nested data, quoted brackets, duplicate
  keys and invalid encodings. The loader enforces its own nesting limit
  independently of the interpreter's recursion behavior.

## Verification details

- The test environment used Python 3.12.16, pytest 9.1.1, PySide6 6.11.1
  and YARA-X 1.19.0. Go 1.27.5 and PowerShell 7.4.19 were on the test path.
  Those tools ran the interoperability, process ownership and deployment
  checks locally.
- The update-controller and automatic-update group passed all 71 tests.
  In 12 additional fresh processes both manual handoff cases passed every
  time. Controls stayed busy until the final result, including the case
  where the manual retry interval still applied.
- The headless self-check passed 28 phases and skipped two Windows-only
  phases. The compile check parsed 1,746 files. Ruff, documentation drift,
  manual export and recovery-manifest checks passed.
- A clean wheel build produced `angerona-1.16.2-py3-none-any.whl`.
  Archive integrity, the version, all 14 updated package sources, the MIT
  license and the desktop entry point were verified. This was a local build.

## Repeating the checks

Use a disposable checkout with development dependencies. Put the Go
compiler and PowerShell on the test path. The full Linux run used separate
pytest processes for groups of files. The same tests can be selected by
filename with `python -m pytest`. For the update handoff specifically, run

```sh
python -m pytest -q tests/test_github_update_controller_lifecycle.py -k manual_claim
```

Use the [hosted CI results](https://github.com/Ag3nt47/AngeronaSuite/actions/workflows/ci.yml)
for native Windows and macOS coverage. Keep the local skips separate from
those results.
