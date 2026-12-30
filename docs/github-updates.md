# GitHub update checks and preserving custom code

Current development version: **v1.17.4**. Source updates have separate checks,
candidate preparation, review and activation decisions. Downloading or preparing
a candidate does not authorize applying it or stopping the running suite.

## Moving from 1.17.2

The 1.17.2 updater can detect a revision and then reject it. The repository
includes a 76 MB promotional video, larger than the old file limit. The
source ZIP also exceeds the old download limit. **Get the fix once through
a reviewed manual update.**

1. Finish active work and use **STOP** or **Quit** from the tray. Closing
   the dashboard can leave the engine running. If Angerona reports an
   interrupted update, follow the recovery prompt first. Preserve the
   existing checkout, its private data and any local changes.
2. For a clean Git checkout on `main`, confirm that `origin` points to
   [Ag3nt47/AngeronaSuite](https://github.com/Ag3nt47/AngeronaSuite).
   Fetch `origin/main` and review the incoming changes, including the
   workflow changes. The Windows pull helper deliberately stops for a
   manual review of workflow edits. After review, use a fast-forward
   only. If Git reports changes or divergence, keep that checkout intact.
3. For a ZIP installation, a customized checkout or an uncertain base,
   clone the canonical repository into a **different empty directory**
   and review it. This is an alternative to step 2. Keep the original
   folder and data until you have checked the new installation and
   reconciled any local edits. A fresh clone does not transfer custom work.
4. Follow the [source setup for your platform](../README.md#choose-your-installation).
   Launch the new checkout. On Windows use `start-angerona.bat`. Confirm
   that the top-left badge shows [**v1.17.4**](releases/v1.17.4.md) or the
   newer version you reviewed.

For a clean checkout, these read-only checks and fetch help with step 2.

```sh
git status --short --branch
git remote get-url origin
git fetch --no-tags origin main
git rev-parse origin/main
git log --oneline HEAD..origin/main
git diff HEAD..origin/main
```

After review, use `git merge --ff-only REVIEWED_SHA` on your clean `main`
checkout. Replace `REVIEWED_SHA` with the full commit ID from `git rev-parse`
for the revision you reviewed. A separate clone is safer if the checkout
includes changes from a previous in-app update. Never reset the checkout
or delete update records to clear a warning.

## Read the version badge

The top-left glass badge shows the **running version** throughout an
update. Hover for details. Click the idle badge to check GitHub or use
**Updates → Check GitHub now**. The [badge guide](releases/v1.17.3.md#read-the-badge)
explains how to review an offer, retry a held check and confirm the
version after restart.

## Optional components

The [experimental Blood counter](releases/v1.17.0.md) runs only when
you select it for the session and its optional WebAssembly runtime is
available. Source updates leave that runtime alone. For an existing
source installation, use `python -m pip install -r native/blood/wasmtime.txt`
in the project virtual environment to opt in. The normal Python counter
works without this package.

The separate **Check maintained GitHub tools once a day** preference checks the
fixed repository list described in the [1.16.0 notes](releases/v1.16.0.md).
Zero Breach may be prepared and metadata-tested only when its stable release
exactly matches Angerona's reviewed pin. New compatible data commits create an
immutable review request. Caldera, Velociraptor and Wazuh remain external
products: Angerona reports their upstream revision but does not replace or run
their servers or agents. The same bounded operation is available to an external
scheduler through `python tools/daily_github_tool_updates.py`.

**Historical validation:** daily/settings/setup/manual controls passed 179 focused cases
with one optional native-8.3 skip. Frozen full R10 passed 7,554/0/49 for its
exact snapshot; later installer/tooltip changes passed 141 controls and a
default 29-phase selfcheck. Those are historical, separate scopes. Daily checks
default off. The approved source-activation workflow below is separate from
protected installed-release authorization; these historical counts do not prove
current-revision activation, runtime health or final CI acceptance.

The October 28 review separately exercised 266 updater cases with one native
availability skip and the actual shared discovery transport. Canonical main
returned HTTP 200; no stable release returned HTTP 404 and was reported as
unavailable for installation. App and selected package metadata agreed on
1.14.1. This read-only check did not download a payload or change preferences.
See the [current review](../analysis/startup-storage-recovery-2026-10-28.md).

## Choose when Angerona checks

Open **Settings → General → Updates** and toggle **Check Angerona source and
releases once a day while open (network)**, then save. The same choice appears in
**Full Setup → Updates and storage**, with the other current feature settings.
It starts off. The setup review includes it among optional network features.

**Check now** works independently of the daily preference. It runs in the
background and displays its result in Settings. Turning daily checks off stops
their scheduling and revokes automatic prompts from an outstanding check.
An explicit manual check remains an operator request.

Checks use the public `Ag3nt47/AngeronaSuite` repository. Source `main` and
published stable releases are reported separately. A different source revision
does not prove that the running checkout is older or that a release is safe.
Unavailable metadata or source identity is shown as unknown.

The app and CLI share a file lease and persisted attempt timestamp. Daily
attempts are limited to once per 24 hours; failed attempts also count. With
**automatic updates** on (below) the unattended floor is 30 minutes instead.
Manual checks retain a 60-second retry floor. A clock rollback holds the check.
Daily checks run while the application is open. The CLI can be scheduled
externally for use while it is closed; Angerona does not install a scheduled
task or service for this option.

```powershell
python tools/check_github_updates.py --json
python tools/check_github_updates.py --check-now --json
```

## Automatic updates (optional, off by default)

Two further switches in **Settings → General** (and **Full Setup → Updates and
storage**) let Angerona carry out the reviewed source-update phases below by
itself. Both start off, both are listed among optional network features, and
the second cannot be enabled without the first.

- **Check GitHub every 30 minutes and download new versions in the background.**
  The unattended check interval drops from 24 hours to 30 minutes, and a newer
  canonical `main` revision is prepared as an isolated, verified candidate
  without a prompt. Angerona also rechecks when you return to it after at least
  30 seconds away. Nothing is installed; a notification says the update is ready.
- **Install downloaded updates and restart automatically.** This requires a
  Windows source checkout launched through `start-angerona.bat` with a verified
  external update controller. When no dialog or tracked work blocks the
  update, Angerona records approval for the exact plan and requests normal
  STOP. The controller can apply the update and launch the new version only
  after the required shutdown and maintenance checks pass.

For a manual review, click the badge or open **System → Updates** in the
compact header or **Updates** in the expanded header. The action follows the
current phase. **Review new update** opens an offer. **Update Now** prompts
for confirmation on a prepared update. **Update details** explains a hold.
Preparation alone leaves the running installation unchanged.

Automation adds no authority and skips no check. Preparation, the immutable
plan, exact consent, STOP and supervised publication are the ones described in
the next sections. It stops and asks you instead when:

- your local edits conflict with the update, or the update changes Python
  requirements, dependencies, the build system or entry points;
- the review is held for any reason, including the source-update storage limit
  (two completed backups by default; export or delete one, or raise the limit in
  **Updates → Source update storage**);
- Angerona was not started by the canonical launcher with a verified external
  update controller. This is always the case on macOS and Linux, where a source
  update can be prepared but is applied manually; and
- an install attempt fails. It is retried after 30 minutes, at most three times.

A small ledger (`github-updates/auto-update.json` in the data directory) records
the one candidate prepared for a revision, so a restart reuses it instead of
preparing another, and a failed preparation is retried at most three times.
Storage review now recognizes that bounded file and its one-byte lock.
An unknown entry, unexpected directory or oversized ledger still holds review.
Automatic install follows whatever the canonical repository's `main` publishes;
turn it on only if you accept installing those revisions without reading them
first. Only source `main` is automated. A published Windows release is still
announced and installed through the protected, separately confirmed release
helper described below.

## Download without replacing local edits

When an observed source revision differs, the dashboard offers to prepare an
isolated source candidate. Declining keeps the working installation unchanged.
The Yes/No question defaults to No and describes candidate preparation. It does
not authorize activating the candidate or granting installed-release trust.
Preparation requires a canonical source checkout, a known canonical ancestor,
and the installed trusted Git runtime. Missing prerequisites hold preparation.

The candidate is stored below the configured data directory at
`github-updates/stages/source-<identifier>`, outside the source installation.
Preparation retains the base, user and upstream bytes in content-addressed
blobs. Local committed changes, working-file edits, deletions and non-ignored
new files are included as file content. Ignored files remain in the original
installation and are excluded from the candidate.

The canonical source ZIP can be up to 128 MiB per revision. Individual
files remain limited to 16 MiB except for the tracked
`docs/media/promo/angerona-promo.mp4`, which has an 80 MiB allowance.
The updater still verifies the archive against the Git tree and checks
file paths, content and aggregate sizes.

Source preparation admits at most two retained candidates and 2 GiB of total
logical candidate data, with a separate 2 GiB free-space reserve on the stage
volume. It also checks the shared source-update storage allowance described
below, so stages and activation backups do not each receive another 2 GiB.
Admission happens under the shared stage lease before a new download.
Resolution and validation retain their capacity checks. Unknown entries,
unsafe paths or incomplete accounting hold preparation for review; the updater
does not silently delete earlier candidates to make room. A low-space validation
result may be shown without persisting another report, and says so explicitly.

Clean, disjoint UTF-8 edits can be merged automatically. Overlapping edits,
different binary content, incompatible additions or deletions, and work-limit
violations remain conflicts. LF/CRLF differences can also require review.
Conflicts preserve all available sides; the updater does not guess which code
is correct. The original checkout, index, refs, environment, runtime evidence,
virtual environment and UGCAP baseline remain unchanged.

The CLI also supports `--stage FULL_SHA` with an optional known `--base FULL_SHA`.
Its result prints the stage identifier and exact manifest digest needed for
later review. Use `--help` for the explicit `--resolve`, `--choose` and
`--validate` operations. Review acts only on the isolated candidate.

## Review and activate a source update

After preparation, Angerona reviews the exact candidate and displays the target
revision, current Git HEAD, preserved-change count, changed paths and immutable
plan identity. Unresolved conflicts, changed source or approval evidence, missing
private controller credentials, or incompatible runtime dependencies hold the
review before STOP. A version or descriptive metadata change can be compatible;
a Python requirement, dependency/lockfile, build-system or entry-point change
requires separate verified runtime preparation.

The confirmation depends on how the source application was launched:

- **Apply and restart Angerona** is available with a verified external source
  update controller from the canonical launcher. Yes records that exact approval
  and requests the existing normal STOP. A held or incomplete STOP leaves source
  publication held.
- **Queue source update review** appears without that verified controller. Yes
  records a proposal only and keeps Angerona running. A later canonical launch
  must verify the same plan and ask again before applying it.

Both questions default to **No**, and Escape declines. Checking for updates or
preparing a stage never supplies this later consent. Turning off daily checks
does not prevent an explicitly requested review or fresh confirmation of an
already queued proposal. Without exact source-update consent, normal STOP does
not trigger an update restart.

### POSIX and macOS update boundary

On macOS and Linux, run source setup again after the one-time manual update
to refresh the installed launchers. They now start in the checkout so the
Git helpers under `tools/` are available when launching from another folder.

On macOS and Linux, source checkouts can check for updates, prepare an isolated
candidate and validate conflicts. Those steps do not provide activation
authority. The external source-activation broker and its activation helper are
Windows-only, so a POSIX candidate remains staged for review and is not applied
or restarted automatically.

Protected portable-release installation is also Windows-only. On macOS and
Linux, `Install-Angerona-Release.sh` exits **HELD** before copying, deleting or
launching a release, and the verified-release helper refuses Windows protected
path admission on non-Windows hosts. For reviewed source setup, use
`install-angerona.sh` from the official source checkout. It does not activate a
staged candidate or replace that checkout; those actions remain outside this
workflow until a separately governed platform installer or activation path is
implemented. Neither the macOS support pack nor a prepared source candidate
grants binary-install or activation authority.

### Preserve local work and settings

Activation applies the reviewed merged file content while retaining Git HEAD,
refs and index. It does not reset, rebase or commit the checkout. A separate
verified applied-source record identifies the upstream base for the next update,
including paths added by an earlier approved update. Local custom source edits
remain part of subsequent merges; unresolved conflicts still need an explicit
choice. Ignored data, settings, keys, the virtual environment and UGCAP baseline
are outside the source-replacement scope. An addition that collides with ignored
or unknown local data is held.

The known startup-recovery manifest and four bootstrap digest values are derived
from the approved merged bytes without executing candidate code. Other custom
batch content is preserved. Unknown recovery profiles or changed retained inputs
hold activation instead of silently replacing custom controls with upstream ones.

### Normal STOP, publication and recovery

The external controller verifies the clean, approval-bound managed STOP record
and actual native retirement of the approved Core and owned components. Core exit
alone is insufficient. It then acquires the runtime, source-helper and Core
maintenance leases, checks for pending repair and active virtual-environment
users, and runs a verified copy of the original update/recovery helpers.

Original archives and the journal stay under the configured data directory's
`github-updates` state. File moves use a private, operation-specific workspace
under the source checkout's `.tmp` directory, keeping old and new payloads on the
source volume even when the data directory is on another drive. Publication is
journaled per file; it is not a whole-tree atomic swap. Git state and protected
settings/key identities are checked again before recording success.

A publication error can roll back only the exact retained file objects and
approved bytes. Changed or unknown replacements are preserved and leave the
operation held. An interrupted publication with a pending marker retains its
archive and original recovery helpers; canonical startup stays held until the
bound reconciliation path succeeds. Follow its explicit reconciliation prompt. Do not
delete pending records, overwrite unknown files or reset baselines to force a
retry. The workflow requests one canonical startup after a verified outcome;
that request does not establish fresh runtime or protection health.

### Review retained source-update storage

Open **Updates → Source update storage…** to review current retained data,
completed backups and space on the required volumes. The defaults allow two
completed backups within one shared **2 GiB logical-data limit** covering managed
stages, activation archives, capsules, journals and source workspaces. A fixed
**2 GiB free-space reserve** is required on each involved physical volume, with
combined admission when source and data share a volume. Source-stage-specific
caps still apply. Capacity is checked before consent/STOP and again before
publication; reaching a limit holds the update rather than deleting evidence.

The dialog offers **Export selected backup**, **Permanently delete selected
backup**, and **Change retention limits**, each with a fresh review and explicit
confirmation that defaults to No. Eligible completed or inactive-candidate
payloads can be reviewed; active requests, queued proposals, pending operations
and current applied-source lineage remain protected. Export writes a verified ZIP
to the chosen local destination without overwriting an existing file or deleting
the retained original. Permanent deletion is allowed without export only after
its separate confirmation; it retains compact audit/lineage metadata and removes
only the verified eligible payload and its unreferenced stage/workspace. Unknown
or changed objects stop cleanup, and a partial result is reported as held.

The policy controls permit 1–8 completed backups and 64–4096 MiB of shared retained
data. Raising a policy limit does not remove existing backups or waive the fixed
free-space reserve and source-stage caps. An interrupted policy change remains a
separate storage hold; it does not grant a default allowance or, by itself,
inhibit ordinary startup.

## Protected installed releases remain a separate boundary

### Canonical Windows executable custody (UPD-05)

The inbox PowerShell executable can have multiple hardlinks from normal Windows
servicing. Its dedicated validator uses the exact WinAPI-derived System32 path,
bounded regular-file shape, non-reparse ancestry, native owner/DACL checks and
before/after identity comparison. It does not execute PowerShell to establish
PowerShell's own custody. Release archives, checksums, the protected installer
script and state still require a single link; this exception does not apply to
caller-selected executables. Missing or unsafe custody evidence holds installation
before the elevation request.

Seven full updater suites and an actual read-only refusal check passed218 cases
with exact process retirement. The observed OS-volume-root permissions contain
an unsafe applicable Users grant, so **HOST-03 remains open and installation
custody stays HELD** (`native_custody_accepted=false`). No ACL or validation
policy changed. The detailed review preserves the original failed host assumption
and diagnostic collection refusal, plus the overlapping capture evidence.
Archive audits and guarded-publication receipts retain their own source scopes.

These checks provide snapshots, not a retained executable/file-object lease
through UAC and payload copying, a publisher-signature bootstrap or resistance
to a malicious administrator/kernel. No live installation, UAC or restart-health
result is claimed. A passing test that expects unsafe custody to be refused does
not make the underlying host exposure healthy.

The source workflow retains user changes as file bytes with explicit conflicts
and separate source-activation consent. The packaged-release helper does not
transplant those changes into a signed binary installation. Protected-installer
backups and recovery holds remain separate; source approval does not authorize
installed-release trust, UGCAP baseline replacement or destructive conflict
recovery.

For scheduled metadata-only checks, inspect structured `status`: a partial
result can exit zero while network metadata remains unavailable. Process exit
alone does not prove that a newer release was discovered or is safe to install.

### Approved verified-release helper

For an existing protected Windows installation, the source tooling now includes
an interactive release updater. Run it from an installed Angerona development
environment, with the suite closed before requesting installation:

```powershell
python tools/update_angerona.py --check-only
python tools/update_angerona.py --check-now --json
python tools/update_angerona.py --download
python tools/update_angerona.py --install
```

The helper shares the app's daily attempt record and manual retry floor.
Noninteractive and JSON invocations only check; they cannot approve an update.
Interactive download or installation requires an explicit decision after the
release tag, asset IDs, size and exact candidate identity are displayed.

It selects only a newer stable `Angerona-vMAJOR.MINOR.PATCH-win64.zip` and its
adjacent `.sha256` file from the canonical repository. Source archives,
prereleases and `-unsigned` build artifacts are ineligible. The observed asset
identity is checked again before downloading. Downloads use bounded private
staging, byte/size/checksum checks and an owned networking worker with a deadline.
The archive must have a GitHub SHA-256 metadata digest, so the approved identity
pins its bytes even if a release asset is later replaced. Older assets without
that digest are held.
Neither GitHub metadata nor the checksum establishes publisher trust.

Installation uses only the already-installed protected
`Program Files\Angerona\Install-Angerona-Release.ps1`. Its custody preflight runs
before an elevation request. The existing publisher-signature, threshold release
authorization and rollback-floor verification remain the installation authority;
no script from the downloaded archive is executed by the helper. Missing trusted
installation files hold the operation and direct first installs to the signed
MSIX. The separately approved source workflow above does not grant this
protected-installation authority.

The comparison version normally comes from protected installed release metadata.
If it is unavailable, the helper labels its source-version comparison as advisory
and holds installation. An operator who knows the installed version may supply
`--installed-version 1.14.0`; this only selects candidates and cannot bypass the
protected installer's independent rollback checks.

Installed executable candidates are verified by exact path, PID and creation
time. A running or uninspectable candidate holds installation; nothing is killed
by name or memory use. Quit the suite and its installed components normally.
Same-user installation attempts share a lease. A pending, unknown or failed
privileged installation is retained and holds later attempts for explicit
recovery review. A nonzero installer exit can follow partial file changes; it
does not prove that retrying is safe. Do not clear that state to force a retry.

On successful installation the protected installer requests Angerona startup.
The helper reports `restart_requested` and `runtime_health=unverified`; it does
not claim that the restarted suite is healthy. No updater task or service is
registered. Use the existing daily setting while the app is open, or schedule
`--check-only` externally if checks are needed while it is closed.

Pushing ordinary source changes makes them discoverable. End-user installation
requires publishing the verified stable release assets through the existing
release process. It does not apply an arbitrary `main` push to Angerona.

The October 23 helper review passed **128 focused tests** covering release
selection, approval binding, bounded download adapters, installer custody,
running-component holds and recovery receipts. The existing settings,
controller, setup, source-staging and update-authority regression gate passed
**120 tests with one optional native-8.3 skip**. Installer, UAC and process
adapters were inert in these tests. A separate metadata-only public GitHub
check succeeded and the next invocation reused its daily result; no stable
release was published to offer. No live installation or restart-health result
is claimed.

The first full Python 3.10 CI run of helper commit
`f848c01228f325ed0ca8ffb2091459554036bb4f` reported **6 failed, 7,859 passed and
19 skipped**. All six failures exposed a floating-point timeout handoff of
`900.0000000000002` seconds. The handoff now clamps remaining time to the
original approved budget, and networking workers reject invalid budgets before
creating a child. Deterministic regressions cover both 900-second and
0.1-second rounding, elapsed budget reduction and shared-deadline expiry.
The follow-up focused gate passed **139 tests**. Its first attempt also observed
one unexplained Windows staging-rename permission failure; that exact case and
the complete focused gate passed reruns. No permission or rename behavior was
relaxed. Full CI results must be checked for the follow-up commit separately.

### Shared transport deadline follow-up (UPD-06)

The checksum and archive share one absolute transport deadline. Each handoff
is clamped to the original scalar budget, preventing floating-point subtraction
from passing a slightly larger value to the worker. Invalid direct worker budgets
are rejected before multiprocessing setup. The merge retains canonical inbox
custody checks, strict single-link assets and HOST-03's unsafe-host hold.

Historical UPD-06 combined-source tests and fresh native refusal: **229 focused checks passed: 228 production cases and one actual native custody-refusal check, with no failures/errors/skips**.
The eleven deterministic additions exercise budget handoff with inert transports;
they do not establish payload networking, installation or healthy host custody.
The historical paragraph above is retained as reported remote evidence; it is
not a current combined-revision CI result. Its unexplained rename refusal remains
unresolved. This change adds no deadline for metadata, hashing, filesystem
staging/rename, privileged installer runtime or entire providers. Actual archive
audits and guarded-publication proof remain separate source-bound receipts.

### Validation and remaining authority limits

Static stage validation checks candidate hashes, Python syntax, required entry
points and unresolved conflicts without executing downloaded code. It grants no
activation consent, runtime-health verdict or privileged-service compatibility.
The source workflow reuses the current runtime only when its checked dependency
contract is unchanged; it does not install new dependencies or grant trust to a
new runtime. A successful source-publication record still requires fresh startup,
protection and normal-STOP acceptance for the changed revision.

Regression cases cover source consent/retirement, successive updates, conditional
rollback and crash checkpoints, storage maintenance, generated recovery controls,
and GUI/launcher handoff in the [activation tests](../tests/test_source_update_activation.py),
[storage tests](../tests/test_source_update_activation_storage.py),
[recovery-coherence tests](../tests/test_source_update_recovery_coherence.py) and
[UI tests](../tests/test_source_update_activation_ui.py). These source references
are not a claim that a full current suite, a live source/data cross-volume update,
an installed-release upgrade or final hosted CI has passed.

The historical packaged-installer review passed 27 confined backup-retention
controls. Its durable crash-recovery and restart-health acceptance remains
separate from source reconciliation. See the retained
[recovery review](../analysis/live-debug-2026-10-22/weakness-review.md).
Protected installation continues to require independently pinned signed-release
authorization and its existing service/baseline checks. HTTPS, a Git SHA, a clean
merge and an AI recommendation do not replace that authority.

Source merging preserves file content rather than replaying Git history or
executable permission modes. Leaving HEAD/index unchanged can therefore leave
source-update changes visible in the working tree. The filesystem checks do not
provide an atomic boundary against a concurrently malicious administrator or
compromised kernel.

Protocol references: [GitHub branch metadata](https://docs.github.com/en/rest/branches/branches#get-a-branch)
and [published stable release metadata](https://docs.github.com/en/rest/releases/releases#get-the-latest-release).

Historical focused follow-ups passed 73 test-only cases and 83 YARA cache cases, followed
by a fresh 29-phase module selfcheck. The historical failed full regression remains
retained; its five failing nodes passed R7, which failed a separate GUI launch
assertion. Later R10 passed7,554/0/49 for its frozen snapshot. These passes grant no
update activation or packaged-recovery authority.

## Maintainer publication staging errors

The reviewed Windows publication runtime now pins Git for Windows
`2.56.0.windows.4` and its UCRT layout: 314 exact files, eight directories and
193,787,749 bytes. The compiled profile digest and aggregate tree authority
remain independent of the JSON document. Runtime discovery does not authorize
an installed binary or a different Git version. A later machine Git upgrade
can therefore hold publication until another reviewed profile update.

The November 1, 2026 review authenticated the official
[Git-2.56.0.4-64-bit.tar.bz2 release asset](https://github.com/git-for-windows/git/releases/download/v2.56.0.windows.4/Git-2.56.0.4-64-bit.tar.bz2):
118,642,037 bytes with SHA-256
`0dae059764ba7c447c9604eb6cb0f4afaf2d90b003ecf1c8cf2dbe5a13e4442c`.
GitHub reported the annotated release tag
`e878704e2f40adc59f4b0d4e15424511456163db` as verified with reason `valid`,
pointing to full build commit
[`581291682ad5a238c08c93d1f5bd4518382a3230`](https://github.com/git-for-windows/git/commit/581291682ad5a238c08c93d1f5bd4518382a3230).

The reviewed literal closure contains 308 same-name official archive records,
four individually reviewed preexisting alias paths and two unchanged prior
pins. The four explicit byte mappings are `cmd/git-lfs.exe` from archive
`cmd/git.exe`, and `ucrt64/bin/git-receive-pack.exe`,
`ucrt64/bin/git-upload-archive.exe` and `ucrt64/bin/git-upload-pack.exe` from
archive `ucrt64/bin/git.exe`. Each alias relationship was checked against the
previous reviewed profile. The two inherited records, `cmd/aslr-manager.ps1`
and `ucrt64/bin/wintoast.exe`, retain their exact prior reviewed sizes and
SHA-256 values. Installed files matched all 314 proposed records; those
observations supplied no new byte authority. Twelve archive-only DLL paths
remain outside this literal closure; any unprofiled source-tree addition still
holds publication.

The selected official archive payloads `cmd/git.exe` and
`ucrt64/bin/git.exe` each returned Windows Authenticode status `Valid` for
Johannes Schindelin, with exact hashes unchanged before and after verification.
The November 1 evidence covers archive payloads, explicit literal mappings and
inherited pins; it makes no new installer-layout attestation. The published
profile contains only literal paths and hashes. It adds no runtime rename rule,
alternate toolchain, downgrade or installed-only trust fallback.
Source/staged handle sealing, credential isolation, canonical origin,
fast-forward-only publication, clean-worktree and public README asset proofs
retain their existing checks.

Historical review, October 25, 2026: the previous `2.56.0.windows.3` UCRT pin
covered 314 exact files, eight directories and 193,726,694 bytes. That review
checked official release archive bytes and selected payloads from the validly
signed official installer. Its four preexisting packaging aliases were
individually derived from exact official Git executable bytes and checked
against the preceding reviewed alias relationships. This historical installer
evidence applies to that earlier pin.

The guarded publisher may report `private publication runtime copy failed` with
a numeric `errno` and/or `winerror`. These bounded codes distinguish OS failures
without exposing private filenames or raw error text. For example, confirmed
`errno=28` indicates ENOSPC; retain the exact private cause and check available
space before retrying. The code does not relax runtime custody, redirect staging,
remove user files, approve installation or automatically repair disk space.
