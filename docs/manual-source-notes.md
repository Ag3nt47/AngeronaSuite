**1.17.8 homelab update · December 31, 2026**

Use **Modules → Review** on the dashboard to limit the visible rows to
issues. Select **Show all** to return. Click the **Modules** heading to
open the Capability Center, choose **Review all needing attention** and
select a worker. Its explanation includes a suggested next step.

A recovering worker may be waiting for the old instance to exit. Check
for a retirement alert after two minutes. Repeated restart requests can
make diagnosis harder. STOP and the normal module controls still apply.

The [release notes](releases/v1.17.8.md) cover recovery and evidence
search. The [test guide](../analysis/validation-1.17.8/README.md) explains
the optional worker continuity check for long runs.

**1.17.7 homelab update · December 31, 2026**

Check **Angerona pace** at the bottom of the dashboard when a routine
scan slows down. CPU, RAM and UI labels show what prompted the slowdown.
**Recovering** means fresh readings support a gradual return to normal.
A dash means feedback is unavailable. **Pace view paused** refers to the
display. A priority scan and Chill have independent scheduling rules.

For a long stability test, choose one uninterrupted run and a private
report path. The [stability guide](../analysis/validation-1.17.7/README.md)
explains the sampling schedules, hourly checkpoints and budget checks.
The [source notes](releases/v1.17.7.md) explain the dashboard indicators.

**1.17.6 homelab update · December 30, 2026**

To check completed transfers against your network policy, open **Flow
Dashboard → Parity & Interop → Network evidence import → Review encrypted
transfers…**.

1. Choose **Zeek JSON logs**. Select a separate `angerona.transfer-policy.v1`
   policy file, then `conn.log` and `ssl.log` from the same capture. Each
   log needs one JSON object per line. For an existing file of time-ordered
   flows, choose **Normalized completed flows (JSONL)** instead.
2. Select **Review**. For each flagged line in `conn.log` or the normalized
   flow file, check the destination, port and sender’s five-minute byte
   budget. The dashboard shows up to 20 flagged lines. To list them all
   for a Zeek capture, run
   `python tools/review_encrypted_transfers.py policy.json conn.log --zeek-tls ssl.log`
   from the repository root.
3. Check how many flows qualified. **Unmeasured** means none did.
   **Within policy** applies only to the reviewed flows. A connection
   without a matching TLS record remains outside the verdict.

For Zeek logs, the dashboard can also match connections to recent signed
local Sysmon observations when available. A match adds context about the
connection. It cannot identify the contents of a transfer or establish
intent. The dashboard saves a local audit summary. The review leaves the
files unchanged, captures no traffic, decrypts no payloads and takes no
containment action.

Separately, [SpywareGuard](spyware-guard.md#encrypted-transfers) can flag
a rise in encrypted outbound bytes after a collector reports unauthorized
access by the same process. The new check compares the rate before access
with complete intervals after it. Missing counter or encryption evidence
breaks the sequence. Check for gaps before interpreting a quiet period.
See the [1.17.6 validation notes](../analysis/validation-1.17.6/README.md).

**1.17.5 homelab update · December 30, 2026**

To exit from dashboard **STOP** or tray **Quit**, check the confirmation
box, select **Unlock**, then select **Stop Angerona**. Cancel or reopen
the prompt and you’ll need to confirm again. If you used **Set passphrase…**,
enter the session passphrase and confirm **Unlock** first. Then check the
STOP box and select **Stop Angerona**.

In the detached engine console, check the box, select **Unlock**, then
select **Stop protection**. Closing the console alone keeps the engine
running. These controls guard against accidental clicks. Operating-system
and supervisor controls remain separate.

If routine inventories slow down, check host CPU and available memory.
Angerona can space out background checks under load. This pacing leaves
response actions and security wake-ups unchanged.

For a SpywareGuard encrypted transfer alert, compare the sending process
and transfer time with scheduled backups or sync jobs. SpywareGuard checks
for bursts after six intervals of process counters. A run of smaller
transfers also requires recent evidence of unauthorized sensitive access
or repeated unauthorized reads by the same process. Volume alone cannot tell you whether the transfer was authorized.

To check a local policy offline, run
`python tools/review_encrypted_transfers.py policy.json flows.jsonl` from
the repository root. Supply your own policy and time-ordered records of
completed flows. Use the bytes sent in each flow, without accumulating
totals across flows. Review flagged line numbers in the private capture.
An `unmeasured` result means no eligible rows were reviewed.

In the Red Team report, check **Native analytics** for a File Integrity
Monitor verdict on the enrolled file. A simulation signature can match
without a new file change. Check containment separately. The
[1.17.5 evidence notes](../analysis/validation-1.17.5/README.md) describe
the isolated file checks and independent blind detector replays.

**1.17.4 homelab update · December 30, 2026**

For a SentinelLens document alert, check which application started the
script host and whether the user expected it. For a cleartext advertising
ID alert, check the destination and the sending process. Keep the identifier
itself out of shared reports.

In the Red Team after-action report, open **Diagnostics / Explain failures**.
Check whether the sensor saw the step, whether Angerona verified a detection
and whether it confirmed containment. A marker can appear in the event
stream without earning either credit. The [1.17.4 replay notes](releases/v1.17.4.md)
explain which results an independent reviewer can reproduce offline and
which still require a live run.

**1.17.3 homelab update · December 29, 2026**

Click the glass badge at the top left to check for updates. The version
inside it belongs to the running app. **New Update** opens a review.
**Downloading** and **Verifying** describe preparation. **Waiting** means
Angerona needs a safe time to continue. Click **Review needed** or
**Unavailable** to inspect the reason. After a restart, read the badge
again to confirm which version opened.

To opt in, open **Settings → General → Updates**. Select the 30-minute
check and download option and save. On a Windows source checkout started
with `start-angerona.bat` and a verified update controller, the separate
automatic install option lets Angerona restart when work is idle.
Both defaults are off. macOS and Linux require manual application.

The old updater can reject the repository's video. Follow the
[one-time upgrade from 1.17.2](github-updates.md#moving-from-1172) and
see the [status guide](releases/v1.17.3.md) for the other badge states.

**1.17.2 homelab update · December 29, 2026**

Check **Flow → Respond** or a status report for network isolation.
Source Observe cannot isolate a host. Even in an installed build, a
receipt for managed rules cannot prove that the host blocks all traffic.
Check the receipt and its scope in **Action history**.

Hover over the **Capability Center** summary for slow EventBus subscribers.
The p95 and p99 values summarize up to 256 recent callback times per
subscription, including failures. Check the sample count in small windows.
Status reports also include these timings.

When a module stalls, its replacement waits for it to finish. STOP cancels
that queued restart. The original operation may still need time to exit.

The [Blood droplet](releases/v1.17.2.md) moved to **Settings → General**.
You can also search Settings for **Blood**. Hover over the droplet for
details or read the status beside it. Click the droplet and select
**Use experimental Blood** to change how Flow counts events.

An outlined droplet means Python is active. A filled red droplet means
the Blood WebAssembly module is counting. An amber warning means Python
has taken over. Hover for the reason. Clear the check mark to return to
Python. The change applies immediately and survives closing Settings.
Angerona starts each new session on Python.

**1.17.1 homelab update · December 29, 2026**

On macOS, enable **In-Memory Flight Cache**, **AI Model Integrity Guard**
or **Scheduled AI Security Briefing** individually in the module list.
Check the module's health for missing events, missing model approval or
an incomplete reporting window. These Observe features have no response
authority. See [macOS usage and the native Blood trial](releases/v1.17.1.md).
The dashboard uses Python unless you opt in to the portable Blood counter.

**1.17.0 homelab update · December 29, 2026**

Open **Flow** to compare a one-second burst with the ten-second average.
Both rates count EventBus publications even after older events leave the
recent history. A recorder rejection means the recorder refused a delivery.
Other subscribers may still have received it.

See the [original Flow comparison results](releases/v1.17.0.md).

**1.16.4 homelab update · December 29, 2026**

[Ollama startup](releases/v1.16.4.md) now checks registered installation
directories without a deprecation warning on Python 3.13. Existing local
model choices, installation approval and startup controls are unchanged.

**1.16.3 homelab update · December 29, 2026**

The [interactive tour](video-walkthrough.md) keeps its controls visible
as the window changes size. Choose **Back** to revisit a step or press
**Escape** to leave. A stopped or incomplete folder scan now has the same
status in Scan Center, the exported result and the linked case. After a
restart, wait for the signed journal before relying on a lockdown status.
Check File Integrity Monitor and YARA for gaps in temporary file coverage.

**1.16.2 homelab update · December 29, 2026**

For the [video walkthrough](video-walkthrough.md), click **Breached**.
Use **Timeline** or **Trace** to inspect the evidence. **SOAR Queue** and
**Review file** select the case response rows. Review **Startup entries**
manually. Select **Re-scan**, choose a local folder and start the scan.
Confirm the status and finding count on the timeline. Check any incomplete
coverage before reviewing the case. Lifting lockdown is a separate action.
Reopen the record in **Defense → Forensics → After-action reports**.

Open **Capability Center → Review all needing attention** to check for
unavailable, offline or degraded workers. Pressing Enter in search focuses
a result. It cannot turn on all modules. If you choose Full during an alert
wake, selected AI workers resume after the scanner wake retires.

USB inventory gaps preserve approval requirements. Wi-Fi approval requires
a fresh observation from a connected interface. The model integrity reader
rejects metadata deeper than 128 nested containers. For the rest of the
changes see the [1.16.2 source notes](releases/v1.16.2.md).

**1.16.1 source-session controls**

The ordinary Windows desktop source app has separate source-session STOP
coordination. Dashboard STOP and tray Quit share modeless confirmation controls.
The original 1.16.1 session lock was optional. See the
[1.17.5 update](releases/v1.17.5.md) for the current confirmation steps.
This lock grants no installed-service authority.
The same user, an administrator or the kernel can still end the process.

See the [operator guide](operator-review.md) for Zero Breach results, optional
automatic reviews, the animated Unlock control and local Consilium approval.

An accepted source STOP inhibits its captured family's automatic recovery.
Shutdown targets exact Angerona-owned process generations and retained workers;
unrelated Python applications and shared AI servers remain running. Releasing a
configured model's residency on a shared server also affects that model's
residency for other applications. Downloaded models, preferences, alerts and
authenticated evidence are preserved. Unknown cleanup remains incomplete;
closing a window or returning from a cleanup callback is not exit proof.

The pre-bridge targeted cohort passed **682 tests with 2 skips**. The canonical
launcher bridge correction, fresh checks after it, live-family STOP acceptance,
and exact-commit GitHub publication remain pending. Earlier private native-token
checks do not prove complete live-family shutdown or signed installed Protect.
Read the [1.16.1 companion](releases/v1.16.1.md) for revision-bound workflow,
validation and remaining limits. These source notes are maintained separately
from the preserved **1.15.0 / 9 November Word/PDF edition**.

Previous **1.16.0 source follow-up**: System Pulse identifies the active connection type and makes a bounded speed estimate after startup and hourly. It reports download/upload Mbps and utilization relative to measured capacity; these are not protection percentages. An opt-in daily check follows eight fixed canonical GitHub-tool repositories. Zero Breach v3.0.2 can be prepared and metadata-tested only while its stable release exactly matches Angerona's reviewed pin. New inert-data revisions request review, and external server products are reported rather than silently replaced. See the [1.16.0 source companion](releases/v1.16.0.md) for traffic, privacy, validation and platform scope.

Earlier **1.15.1 source follow-up**:

- File Integrity Monitor receipt issuance and historical Red Team verification now use the same current per-root coverage schema, root lists, digests and aggregate counters. This corrects a mismatch that discarded genuine complete scan evidence. Incomplete, budget-exhausted or inconsistent coverage remains ineligible; exact object, lease, generation and signature checks still apply. A test marker alone earns no detection credit.
- Mobile bridge health preserves a failed send/receive receipt at **40**, while displaying any separate authorization or lockout hold. An authorization-only or lockout hold remains **60**; a receipt-authority fault takes priority at **0**. These are module health scores, not protection percentages. The change does not authorize mobile commands or claim recipient delivery.
- **Settings > Watchdog** now has its own contextual Info and matching source-sandbox metadata. Unsigned monitoring remains off by default, shares Core's child-job lifetime and cannot recover Core independently. Signing and protected enrollment remain separate requirements; selecting a candidate inspects it as data. Opening isolated source copies grants no installation or response authority.
- **Coverage warnings stay visible without implying an attacker.** Only exact typed FIM or network incomplete-telemetry records qualify for this health classification. High severity and original evidence remain. Genuine file/network findings retain their threat handling, and filenames containing lifecycle phrases cannot hide real file changes. Unknown or malformed records remain conservative; classification grants no response authority.
- **A held STOP is described accurately.** The notice explains that authorization was not established, Angerona has not exited and the notice cannot verify protection. It no longer assumes a declined UAC prompt. Protected control admission and cleanup behavior are unchanged.

These are focused source and fixture corrections. An earlier Python 3.13 hosted run passed 17,721 tests with 54 skips; the Python 3.12 lane was interrupted at its 60-minute job limit and remains incomplete. The matrix's finite job budget becomes 75 minutes without omitting tests. Fresh exact-commit validation remains separate acceptance work; this note does not claim that all GitHub checks are green or that the running application has accepted this follow-up. See the [1.15.1 release companion](releases/v1.15.1.md#hosted-check-reconciliation) for revision-bound results and remaining scope. The exported **1.15.0 Word/PDF body below remains unchanged**.
