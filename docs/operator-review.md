# Reviewing protection and scan results

These controls are available on the development branch. The examples use
synthetic events and test reports. A finding is a lead to investigate. A
completed check establishes only what the named reader examined.

## What is running

Use **Capability Center → Needs attention** to see modules that require review.
The overall count remains visible while you search. Check whether a module is
off, held by policy, inactive, late or failing before relying on its output.
Telemetry health counts sequence progress separately from traffic. Repeated
records can arrive while a source stops advancing. The coverage map and console
use a single readiness observation for rows and totals. An unavailable
observation withdraws live credit.

The source inventory includes 86 built-in modules. Platform requirements,
optional components, permissions and workload policy determine which ones can
actually run. The curated ATT&CK map describes selected capabilities. It cannot
certify coverage of every attack. Check the [security flow](security-flow.md)
and the local health and coverage views together. The Windows source console
runs unelevated in Observe mode. Installed Protect requires a verified signed
package. Linux and macOS have different collector sets.

## Zero Breach

1. Open **GitHub Tools → Curated scanners** or the toolkit in SpywareGuard.
   Check **Toolkit** for engine availability. An absent engine, missing
   permission, storage hold or failed integrity check requires local review.
   Run as an ordinary user. Keep the reviewed engine pin and its checks enabled.
2. In **Setup**, select the scope. Use **Entire PC** for supported full desktop
   checks. Leave Quick and Preview off for a full run. A preview does no
   scanning. Select exactly one supported evidence path for an iPhone backup.
   Changing back to desktop scope excludes the prior evidence paths.
3. Choose **Run Zero-Breach** for toolkit checks or **Spyware Scan** for the
   selected scanners. Follow **Progress**. A time limit, missing reader or
   canceled worker can leave work incomplete.
4. Open **Results**. Start with **Hits** for investigative leads, then
   **Context** for references and withdrawn entries. **Checks** lists known
   coverage gaps. **Details** contains the retained report information. If a
   match is present with incomplete coverage, review the match and the gaps.
   An empty Hits view alone cannot establish that a device is clean.

The following screenshots show the same synthetic report with one finding,
two contextual references and a skipped check.

![Synthetic Zero Breach finding](../assets/screenshots/zero-breach-results-demo.png)

![Coverage details for the same synthetic check](../assets/screenshots/zero-breach-checks-demo.png)

## Automatic checks after an alert

In **Scan Center**, turn on **Auto-scan on verified alerts**. The setting is
off by default. Fresh local High or Critical active alerts from running
built-in detectors can start passive checks of listening ports and network
settings. The scanner ignores old, remote, practice and unverified records.
It samples up to eight priority events per three-second poll, accepts events
up to 30 seconds old and starts at most one review every five minutes. An
alert during manual work or cooldown does not create a backlog.

For file checks, choose a local file or folder and tick **Include selected
path this session**. Changing the path or disabling automatic checks clears
this choice. The file check examines at most 64 files, 4 MiB per file and
16 MiB overall. Each component gets a cooperative three-second budget.
Partial reads or limits remain visible in the report.

Use **View latest auto-scan** for the most recent report in this session.
Turning the setting off cancels background work. Manual scans take priority.
No automatic action starts Defender, probes remote systems, removes files or
uses a path supplied by an alert. Signature checks can be incomplete if the
provider is unavailable, file reads fail or a budget is reached. A file
count alone does not mean that every file received a full signature check.

## Lock the STOP controls

Dashboard **STOP**, tray **Quit** and **Safe STOP** open the same question.
Check the confirmation box, choose **Unlock** and then press **Stop Angerona**.
Unlocking alone keeps protection running. Cancel, close or reopen the question
to clear the confirmation. The detached console uses the same sequence with
**Stop protection** as the final action. Closing the console leaves its engine running.

For added protection on the dashboard and tray, select **Set passphrase…**.
Enter a unique passphrase of 8 to 128 characters twice and select **Set lock**.
To stop later, enter that passphrase, check the unlock confirmation and select
**Unlock**. Check the fresh stop box and press **Stop Angerona**.

Angerona keeps a salted verifier in memory during this session. Reopening the
dialog preserves the passphrase lock and retry delay. There is no passphrase
reset in the dialog. A new session starts with the confirmation steps and no
passphrase. These steps guard against accidental shutdown. They cannot tell a
physical click from authorized desktop automation. The OS and authenticated
supervisor retain their termination controls.

## Pair Consilium

Pairing is optional. Use the ordinary Windows **source** console in a Windows
administrator account with UAC enabled. The console checks for the account's
filtered token. An administrator must approve each operation in an Angerona
dialog. This is an in-app prompt. It never requests elevation or supplies an
administrator token to either application.

1. In **Scan Center → Consilium · Pair council**, select **Start pairing**.
   The settings block contains a short-lived pairing secret. Keep it out of
   chats, issue reports, screenshots and source control.
2. In Consilium, open **Settings → Tools and terminal → MCP servers**.
   Merge the generated `angerona` entry into the existing `mcpServers` object
   in the servers file, preserving other entries. Refresh, review the absolute
   Python and adapter paths and switch on this server. For server setup and
   provider support see [Consilium's MCP guide](https://github.com/Ag3nt47/consilium-ai/blob/main/docs/MCP.md).
3. Ask a chat-API council to read Angerona health. Review the requested tool
   in Consilium. Angerona shows a second prompt for this one operation.
   **No** is the default and the request expires after 18 seconds. A denial
   or timeout pauses new requests for ten seconds. An approved scan returns
   its start status. Request results separately when the scan has finished.
4. **Disconnect** revokes the session. Closing the pairing window hides its
   settings while leaving the connection available. To regenerate the block,
   disconnect and start again. The pairing expires after 30 minutes and is
   revoked on STOP lock, workspace lock or shutdown. Remove the saved entry
   from Consilium when finished. A changed entry needs re-enabling.

| MCP tool | Operations |
| --- | --- |
| `angerona_read` | `health`, `events`, `analysis`, `results`, `history` |
| `angerona_request` | `local_network`, `local_listeners`, `zero_breach`, `self_test` |
| `angerona_scan` | `selected_folder`, `enable_auto_scan` |
| `angerona_review` | `open_scans`, `open_alerts`, `open_incidents`, `open_coverage` |
| `angerona_manage` | `open_rules`, `open_spyware_guard`, `open_operations`, `open_settings` |

Every tool takes one argument named `operation`. The desktop operator selects
the local scan path. Zero Breach uses the full desktop scope, saved resource
limits and the existing preparation and storage gates. Opening a workspace
leaves edits, confirmations and response decisions with the operator.

The adapter uses stdio and a user-scoped local connection. It accepts only
the operations above. Approved responses can reach a council's cloud model.
They can contain health codes and counts, event summaries, aggregate analysis,
scan summaries or up to 32 recent pairing decisions. Raw messages, file paths,
credentials and original evidence are excluded. The adapter has no shell,
arbitrary file reader, Unlock, STOP, privilege grant or independent remediation
command. The session secret authorizes requests to the prompt. It does not
identify an individual AI.

### Read event summaries with Consilium

Ask for `angerona_read` with `operation` set to `analysis` for a short advisory
review. It needs its own approval each time. The desktop classifies eligible
events from the last ten minutes within the newest 32 general bus entries.
It sends a verdict first, then counts by severity and disposition, plus
coverage. No event rows, times or module codes are sent by this operation.
It invokes no model and changes no settings.

| Verdict | What to review locally |
| --- | --- |
| `review_active_signals` | Inspect the active labels in Live Alerts. Some signals may already be resolved or acknowledged. |
| `review_exposure` | Inspect passive exposures, including posture findings. |
| `review_health` | Check the affected collectors and their coverage. |
| `insufficient_evidence` | The sample is empty, incomplete or cannot support a conclusion. Check the gaps. |
| `no_active_label_in_sample` | The sampled events carry only informational, observation or practice labels. |

The first applicable verdict wins. Review all counts and gaps even when an
active label appears. A verdict describes this sample only. It cannot clear
an alert, establish host safety or authorize a response. Ask separately for
`events` to share verified event times, severities and reported built-in
codes. A code is a dashboard label. The bridge makes no producer identity
claim. Unknown codes appear as `null`.

Both reads require bus integrity and check each well-formed event with the
current bus verifier. The `coverage` object counts examined and eligible
verified rows, invalid records, failed checks and excluded remote or
unattributed observations. A failed mesh check can count as unverified.
`outside_window` counts earlier publications on this bus, including retained
entries outside the sample.
It is `null` when the count is unavailable or changes during the read.
This count does not measure recorder loss. Neither read searches earlier
sessions, the priority lane or stored history.

Analysis separately counts verified events outside the ten-minute interval,
including future times, and unclassified events. Entries carrying observed
file identity stay unclassified to avoid resolving artifact paths during
review. Only classified events contribute to the two count tables.
`incomplete` flags an empty sample, gaps, unknown history or missing
classifications.
