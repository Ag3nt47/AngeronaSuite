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

Dashboard **STOP** and tray **Quit** open the same controls. Select **Lock
STOP**, enter a unique passphrase of 8 to 128 characters twice and choose
**Set lock**. The padlock on **Unlock** closes. Enter the passphrase,
check the confirmation and choose **Unlock** to open it. Angerona continues
running. Stopping requires a separate confirmation. Reduced motion skips the
animation.

The session keeps a salted verifier in memory. Reopening the dialog preserves
the lock and retry delay. There is no passphrase reset in the dialog. A fresh
session starts unlocked. The operating system and authorized supervisor retain
their termination controls.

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
| `angerona_read` | `health`, `events`, `results`, `history` |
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
They contain health codes and counts, up to 32 recent verified event times,
severity levels and reported module codes, scan summaries, or up to 32 recent
pairing decisions. Raw messages, file paths, credentials and evidence are
excluded. The adapter has no shell, arbitrary file reader, Unlock, STOP,
privilege grant or independent remediation command. The session secret
authorizes requests to the prompt. It does not identify an individual AI.
