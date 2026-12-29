# Follow the Angerona feature tour on your desktop

The [3:35 tour on YouTube](https://youtu.be/STuzIoArZh4) and the
[local video](media/promo/angerona-promo.mp4) show a simulated incident.
To follow the first half with your own settings, open **Help → Take the
interactive tour**. The menu names below use the compact header.

| Video | Where to go | What to check |
| --- | --- | --- |
| 0:17 · Dashboard | Assessment, modules and Capability Center | The video counts 86 built-in modules. Check which are running and which report missing prerequisites. |
| 0:43 · Scans | Scan Center, **Defense → SpywareGuard** and **Defense → GitHub Tools** | Choose a scope. Inspect the YARA and SpywareGuard results, Mini Scanner and the optional Zero Breach setup. Keep partial checks visible. |
| 0:53 · Investigation | **Views → World View → SentinelLens**, ATT&CK Map and Suite Map | Inspect related evidence, technique tags and the modules contributing to each view. |
| 1:05 · Validation | Red Team, **Defense → Rules & Playbooks**, **Adaptation → Adapt → Guided Auto Adapt** | Review the inert drill settings, rule tests and proposed changes. Opening these tools starts no drill. |
| 1:21 · Health | Component heartbeats, Black Box on Windows and optional ARIA | Check stale components and recording availability. AI suggestions cannot approve an action. |
| 1:34 · Privacy | **System → Settings** | Check enabled integrations and the current session's authority. Cloud AI fallback starts off. |
| 1:44 · Incident | Live Alerts and the **Breached** indicator | The sequence below requires eligible signed alerts. Watching the video or opening a report cannot trigger it. |
| 3:13 · Follow-up | Guided Auto Adapt and Red Team | Preview proposed changes, retain rollback information and repeat the appropriate inert checks. |

## Working through an open case

1. **Detect · 2:23.** Click **Breached** or the compromised assessment card.
   Compare **Timeline** and **Trace**. **Investigate** shows the evidence
   and response state. **Technical JSON** opens the detailed preview.
2. **Stop · 2:33.** **SOAR Queue** selects this case's process row or, if
   absent, its isolation row. Check the targets, then use **Approve** and
   **Execute** for each intended action. The report's **Kill** and **Isolate**
   shortcuts ask for confirmation to approve and submit that row together.
   Check each receipt. A held, unknown or failed result needs attention.
3. **Remove · 2:48.** **Review file** selects the quarantine row without
   approving it. Compare its path and SHA-256. Check **Startup entries** for
   the reported key and value. Any removal is manual. Choose **Re-scan**,
   select a local folder in Scan Center, then click **Scan selected folder /
   drive**. Return to **Breached → Timeline** to check the outcome and finding
   count. Only that new scan contributes a summary. Scan Center and the
   timeline show the same outcome. A cancelled, partial or failed scan
   leaves a gap. A completed scan covers the selected scope only.
4. **Recover · 3:01.** Verify any pending receipts and use **Lift Lockdown**
   if appropriate. After a restart, wait for the signed journal to verify
   containment. Check the result before choosing **Mark reviewed / resolved**.
   Reviewing the case closes the alert and makes no claim about eradication.
   In **Defense → Forensics → After-action reports**, select a reviewed case
   to read its history or export its retained JSON. The case store holds up
   to 32 cases with up to 64 timeline entries each. Export before older records
   rotate out. Treat exports as sensitive.

## What the offline tests prove

The [end-to-end test](../tests/test_video_parity_end_to_end.py) publishes each
alert from the real detector class onto one signed event bus, in the video's
order, then drives the case rule, breach review, response queue and Adversary
Combat. Inputs are supplied values, the firewall is a fake and the only
processes signalled are disposable children of the test.
[Desktop tests](../tests/test_case_guide.py) follow the queue links and scan
a temporary folder. [Receipt tests](../tests/test_walkthrough_recovery_evidence.py)
cover partial results, undo and restart. These Linux runs cannot verify
installed Windows policy, Sysmon collection or the native firewall.

[Temporary file tests](../tests/test_walkthrough_temp_coverage.py) pass an inert
marker from File Integrity Monitor to YARA and exercise recovery from a missing
feed. Check module health for unreadable entries, expired reports and files
that disappeared before inspection. A later healthy cycle cannot tell you
what was in an earlier missing file.

## What happens, in order

| Video step | What the application does | What it needs |
| --- | --- | --- |
| A document launches a script | **Process Monitor** reports `Office app 'winword.exe' spawned 'powershell.exe -NoProfile'`, Critical, tagged T1566.001 and T1059.001. | Process Monitor running. |
| The script drops a payload | **File Integrity Monitor** reports `New executable in temp directory: <path>`, Medium, tagged T1105. This is context for the case, not one of its leads. | The file has an executable or script extension and lands in the temp directory of the account that runs Angerona, at most two folders deep. |
| A YARA rule matches it | **YARA Scanner** inspects each file that File Integrity Monitor reported and reports `YARA match: <rule> <path>`, High. | A bundled or imported rule that matches the file. |
| A new startup entry | **Persistence Sweep** re-reads the registry autorun keys every 5 seconds and reports `New persistence entry: …`, High, tagged T1547.001. It only reports; it does not remove the entry. | Windows. |
| The payload reaches for credentials | **LSASS Credential-Access Guard** reports a process that requested a memory-read handle to `lsass.exe`, Critical, tagged T1003.001. This is an alert-only observation: security software and debuggers also read LSASS, so it carries no response authority of its own. | Windows with Sysmon installed, a ProcessAccess (event 10) rule, and the Sysmon Event Bridge live. Without them the guard states that this coverage is unavailable. |
| It calls home | **C2 Beacon Detector** reports a regular cadence after four callbacks. It is High (`Possible C2 beacon`) only when threat intelligence also lists the address; otherwise it is a Medium observation and is not a lead. | Four callbacks, and the address listed by threat intelligence. |
| Five leads become one case | The **multi-stage case rule** opens one case and the dashboard turns red. The case is saved and stays red across a restart until a person marks it reviewed. | See the rule below. |
| Stop it | In the **SOAR Queue**, `kill_process` and `isolate_host` rows appear for the case. Each needs Approve and then Execute. Adversary Combat ends only the exact process generations the leads named and applies the managed firewall lockdown. Each action is journaled with a receipt (`A-0001`, …). | Installed Protect authority on Windows and a response policy that allows the action. |
| Remove it | The `quarantine_file` row moves the file only if its SHA-256 still equals the hash the detector observed. Undo restores it from the receipt. The case report lists the startup entry for manual removal. | As above. |
| Recover | **Lift Lockdown** removes only the rules Angerona created. **Mark reviewed / resolved** is a separate decision. The after-action report keeps the timeline, and the timeline is saved with the case. | The lockdown receipt. |

## The case rule

A case opens only when all of the following hold:

- at least 4 detector modules and 3 attack stages are represented;
- consecutive leads are no more than 120 seconds apart;
- every lead is a High or Critical alert, signed on the event bus by the
  registered built-in detector that produced it, and no more than 30 seconds
  old when it is admitted;
- active alerts from at least 3 different modules anchor the group. The LSASS
  handle-request observation may add its module and stage to such a group. It
  never anchors a case, and it names a process only when the guard proved the
  exact live process generation.

Alerts that merely arrive close together do not make a case. Opening a case
grants no response authority and runs no automatic action. Practice, simulated,
imported, remote and health records are never leads.

## Source and Observe sessions

A session started from source, and every macOS or Linux session, runs in
Observe mode. The alerts, the case and the red dashboard state all appear. Each
approved response row ends as **HELD** with the reason shown, and no process,
file or firewall rule is changed.

## Where the application differs from the video

- **Timing.** The video compresses the breach into under a minute. A 60 second
  beacon cannot be recognised before its fourth callback, about three minutes
  after the first connection. The original case may already be open. After
  the 120-second gap a fresh beacon corroborated by threat intelligence can
  appear as [later evidence](../tests/test_video_late_beacon_context.py)
  within 240 seconds of the LSASS observation. The process ID, creation time
  and executable name must all match. This adds context only. Earlier targets
  and permissions stay unchanged.
- **Beacon address.** The video shows `203.0.113.44`, a documentation address.
  The detector deliberately ignores non-routable and documentation ranges.
- **Severity and wording.** The Office alert is Critical, not High. Process
  names are shown in lower case, paths are shown in full, and the case label is
  `CASE-0001`, not `DEMO-0001`.
- **Receipts.** Each confirmed action has its own receipt. IDs depend on
  prior actions. If only one target succeeds, keep its receipt and review
  the rest individually. Verified quarantine undo appears on the timeline.
- **Startup entry.** It is pinpointed for manual removal. Angerona does not
  delete registry values.

## Reproducing the first stages safely

The bundled `demo_loader_stub` rule matches only an inert marker string. A
file whose entire content is the exact payload below is treated like the
standard EICAR test file: the match carries a quarantine contract bound to the
file's SHA-256. The marker mixed with any other bytes still matches, but gains
no quarantine authority.

```
ANGERONA-DEMO-LOADER-STUB-BENIGN-MARKER :: inert Angerona demo payload, not executable code
```

Write those bytes, with no other content, to `upd-svc.exe` in the temp
directory while Angerona is running. File Integrity Monitor reports the new
file and YARA Scanner reports the match. The file is plain text and cannot
run. Setting `ANGERONA_FIM_WATCH_ONLY` turns the temp watch off, and with it
YARA's inspection of temp files.

## What you will notice after this change

- Installers and updaters that unpack executables or scripts into the temp
  directory now raise Medium alerts, at most eight per sweep plus one summary,
  and those files are scanned by YARA.
- On a host without live Sysmon process-access events, the LSASS guard reports
  once at start that handle-request coverage is unavailable.
- The dashboard can turn red on a default installation when the case rule is
  met, and a `breach_cases.json` file appears in the data directory.
- The ATT&CK heatmap now registers the technique tags that detectors attach
  to their alerts, and SentinelLens graphs show technique nodes.
