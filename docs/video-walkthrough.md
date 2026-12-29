# The promotional walkthrough, step by step

The [promotional video](media/promo/angerona-promo.mp4) ends with a simulated
breach. The video itself is an animation built from synthetic data. This page
says what the application does at each step, what each step needs, and where
the application differs from what is shown on screen.

Every step below is exercised by
[`tests/test_video_parity_end_to_end.py`](../tests/test_video_parity_end_to_end.py),
which publishes each alert from the real detector class onto one signed event
bus, in the video's order, and then drives the real case rule, breach review,
response queue and Adversary Combat. The inputs are supplied values, the
firewall is a fake and the only processes signalled are disposable children of
the test. That test ran on Linux. **Nothing on this page has been run on
Windows**, where the detectors and every host action actually operate.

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
  after the first connection. For the beacon to join the case, the previous
  lead must be less than 120 seconds old when it arrives.
- **Beacon address.** The video shows `203.0.113.44`, a documentation address.
  The detector deliberately ignores non-routable and documentation ranges.
- **Severity and wording.** The Office alert is Critical, not High. Process
  names are shown in lower case, paths are shown in full, and the case label is
  `CASE-0001`, not `DEMO-0001`.
- **Receipts.** Two processes consume two receipts, so the lockdown is
  `A-0003` and the quarantine `A-0004`.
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
