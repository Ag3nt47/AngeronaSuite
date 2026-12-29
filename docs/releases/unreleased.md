# Unreleased changes after 1.16.1

These changes are on the development branch and are not part of a published
version. The version number, changelog entry and readable manual are updated
when the maintainer cuts the release. Validation recorded here ran on Linux
with an offscreen Qt platform; nothing here was exercised on Windows or
against a live source activation.

## December 29 maintenance

- A failed worker start or status check no longer interrupts checks on sibling
  modules. A delayed startup cannot clear a shutdown request.
- Selecting Full during an alert wake queues the remaining selected modules.
  The independent engine also resumes scanners borrowed for periodic maintenance.
- Capability Center search moves focus to results. A single row change no
  longer rebuilds the table. Use **Review all needing attention** to clear
  filters and find interrupted coverage.
- USB monitoring distinguishes incomplete discovery from a confirmed removal.
  WLAN approval requires a fresh connected sample with security details.
- The [maintenance review](../../analysis/maintenance-review-2026-12-29.md)
  includes measurements, verification scope and outstanding issues.

## Scan review and operator controls

- Zero Breach separates Setup, Progress, Results and Toolkit. Results keep
  investigative leads, contextual records and missing checks distinct. Changing
  scan scope clears stale targets. iPhone evidence uses the single-path adapter.
- Scan Center offers opt-in automatic passive checks after verified local alerts.
  It reports partial file signature coverage and stops reading at the finding cap.
- The dashboard and tray share a session passphrase and animated Unlock control.
  Unlocking leaves the program running.
- The Windows source dashboard offers a local Consilium connection with a
  separate approval prompt for each permitted action and read request.
- Capability Center keeps global warnings visible. Coverage views share a
  single observation. Telemetry distinguishes new sequence progress from
  traffic. POSIX readiness verification now checks the inert marker at the
  expected temporary name during cleanup.

See the [operator guide](../operator-review.md) for setup, limitations and
synthetic examples.

## Walkthrough parity: detection, cases and approved response

The application now performs each step of the simulated breach in the
[promotional video](../media/promo/angerona-promo.mp4), in the same order. The
[step-by-step guide](../video-walkthrough.md) lists what each step needs and
where the application differs from the animation.

- Process Monitor names the command line of an Office-launched script host and
  tags the alert T1566.001 and T1059.001. It remains Critical.
- File Integrity Monitor reports new executables and scripts in the temp
  directory (Medium, T1105), bounded per sweep, and YARA Scanner inspects each
  reported file. The bundled `demo_loader_stub` rule matches only an inert
  marker; the exact demo payload gains a hash-bound quarantine contract.
- Persistence Sweep re-reads registry autorun keys every 5 seconds. Other
  surfaces keep their previous cadence. It still only reports.
- LSASS Credential-Access Guard reports memory-read handle requests to
  `lsass.exe` from Sysmon process-access events, as an alert-only observation,
  and states plainly when that coverage is unavailable.
- C2 Beacon Detector records the ports it counted and tags web-port cadence
  T1071.001. Its four-callback rule and address filtering are unchanged.
- The ATT&CK heatmap reads the technique tags detectors attach to alerts, and
  SentinelLens graphs show technique nodes.
- A multi-stage case rule opens one case from signed High or Critical leads
  across at least four modules and three stages. The dashboard turns red
  without the UGCAP mesh, runs no automatic action, and stays red across a
  restart until reviewed.
- The SOAR Queue shows `kill_process`, `isolate_host` and `quarantine_file`
  rows for a case. Each needs Approve and then Execute, and runs through
  Adversary Combat's existing transactions with journaled receipts. Source and
  Observe sessions end every approved row as HELD and change nothing.
- The after-action report keeps a timeline that is saved with the case, and
  Trace shows process lineage, file and network context from the case leads.

Not verified: none of this has run on Windows. On Linux the detectors were
driven with supplied rows and records, and host actions used a fake firewall,
temp files and disposable child processes.

## Automatic updates (opt-in)

- Two settings, both off by default: check GitHub every 30 minutes and prepare a
  newer source revision in the background; and install a prepared update and
  restart automatically at a safe moment. **Update Now** applies a prepared
  update on request. See [GitHub update checks](../github-updates.md#automatic-updates-optional-off-by-default).
- Automation only sequences the existing reviewed phases. Conflicts, dependency
  changes, a held review, the storage limit, or a launch without the verified
  external controller stop it and ask the operator.
- Fixed: an approved **Apply and restart Angerona** returned its approval before
  STOP had started, because STOP authorization is prepared on a worker since
  1.16.1. Angerona stopped without applying the update. The approval is now
  kept while STOP is being prepared and returned if preparation fails.

## Netrunner message card

- The selected notification is shown as a message card. A newly selected
  message is revealed by a line that extends under the heading, a box that
  opens downward from it, and text written out in at most eighteen steps.
- The card folds to its heading to give the list the room. A folded card opens
  while the pointer rests on it and closes after it leaves; a click on the
  heading pins it open.
- The reveal clips painting only. The details box holds the complete text at
  its final size from the first frame, so nothing reflows and assistive
  technology reads the same content throughout. Reduced motion, the motion
  preference, Chill mode and a hidden window skip to the final state.

## Compact header with tree menus

- The fourteen destination icons are grouped behind three labelled menus:
  **Views**, **Defense** and **System**. Resting the pointer on one opens a
  connected tree with each destination's name, a one-line explanation and any
  pending badge. A click or the keyboard pins it; Escape closes it.
- The **Updates** menu becomes a branch of **System** and its menu-bar row is
  removed. Notifications and STOP stay in the row.
- Rows activate the original controls, so locks, confirmations and existing
  behaviour are unchanged. A folded destination that needs review is counted
  on its menu.
- **Settings → General → Compact header** (on by default) restores the full
  icon row and the Updates menu.

## Responsiveness and idle cost

Measured on Linux with an offscreen Qt platform and the synthetic dashboard
(14 to 16 modules). Windows, where about 80 modules load, was not measured.

- Live Alerts no longer re-sorts the table about sixteen times per refresh when
  most rows are retained: with 120 rows and 3 new ones, GUI-thread time per
  refresh fell from about 114 ms to 10 ms. Final rows are identical.
- Module assurance and platform availability are reused while their inputs are
  unchanged instead of being recomputed for every module on every refresh. An
  idle dashboard tick fell from about 4.8 ms to 2.9 ms in that harness.
- The heartbeat wave holds still in Chill and while minimized, and the strip
  repaints only when a lane changes: 20 paints per second to none in Chill. A
  lane that goes stale turns red at the next half-second poll, not within 50 ms.
  The watchdog signature marker is restyled only when its evidence changes.
- The Red Team coaching drain runs only while a drill has coaching queued,
  instead of waking the dashboard four times a second for the whole session.
- The 30 Hz FPS paint heartbeat pauses while every Angerona window is behind
  another application, as it already did in Chill and while minimized. Host
  pressure observations continue; the footer shows "FPS paused".
- Repeating GUI timers in Chill: about 9 wakeups per second before, about 5
  after. The remaining ones are the breach and heartbeat polls and the UI
  watchdog beat.

### Dashboard pacing and monitoring follow-up

The footer now displays the exact adaptive pace and explains the strongest
pressure signal in its tooltip. The percentage describes requested routine
work cadence. GPU utilization, scan completion and coverage are separate.

- After a severe slowdown the previous controller stayed at 12.5% whenever
  mild pressure continued. It now recovers one level every eight seconds
  toward the current load. Moderate UI lag alone targets 50%. High CPU, low
  available RAM, sustained severe lag and missing visible heartbeats still
  trigger stronger backoff. Priority scans and Chill keep their own policies.
- At half pace, small batches share a pause based on elapsed work. This
  avoids charging the same minimum delay for every short batch. Each
  checkpoint still checks cancellation, and waits remain bounded at 50 ms.
- The EKG draws one waveform per frame across live lanes. The footer skips
  layout when only the tooltip changes. Live Alerts now discards partially
  rendered rows on errors and scans for obsolete rows once per update turn.
  The nonempty 24-hour count is refreshed even when no events arrive.
- Network Monitor now notices connections that finish opening after startup.
  It retains bounded state across incomplete polls and avoids enriching
  repeat connections that need only a count. Socket consumers reject process
  identities created after collection. Beacon Detector and Counter-Agentic
  recheck process identity after metadata reads.
- On non-Windows systems the watchdog skips the Windows Firewall worker,
  avoiding up to a minute of unsuccessful cleanup attempts on exit.
  Narrow SpywareGuard windows now fit the stacked news controls.

Run `python tools/benchmark_dashboard_monitoring.py` with the app dependencies
to reproduce the synthetic checks. For a comparison, run the same script in
both source trees on the same machine. These are seven-trial medians on
Linux with offscreen Qt 6.9.3. Baseline revision was `93462b6`.

| Workload | Baseline | Updated |
| --- | ---: | ---: |
| Five live heartbeat lanes, UI thread CPU per frame | 497 µs | 211 µs |
| Read recent events and retained serious alerts, thread CPU | 74 µs | 9 µs |
| Process 32,768 synthetic records at half pace, including waits | 483 ms | 21 ms |

A separate virtual-clock trace injects five seconds of severe pressure
followed by 21 footer paints per second with CPU at 40% and RAM at 70%.
The previous controller still requested 12.5% pace at second 45. The new
controller reached 50% at second 21. These checks do not establish whole-app
speed, physical GPU performance or throughput on a Windows host.

## Descriptions and menus

Window and dialog opening animations are unchanged. Pop-up descriptions and
menus now open the way Consilium's do.

- Hover descriptions replace the native tooltip in every window of the main
  application: after the pointer rests for 350 ms a bubble opens as a line,
  then a box, then the text is written into space that is already reserved. A
  click, a key, the wheel or switching away puts it back. Rows, tabs, column
  headers and menu actions are described at the pointer. Keyboard focus on the
  notification bell describes it at once, without motion.
- Every popup menu (right-click menus, the tray menu, the orb menu and the
  Updates menu in the classic header) has the same panel styling and opens
  with the line, then the box.
- Tree menus and dropdown buttons share one behaviour. Resting on the trigger
  opens it for a quick look and it closes when the pointer leaves. A click
  pins it: a pinned menu stays open, whatever the pointer does and through a
  window resize or a switch to another application, until the trigger is
  clicked again, Escape is pressed, something else is clicked, or a row that
  goes somewhere is chosen. Resting on another trigger does not replace a
  pinned menu. Hover timing follows Consilium's menus: 140 ms to open, 320 ms
  to close.
- The Live Alerts **Columns** button and the Spyware Guard **scan scope** button
  now open such a tree instead of a native dropdown. Their choices toggle in
  place and the tree stays open; the button's old description is the caption
  at the top of the tree.
- Chill, reduced motion and the motion setting show descriptions and menus in
  their final state at once.

Cost: the application event filter that drives this adds about 0.9
microseconds to each widget event and 0.4 to each other event (measured on
Linux). Nothing is polled except while the pointer rests on a described row,
tab or menu action.

Not covered: the separate helper programs (upgrade console, Red Team window,
protection service console, sandbox editor, scanner status) keep native
tooltips, apart from the mini scanner, which already had its own descriptions
and now uses the same bubble in place of a cursor poll eight times a second.
Descriptions are for a quick look only; only menus pin.
