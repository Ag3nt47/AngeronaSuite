# Unreleased changes after 1.16.1

These changes are on the development branch and are not part of a published
version. The version number, changelog entry and readable manual are updated
when the maintainer cuts the release. Validation recorded here ran on Linux
with an offscreen Qt platform; nothing here was exercised on Windows or
against a live source activation.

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

Not changed, and the largest remaining costs seen: the FPS heartbeat while
Angerona is in the foreground in Full mode, the heartbeat wave in Full mode,
alert-table column fitting under a live feed, and per-module table and chip
work at Windows module counts.
