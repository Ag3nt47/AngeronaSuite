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
