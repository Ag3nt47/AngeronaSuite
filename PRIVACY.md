# Privacy and data handling

Angerona is local-first. Runtime databases, logs, diagnostics, settings, drill
artifacts, models, and encrypted credentials are excluded from Git and should
remain on the operator's machine.

## Local data

- Source installs store runtime state under the checkout's `runtime-data/`
  directory (the D: drive in the reference setup).
- Packaged releases prefer protected `D:\AngeronaData` on a fixed D: volume,
  fall back to protected `%PROGRAMDATA%\Angerona` when D: is unavailable, and
  keep packaged code read-only.
- Credentials are encrypted with Windows DPAPI for the current user. Angerona no
  longer loads credentials from the working directory.
- Offline speech audio is processed locally and is not retained by the voice
  connector. Microphone listening is off until the operator enables it.

## Network egress

The System Pulse card performs a bounded connection-speed estimate at dashboard
startup and once per hour while the dashboard is running. It downloads 2 MiB
and uploads 512 KiB of zero bytes over HTTPS to Cloudflare's public
`speed.cloudflare.com/__down` and `__up` test endpoints. No Angerona telemetry,
files, credentials, interface names, or host identifiers are placed in either
request; as with any Internet connection, the service can observe the public IP
address and request metadata. Set `ANGERONA_SPEED_TEST_DISABLED=1` before launch
to suppress these requests; live local interface counters remain available.

When **Check Angerona and maintained GitHub tools once a day** is enabled,
Angerona requests public branch metadata for its eight maintained tool
repositories and stable-release metadata for Zero Breach. GitHub receives the
ordinary public IP and HTTP request metadata; Angerona uploads no host evidence,
reports, credentials, imported rules, or local edits. A matching reviewed
Zero-Breach release can be downloaded, prepared and tested in a synthetic
profile. Data-only adapters record immutable commit review requests, and
external server/agent products are never silently installed or replaced.

When **automatic updates** is enabled (off by default), Angerona requests the
same public Angerona repository metadata every 30 minutes instead of once a day
while it is open, and downloads a newer canonical source revision from GitHub
into an isolated local candidate. Nothing about the host, its local edits or
its alerts is uploaded; GitHub observes the ordinary public IP and request
metadata, more often than with the daily check.

Cloud AI fallback, cloud text-to-speech, mailbox triage, Teams, channel push,
research lookups, SIEM forwarding, mobile integration, and Remote Bridge are
optional. Each is off until configured. SIEM defaults to verified TLS and
redacts common identifiers unless the operator explicitly chooses raw forwarding.

**ARIA cloud fallback** is off by default. If enabled and local AI is unavailable,
ARIA can send your configured provider a redacted question (up to 1,200
characters), posture label and score. If ARIA finds a match in the bundled
Defense Memory, it may also send one redacted excerpt (up to 1,200 characters
including the source and heading). ARIA keeps operator runbooks, raw alerts and
conversation history out of the cloud prompt. Avoid including sensitive details
in your question, as redaction may miss them.

Live-alert **Analyze** has a separate default-off cloud setting because it is a
different consent surface from ARIA conversation. When enabled, the provider
receives a recursively redacted and size/depth/node/container-bounded summary.
Sensitive fields, credentials, identities, local paths, URLs, and network
addresses are removed before the provider call. The full alert remains available
only to the local Ollama stage.

Ollama model and Vosk speech-model downloads occur during the one-click install
or after an explicit setup action. Release builds pin and verify the Vosk model
checksum.

## Before publishing or sharing diagnostics

Use a fresh support bundle and review it manually. Remove usernames, email
addresses, IP addresses, file paths, command lines, hostnames, tokens, and any
business or personal document names. Deleting a file from the current checkout
does not remove it from Git history; scrub history before making a repository
public if an earlier commit contained personal data or secrets.

The repository-local identity is configured to use
`Ag3nt47@users.noreply.github.com` for future commits. Existing commits still
contain earlier author metadata. Before public release, either perform a
coordinated history rewrite and force-push or publish a fresh reviewed history;
changing the current Git configuration does not sanitize past commits.
