# Angerona Mini Scanner in SpywareGuard

[Angerona Mini Scanner](https://github.com/Ag3nt47/Angerona-Mini-Scanner)
is a separately installed desktop app for Windows, macOS and Linux. Install
the appropriate package from its [GitHub releases](https://github.com/Ag3nt47/Angerona-Mini-Scanner/releases/latest).

![SpywareGuard Mini Scanner tab in a synthetic run](../assets/screenshots/mini-scanner-spywareguard-demo.png)

Open **SpywareGuard → Mini Scanner** in Angerona. Choose **Run Mini Scan** to
run the installed companion’s engines as a headless process. The tab reports
overall progress, each scanner’s current task percentage when known, coverage
status and finding counts. **Stop scan** asks the companion to cancel the scan
and its owned engine work.

**Open Mini Scanner** launches the standalone interface. It can load the latest
review from the same user account, including a scan started headlessly in
SpywareGuard. Review reasons, paths and process IDs there. Optional YARA-X, Gitleaks, ClamAV, OSV-Scanner, osquery, Hayabusa and Lynis results appear when their tools are installed. Patch Preview and desktop updates are available in the standalone app.
The standalone review also exposes eligible response actions, patch guidance, local Ollama guidance,
GitHub pack management and Signal. On Windows, the companion’s quick scan can
apply the Microsoft Defender threat actions configured on the computer.

If Angerona cannot find the app, use **Locate Mini Scanner** to select its
installed app bundle or executable. Angerona launches the companion from an
ordinary-user session and reads an isolated local progress document. The
document carries status and counts. Detailed findings remain in the companion's
user data directory.

The screenshot uses synthetic results.
