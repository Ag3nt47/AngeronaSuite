import os
import subprocess
from types import SimpleNamespace

import pytest

from angerona.core import autostart
from angerona.core import data_paths
from angerona.core import windows_package_identity


def _package_manifest(path, entry="AngeronaStartup.exe"):
    path.write_text(
        '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">'
        '<Applications><Application Id="Angerona" Executable="' + entry
        + '" EntryPoint="Windows.FullTrustApplication" /></Applications></Package>',
        encoding="utf-8",
    )


def test_source_autostart_uses_windowed_python_and_project_working_directory(
        tmp_path, monkeypatch):
    python = tmp_path / "venv" / "Scripts" / "python.exe"
    pythonw = python.with_name("pythonw.exe")
    pythonw.parent.mkdir(parents=True)
    python.write_bytes(b"")
    pythonw.write_bytes(b"")

    monkeypatch.setattr(autostart.sys, "executable", str(python))
    monkeypatch.setattr(autostart.sys, "platform", "win32")
    monkeypatch.setattr(autostart.sys, "frozen", False, raising=False)
    monkeypatch.setattr(data_paths, "project_root", lambda: tmp_path)

    executable, arguments, working_directory = autostart._target_action()
    assert executable == str(pythonw)
    assert arguments == "-m angerona.startup --chill --automatic-start"
    assert working_directory == str(tmp_path)


@pytest.mark.parametrize("condition", ["ready", "missing", "directory", "untrusted", "hardlink"])
def test_frozen_windows_autostart_requires_bundled_trusted_helper(
        tmp_path, monkeypatch, condition):
    dashboard = tmp_path / "Angerona.exe"
    dashboard.write_bytes(b"test-only-dashboard")
    helper = tmp_path / "AngeronaStartup.exe"
    if condition == "directory":
        helper.mkdir()
    elif condition == "hardlink":
        helper.hardlink_to(dashboard)
    elif condition != "missing":
        helper.write_bytes(b"test-only-helper")
    _package_manifest(tmp_path / "AppxManifest.xml")
    monkeypatch.setattr(autostart, "_current_msix_package_root", lambda: tmp_path)
    monkeypatch.setattr(autostart.sys, "executable", str(dashboard))
    monkeypatch.setattr(autostart.sys, "platform", "win32")
    monkeypatch.setattr(autostart.sys, "frozen", True, raising=False)
    monkeypatch.setattr(data_paths, "project_root", lambda: tmp_path)
    monkeypatch.setattr(
        windows_package_identity, "verify_current_msix_authority",
        lambda: SimpleNamespace(trusted=condition != "untrusted", reason="test authority"),
    )
    if condition == "ready":
        assert autostart._target_action() == (str(helper), "--chill", str(tmp_path))
        assert autostart._windows_task_xml_is_current(_windows_task_xml(
            command=str(helper), arguments="--chill", working_directory=str(tmp_path),
        ))
        assert not autostart._windows_task_xml_is_current(_windows_task_xml(
            command=str(dashboard), arguments="--chill", working_directory=str(tmp_path),
        ))
    else:
        with pytest.raises(RuntimeError, match="authority|Repair the signed installation"):
            autostart._target_action()


@pytest.mark.parametrize("condition", [
    "ready", "missing", "directory", "hardlink", "root-mismatch", "manifest-malformed",
    "manifest-oversized", "manifest-unknown-entry", "manifest-duplicate-entry", "manifest-wrong-id",
])
def test_modern_msix_autostart_uses_native_entry_and_never_falls_through_to_legacy(
        tmp_path, monkeypatch, condition):
    dashboard = tmp_path / "Angerona.exe"
    dashboard.write_bytes(b"test-only-dashboard")
    legacy = tmp_path / "AngeronaStartup.exe"
    legacy.write_bytes(b"valid-legacy-fixture-must-not-bypass-modern-entry")
    native = tmp_path / "AngeronaSafeStart.exe"
    if condition == "directory":
        native.mkdir()
    elif condition == "hardlink":
        native.hardlink_to(dashboard)
    elif condition != "missing":
        native.write_bytes(b"test-only-native-entry")
    manifest = tmp_path / "AppxManifest.xml"
    _package_manifest(manifest, "AngeronaSafeStart.exe")
    if condition == "manifest-malformed":
        manifest.write_text("<broken>")
    elif condition == "manifest-oversized":
        manifest.write_bytes(b"x" * (autostart._MAX_PACKAGE_MANIFEST_BYTES + 1))
    elif condition == "manifest-unknown-entry":
        _package_manifest(manifest, "Angerona.exe")
    elif condition == "manifest-duplicate-entry":
        raw = manifest.read_text()
        entry = raw[raw.index("<Application "):raw.index("</Applications>")]
        manifest.write_text(raw.replace("</Applications>", entry + "</Applications>"))
    elif condition == "manifest-wrong-id":
        manifest.write_text(manifest.read_text().replace('Id="Angerona"', 'Id="Other"'))
    monkeypatch.setattr(autostart.sys, "executable", str(dashboard))
    monkeypatch.setattr(autostart.sys, "platform", "win32")
    monkeypatch.setattr(autostart.sys, "frozen", True, raising=False)
    monkeypatch.setattr(data_paths, "project_root", lambda: tmp_path)
    monkeypatch.setattr(autostart, "_current_msix_package_root",
                        lambda: tmp_path / "other-package" if condition == "root-mismatch" else tmp_path)
    monkeypatch.setattr(windows_package_identity, "verify_current_msix_authority",
                        lambda: SimpleNamespace(trusted=True, reason="test package authority"))
    if condition == "ready":
        assert autostart._target_action() == (str(native), "--automatic-start", str(tmp_path))
        assert autostart._windows_task_xml_is_current(_windows_task_xml(
            command=str(native), arguments="--automatic-start", working_directory=str(tmp_path)))
        assert not autostart._windows_task_xml_is_current(_windows_task_xml(
            command=str(legacy), arguments="--chill", working_directory=str(tmp_path)))
    else:
        with pytest.raises(RuntimeError, match="Repair the signed installation"):
            autostart._target_action()


def test_posix_frozen_autostart_retains_native_dashboard_entry(tmp_path, monkeypatch):
    dashboard = str(tmp_path / "Angerona")
    monkeypatch.setattr(autostart.sys, "executable", dashboard)
    monkeypatch.setattr(autostart.sys, "platform", "linux")
    monkeypatch.setattr(autostart.sys, "frozen", True, raising=False)
    monkeypatch.setattr(data_paths, "project_root", lambda: tmp_path)
    assert autostart._target_action() == (dashboard, "--chill --automatic-start", str(tmp_path))


def test_enable_autostart_registers_hidden_resilient_task(monkeypatch):
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(autostart.sys, "platform", "win32")
    monkeypatch.setattr(
        autostart, "_target_action",
        lambda: (r"D:\Angerona\venv\Scripts\pythonw.exe", "-m angerona", r"D:\Angerona"),
    )
    monkeypatch.setattr(autostart, "_current_user", lambda: r"HOST\Operator")
    monkeypatch.setattr(autostart.subprocess, "run", fake_run)

    assert autostart.enable_autostart() is True
    assert captured["argv"][0] == str(autostart._POWERSHELL)
    assert captured["kwargs"]["check"] is True
    env = captured["kwargs"]["env"]
    assert env["ANGERONA_AUTOSTART_EXE"].endswith("pythonw.exe")
    assert env["ANGERONA_AUTOSTART_CWD"] == r"D:\Angerona"
    script = captured["argv"][-1]
    assert "-WorkingDirectory" in script
    assert "-Hidden" in script
    assert "-AllowStartIfOnBatteries" in script
    assert "-DontStopIfGoingOnBatteries" in script
    assert "-RestartCount 999" in script
    assert "-ExecutionTimeLimit ([TimeSpan]::Zero)" in script
    assert "-RunLevel Limited" in script


def _windows_task_xml(
    *,
    command=r"D:\Angerona\venv\Scripts\pythonw.exe",
    arguments="-m angerona",
    working_directory=r"D:\Angerona",
    trigger="LogonTrigger",
    trigger_enabled="true",
    run_level="LeastPrivilege",
    logon_type="InteractiveToken",
    task_enabled="true",
    extra_action="",
) -> str:
    run_level_xml = (
        f"<RunLevel>{run_level}</RunLevel>" if run_level is not None else ""
    )
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <{trigger}><Enabled>{trigger_enabled}</Enabled></{trigger}>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-21-1-2-3-1001</UserId>
      <LogonType>{logon_type}</LogonType>
      {run_level_xml}
    </Principal>
  </Principals>
  <Settings><Enabled>{task_enabled}</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{working_directory}</WorkingDirectory>
    </Exec>
    {extra_action}
  </Actions>
</Task>"""


def test_windows_is_enabled_rejects_stale_or_weakened_task(monkeypatch):
    expected = (
        r"D:\Angerona\venv\Scripts\pythonw.exe",
        "-m angerona",
        r"D:\Angerona",
    )
    calls = []
    response = SimpleNamespace(returncode=0, stdout=_windows_task_xml())

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return response

    monkeypatch.setattr(autostart.sys, "platform", "win32")
    monkeypatch.setattr(autostart, "_target_action", lambda: expected)
    monkeypatch.setattr(autostart.subprocess, "run", fake_run)

    assert autostart.is_enabled() is True
    assert "/xml" in calls[0][0]

    stale_definitions = (
        _windows_task_xml(command=r"D:\Angerona\venv\Scripts\python.exe"),
        _windows_task_xml(arguments=""),
        _windows_task_xml(working_directory=r"C:\OldAngerona"),
        _windows_task_xml(trigger="TimeTrigger"),
        _windows_task_xml(trigger_enabled="false"),
        _windows_task_xml(logon_type="Password", run_level=None),
        _windows_task_xml(run_level="HighestAvailable"),
        _windows_task_xml(task_enabled="false"),
        _windows_task_xml(extra_action="<Exec><Command>cmd.exe</Command></Exec>"),
    )
    for payload in stale_definitions:
        response.stdout = payload
        assert autostart.is_enabled() is False


def test_windows_limited_task_accepts_live_xml_with_omitted_run_level(
    monkeypatch,
):
    """Windows serializes Limited as an omitted schema-default RunLevel."""
    monkeypatch.setattr(autostart, "_target_action", lambda: (
        r"D:\Angerona\venv\Scripts\pythonw.exe",
        "-m angerona",
        r"D:\Angerona",
    ))

    live_xml = _windows_task_xml(run_level=None)
    assert "<LogonType>InteractiveToken</LogonType>" in live_xml
    assert "<RunLevel>" not in live_xml
    assert autostart._windows_task_xml_is_current(live_xml)

    assert not autostart._windows_task_xml_is_current(
        _windows_task_xml(run_level="HighestAvailable")
    )


def test_windows_is_enabled_fails_closed_on_invalid_or_oversized_xml(monkeypatch):
    monkeypatch.setattr(autostart, "_target_action", lambda: (
        r"D:\Angerona\venv\Scripts\pythonw.exe",
        "-m angerona",
        r"D:\Angerona",
    ))

    assert not autostart._windows_task_xml_is_current("not XML")
    assert not autostart._windows_task_xml_is_current(
        "x" * (autostart._MAX_TASK_XML_CHARS + 1)
    )


@pytest.mark.parametrize("returncode,stdout,stderr,expected", [
    (0, "present\r\n", "", True),
    (0, "missing\r\n", "", False),
    (1, "", "Access is denied.", None),
    (1, "missing\n", "", None),
    (2, "", "", None),
    (0, "missing\n", "Unexpected diagnostic", None),
    (0, "missing\npresent\n", "", None),
    (0, "", "", None),
])
def test_windows_task_exists_requires_exact_native_result(
        monkeypatch, returncode, stdout, stderr, expected):
    def fake_run(argv, **kwargs):
        assert argv == [
            str(autostart._POWERSHELL), "-NoProfile", "-NonInteractive",
            "-Command", autostart._QUERY_TASK_SCRIPT,
        ]
        assert kwargs["env"]["ANGERONA_AUTOSTART_TASK"] == autostart.TASK_NAME
        assert kwargs["timeout"] == 10
        assert kwargs["creationflags"] == autostart._CREATE_NO_WINDOW
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(autostart.subprocess, "run", fake_run)
    assert autostart._windows_task_exists() is expected


@pytest.mark.parametrize("delete_code,query_result,expected", [
    (0, "missing", True),
    (1, "missing", True),  # An already absent task is an idempotent disable.
    (0, "present", False),
    (1, "present", False),
    (0, None, False),
    (1, None, False),
])
def test_windows_disable_autostart_requires_verified_absence(
        monkeypatch, delete_code, query_result, expected):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if argv[0] == str(autostart._SCHTASKS):
            assert argv == [str(autostart._SCHTASKS), "/delete", "/tn", autostart.TASK_NAME, "/f"]
            return SimpleNamespace(returncode=delete_code)
        assert argv[0] == str(autostart._POWERSHELL)
        if query_result is None:
            return SimpleNamespace(returncode=1, stdout="", stderr="Access is denied.")
        return SimpleNamespace(returncode=0, stdout=query_result + "\n", stderr="")

    monkeypatch.setattr(autostart.sys, "platform", "win32")
    monkeypatch.setattr(autostart.subprocess, "run", fake_run)
    assert autostart.disable_autostart() is expected
    assert len(calls) == 2


def test_windows_disable_autostart_does_not_accept_query_timeout(monkeypatch):
    def fake_run(argv, **kwargs):
        if argv[0] == str(autostart._SCHTASKS):
            return SimpleNamespace(returncode=0)
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(autostart.sys, "platform", "win32")
    monkeypatch.setattr(autostart.subprocess, "run", fake_run)
    assert autostart.disable_autostart() is False


# Execute the actual query script with a mock Command/COM boundary. No case
# obtains a real scheduler connection, reads a live task or changes Task Scheduler.
_MOCK_SCHEDULER = r"""
$script:queryFolder = [pscustomobject]@{}
$script:queryFolder | Add-Member ScriptMethod GetTask {
    param($name)
    if ($name -cne $env:ANGERONA_AUTOSTART_TASK) { throw 'wrong task' }
    switch ($env:ANGERONA_TEST_QUERY) {
        'present' { return [pscustomobject]@{Name=$name} }
        'missing' { throw [Runtime.InteropServices.COMException]::new('missing', -2147024894) }
        'denied' { throw [Runtime.InteropServices.COMException]::new('denied', -2147024891) }
        'null' { return $null }
        default { throw 'unclassified failure' }
    }
}
$script:queryScheduler = [pscustomobject]@{}
$script:queryScheduler | Add-Member ScriptMethod Connect {
    if ($env:ANGERONA_TEST_QUERY -ceq 'connect-failed') {
        throw [Runtime.InteropServices.COMException]::new('missing component', -2147024894)
    }
}
$script:queryScheduler | Add-Member ScriptMethod GetFolder {
    param($name)
    if ($name -cne '\') { throw 'wrong folder' }
    return $script:queryFolder
}
function New-Object {
    param([string]$ComObject)
    if ($ComObject -cne 'Schedule.Service') { throw 'unexpected COM object' }
    return $script:queryScheduler
}
"""


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell query contract")
@pytest.mark.parametrize("scenario,expected", [
    ("present", True), ("missing", False),
    ("denied", None), ("null", None), ("other", None), ("connect-failed", None),
])
def test_windows_native_query_script_distinguishes_missing_hresult_without_live_tasks(
        monkeypatch, scenario, expected):
    run = subprocess.run

    def run_mock_scheduler(argv, **kwargs):
        assert argv[-1] == autostart._QUERY_TASK_SCRIPT
        kwargs["env"]["ANGERONA_TEST_QUERY"] = scenario
        return run([*argv[:-1], _MOCK_SCHEDULER + argv[-1]], **kwargs)

    monkeypatch.setattr(autostart.subprocess, "run", run_mock_scheduler)
    assert autostart._windows_task_exists() is expected
