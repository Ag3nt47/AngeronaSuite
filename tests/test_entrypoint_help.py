"""The public help route must not start or configure the application."""
from __future__ import annotations

import builtins
import os
from pathlib import Path
import subprocess
import sys

import pytest

from angerona import __main__ as entry


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("platform,frozen", [("darwin", False), ("win32", True)])
@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_exits_before_application_imports_or_startup(
        monkeypatch, capsys, flag, platform, frozen):
    original_import = builtins.__import__
    imported = []

    def guarded_import(name, *args, **kwargs):
        imported.append(name)
        if name.startswith(("angerona.", "PySide6", "shiboken")):
            pytest.fail("help imported an application component: " + name)
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(sys, "argv", ["angerona", flag])
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(sys, "frozen", frozen, raising=False)
    monkeypatch.setattr(entry, "_source_activation_pending_guard",
                        lambda: pytest.fail("help entered the source activation guard"))
    original_environment = dict(os.environ)
    with monkeypatch.context() as scoped:
        scoped.setattr(builtins, "__import__", guarded_import)
        assert entry.main() == 0

    output = capsys.readouterr()
    assert output.err == ""
    assert output.out.startswith("usage: angerona ")
    assert "--headless" in output.out
    assert imported == []
    assert dict(os.environ) == original_environment


def test_module_help_needs_no_site_packages_and_creates_no_runtime_state(tmp_path):
    environment = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-S", "-m", "angerona", "--help"],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ""
    assert result.stdout.startswith("usage: angerona ")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("arguments", [
    ["--help", "--headless"],
    ["--kernel-telemetry-canary", "DRILLCANARY_ABCDEF0123456789", "--help"],
])
def test_help_does_not_mask_other_arguments(arguments):
    assert entry._show_help(arguments) is False
