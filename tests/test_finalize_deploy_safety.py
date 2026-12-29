from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "finalize-and-deploy.ps1"


def _run(*arguments: str) -> subprocess.CompletedProcess[str]:
    if os.name == "nt":
        return _invoke("powershell.exe", os.environ.copy(), arguments)
    shell = shutil.which("pwsh")
    if not shell:
        pytest.skip("PowerShell Core is required for the deployment script")
    # The Windows tests exercise the installed Robocopy. On POSIX provide
    # only its read-only preview, refusing any attempted mirror operation.
    with tempfile.TemporaryDirectory() as directory:
        preview = Path(directory) / "System32" / "robocopy.exe"
        preview.parent.mkdir()
        preview.write_text('#!/bin/sh\nfor arg do [ "$arg" = /L ] && exit 0; done\nexit 16\n')
        preview.chmod(0o700)
        return _invoke(shell, {**os.environ, "SystemRoot": directory, "NO_COLOR": "1"}, arguments)


def _invoke(shell, env, arguments):
    return subprocess.run(
        [
            shell,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(SCRIPT),
            *arguments,
        ],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )


def test_deploy_refuses_nested_destination_before_mirror():
    destination = ROOT / "unsafe-nested-deployment"

    result = _run(
        "-Stage",
        str(ROOT),
        "-Home",
        str(destination),
        "-ConfirmMirror",
        "MIRROR ANGERONA",
    )

    assert result.returncode != 0
    assert "cannot be equal or nested" in (result.stdout + result.stderr)
    assert not destination.exists()


def test_deploy_refuses_existing_unowned_destination(tmp_path):
    # Keep source/destination siblings even when basetemp is under ROOT/.tmp,
    # so this case reaches the ownership gate instead of the overlap gate.
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "README.md").write_text("inert staging fixture", encoding="utf-8")
    destination = tmp_path / "unowned"
    destination.mkdir()
    sentinel = destination / "keep.txt"
    sentinel.write_text("must survive", encoding="utf-8")

    result = _run(
        "-Stage",
        str(stage),
        "-Home",
        str(destination),
        "-ConfirmMirror",
        "MIRROR ANGERONA",
    )

    assert result.returncode != 0
    assert "no Angerona ownership marker" in (result.stdout + result.stderr)
    assert sentinel.read_text(encoding="utf-8") == "must survive"


def test_deploy_requires_exact_noninteractive_confirmation(tmp_path):
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "README.md").write_text("preview only", encoding="utf-8")
    destination = tmp_path / "new-deployment"

    result = _run(
        "-Stage",
        str(stage),
        "-Home",
        str(destination),
        "-ConfirmMirror",
        "YES",
    )

    assert result.returncode != 0
    assert "was not authorized" in (result.stdout + result.stderr)
    assert not (destination / ".angerona-deployment-owner.json").exists()
