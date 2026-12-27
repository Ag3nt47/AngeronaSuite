from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from angerona.core import executable_trust, privilege
from angerona.modules import frz_heartbeat


def _acquire_fixture(monkeypatch: pytest.MonkeyPatch, path: Path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr(executable_trust, "_protected_path", lambda _path: True)
    monkeypatch.setattr(
        executable_trust,
        "_authenticode_identity",
        lambda _path: ("Valid", "CN=Angerona Release", "A1B2"),
    )
    return executable_trust.acquire_pinned_executable(
        path,
        expected_sha256=digest,
        expected_publisher="CN=Angerona Release",
    )


def test_native_trust_requires_both_independent_pins(tmp_path: Path) -> None:
    candidate = tmp_path / "frz_watchdog_v2.exe"
    candidate.write_bytes(b"reviewed watchdog")

    with pytest.raises(executable_trust.ExecutableTrustError, match="SHA-256 pin"):
        executable_trust.acquire_pinned_executable(
            candidate, expected_sha256="", expected_publisher="CN=Angerona"
        )
    with pytest.raises(executable_trust.ExecutableTrustError, match="publisher pin"):
        executable_trust.acquire_pinned_executable(
            candidate,
            expected_sha256=hashlib.sha256(candidate.read_bytes()).hexdigest(),
            expected_publisher="",
        )
    assert not executable_trust.executable_is_trusted(candidate)


def test_native_trust_binds_digest_publisher_and_held_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = tmp_path / "frz_watchdog_v2.exe"
    candidate.write_bytes(b"reviewed watchdog")

    receipt = _acquire_fixture(monkeypatch, candidate)
    try:
        assert receipt.path == candidate.resolve()
        assert receipt.sha256 == hashlib.sha256(b"reviewed watchdog").hexdigest()
        assert receipt.publisher == "CN=Angerona Release"
        assert receipt.still_valid(rehash=True)
    finally:
        receipt.close()

    candidate.write_bytes(b"substitute")
    with pytest.raises(executable_trust.ExecutableTrustError, match="does not match"):
        executable_trust.acquire_pinned_executable(
            candidate,
            expected_sha256=hashlib.sha256(b"reviewed watchdog").hexdigest(),
            expected_publisher="CN=Angerona Release",
        )


def test_wrong_authenticode_publisher_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = tmp_path / "frz_watchdog_v2.exe"
    candidate.write_bytes(b"reviewed watchdog")
    digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
    monkeypatch.setattr(executable_trust, "_protected_path", lambda _path: True)
    monkeypatch.setattr(
        executable_trust,
        "_authenticode_identity",
        lambda _path: ("Valid", "CN=Unrelated Vendor", "BAD"),
    )

    with pytest.raises(executable_trust.ExecutableTrustError, match="publisher"):
        executable_trust.acquire_pinned_executable(
            candidate,
            expected_sha256=digest,
            expected_publisher="CN=Angerona Release",
        )


def test_native_publisher_matches_the_complete_unicode_subject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = tmp_path / "watchdog.exe"
    candidate.write_bytes(b"reviewed watchdog")
    digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
    subject = "CN=Éditions Angerona, O=Sécurité Québec, C=CA"
    monkeypatch.setattr(executable_trust, "_protected_path", lambda _path: True)
    monkeypatch.setattr(
        executable_trust, "_authenticode_identity", lambda _path: ("Valid", subject, "A1B2")
    )
    with executable_trust.acquire_pinned_executable(
        candidate, expected_sha256=digest, expected_publisher=subject.lower()
    ) as receipt:
        assert receipt.publisher == subject
    for wrong in (subject.replace("Québec", "Quebec"), subject.split(",")[0], subject + "\ud800"):
        with pytest.raises(executable_trust.ExecutableTrustError, match="publisher"):
            executable_trust.acquire_pinned_executable(
                candidate, expected_sha256=digest, expected_publisher=wrong
            )


def test_authenticode_output_preserves_utf8_and_rejects_invalid_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    powershell = tmp_path / "powershell.exe"
    powershell.write_bytes(b"fixture")
    monkeypatch.setattr(executable_trust, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(privilege, "trusted_powershell_path", lambda: powershell)
    monkeypatch.setattr(privilege, "trusted_windows_directories", lambda: (tmp_path, tmp_path))
    monkeypatch.setattr(privilege, "sanitized_child_environment", lambda **kwargs: {})
    response = SimpleNamespace(returncode=0, stdout=b"")

    def run(argv, **kwargs):
        assert "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false,$true)" in argv[-1]
        return response

    monkeypatch.setattr(executable_trust.subprocess, "run", run)
    identity = {"status": "Valid", "publisher": "CN=Éditions Angerona", "thumbprint": "A1B2"}
    response.stdout = json.dumps(identity, ensure_ascii=False).encode("utf-8")
    assert executable_trust._authenticode_identity(powershell) == tuple(identity.values())
    response.stdout = b"\xff"
    assert executable_trust._authenticode_identity(powershell) == ("Unavailable", "", "")
    for invalid in (["CN=Angerona"], "CN=invalid\x00", "CN=invalid\ud800", "A" * 513):
        response.stdout = json.dumps({**identity, "publisher": invalid}).encode("ascii")
        assert executable_trust._authenticode_identity(powershell) == ("Unavailable", "", "")


def test_frz_launch_retains_custody_and_uses_minimal_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = tmp_path / "frz_watchdog_v2.exe"
    candidate.write_bytes(b"stub")

    class Custody:
        path = candidate
        sha256 = "a" * 64
        publisher = "CN=Angerona Release"
        thumbprint = "A1B2"
        object_identity = (1, 2, 4, 5, 1)
        closed = False

        def still_valid(self, *, rehash: bool = False) -> bool:
            return not self.closed

        def close(self) -> None:
            self.closed = True

    custody = Custody()
    launched: dict[str, object] = {}

    class Process:
        pid = 7712

        def poll(self):
            return None

        def terminate(self):
            return None

        def wait(self, timeout=None):
            return 0

        def kill(self):
            return None

    def fake_popen(argv, **kwargs):
        launched["argv"] = argv
        launched.update(kwargs)
        return Process()

    monkeypatch.setattr(frz_heartbeat, "_acquire_trusted_watchdog", lambda: custody)
    monkeypatch.setattr(frz_heartbeat, "_mmap_path", lambda: tmp_path / "beat.mmap")
    monkeypatch.setattr(frz_heartbeat.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        "angerona.core.privilege.sanitized_child_environment",
        lambda **_kwargs: {"SystemRoot": r"C:\Windows", "PYTHONNOUSERSITE": "1"},
    )

    module = frz_heartbeat.FrzHeartbeatModule()
    module._launch_watchdog()
    assert module._watchdog_custody is custody
    assert launched["env"] == {
        "SystemRoot": r"C:\Windows",
        "PYTHONNOUSERSITE": "1",
    }
    assert launched["cwd"] == str(candidate.parent)
    assert launched["close_fds"] is True
    assert module._watchdog_identity["sha256"] == "a" * 64

    module._watchdog_proc = None
    module._release_watchdog_custody()
    assert custody.closed
