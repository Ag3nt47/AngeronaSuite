from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_every_source_entrypoint_is_unelevated_and_machine_non_mutating() -> None:
    names = (
        "Install-Angerona.bat",
        "start-angerona.bat",
        "start-angerona-guarded.bat",
        "run.bat",
    )
    forbidden = (
        "-verb runas",
        "net.exe\" session",
        "--scope machine",
        "harden_trust_root",
        "protect-key-custody.ps1",
        "icacls.exe",
        "set-acl",
    )
    for name in names:
        lowered = _text(name).casefold()
        for fragment in forbidden:
            assert fragment not in lowered, f"{name} retained {fragment}"


def test_delegates_and_desktop_shortcut_reach_only_canonical_source_launcher() -> None:
    canonical = _text("start-angerona.bat")
    assert "Refusing to execute mutable Angerona source with Administrator rights" in canonical
    supervisor = _text("tools/Invoke-AngeronaSourceStartup.ps1")
    repair_supervisor = _text("tools/Invoke-AngeronaStartupRepair.ps1")
    repair = _text("Repair-Angerona-Python.ps1")
    assert "__ANGERONA_PINNED_BOOTSTRAP__" in canonical
    assert "-ExpectedVerifierSha256" in canonical and "'-RunSupervisor'" in canonical
    assert "tools\\Invoke-AngeronaSourceStartup.ps1" in _text("tools/verify_startup_recovery_bundle.ps1")
    assert "(Join-Path $Root 'tools\\Invoke-AngeronaStartupRepair.ps1')" in supervisor
    assert "'-FailureCategory', $Category, '-Attempt', '1'" in supervisor
    assert ". (Join-Path $RepositoryRoot 'Repair-Angerona-Python.ps1')" in repair_supervisor
    assert "Invoke-RepairTransaction" in repair_supervisor
    assert "$bootstrap = (Join-Path $root 'requirements-bootstrap-pip.txt')" in repair
    assert "$dependencies = (Join-Path $root 'requirements-release-hashed.txt')" in repair
    assert "'--only-binary', ':all:', '--require-hashes', '--no-deps', '--no-index'" in repair
    assert repair.index("Install-LockedRepairArtifacts $python $bootstrap") < repair.index(
        "Install-LockedRepairArtifacts $python $dependencies"
    )

    assert 'call "%~dp0start-angerona.bat" --source-setup' in _text(
        "Install-Angerona.bat"
    )
    assert 'call "%~dp0start-angerona.bat"' in _text("run.bat")
    assert 'call "%~dp0start-angerona.bat"' in _text("start-angerona-guarded.bat")
    shortcut = _text("create-blackbox-launcher.ps1")
    assert "$launcher = Join-Path $root 'start-angerona.bat'" in shortcut
    assert "unelevated" in shortcut.casefold()


def test_python_entrypoint_requires_package_authority_before_elevation() -> None:
    main = _text("src/angerona/__main__.py")
    frozen_branch = main.index('if frozen and sys.platform == "win32":')
    package_proof = main.index("verify_current_msix_authority()", frozen_branch)
    elevation = main.index("ensure_admin()", frozen_branch)
    source_refusal = main.index('elif sys.platform == "win32" and is_admin():')
    assert frozen_branch < package_proof < elevation < source_refusal
    entrypoint = next(node for node in ast.parse(main).body
                      if isinstance(node, ast.FunctionDef) and node.name == "main")
    packaged = next(node for node in entrypoint.body if isinstance(node, ast.If)
                    and ast.unparse(node.test) == "frozen and sys.platform == 'win32'")
    roles = {}
    for index, statement in enumerate(packaged.body):
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call):
            call = statement.value.func
            if isinstance(call, ast.Name) and call.id in {"verify_current_msix_authority", "ensure_admin"}:
                assert len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name)
                roles[statement.targets[0].id] = (index, call.id)
    assert roles["authority"][1] == roles["authority_after_elevation"][1] == "verify_current_msix_authority"
    assert roles["elevation"][1] == "ensure_admin"
    engine_branch = next(index for index, node in enumerate(packaged.body)
                         if isinstance(node, ast.If) and isinstance(node.test, ast.Name)
                         and node.test.id == "engine_mode")
    assert roles["authority"][0] < engine_branch < roles["elevation"][0] < roles["authority_after_elevation"][0]
    assert "Refusing elevated source execution" in main


@pytest.mark.parametrize("trusted", [False, True])
def test_protected_service_console_requires_package_pin_without_uac(monkeypatch, trusted) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege, windows_package_identity

    calls = []
    monkeypatch.setattr(entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(entry.sys, "argv", ["Angerona.exe", "--protection-console"])
    monkeypatch.setattr(privilege, "is_admin", lambda: False)
    monkeypatch.setattr(privilege, "ensure_admin", lambda: pytest.fail("read-only console requested UAC"))
    monkeypatch.setattr(windows_package_identity, "verify_current_msix_authority",
                        lambda: calls.append("package-pin") or
                        windows_package_identity.PackageAuthority(trusted, "inert fixture"))
    monkeypatch.setattr(entry, "_run_engine_mode", lambda mode, **_kwargs: calls.append(mode) or 73)
    assert entry.main() == (73 if trusted else 2)
    assert calls == (["package-pin", "--protection-console"] if trusted else ["package-pin"])


def test_elevated_mutable_python_source_is_refused(monkeypatch, tmp_path) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege

    monkeypatch.delattr(entry.sys, "frozen", raising=False)
    monkeypatch.setattr(entry, "_source_storage_known_folder", lambda: tmp_path)
    monkeypatch.setattr(entry.sys, "argv", ["angerona"])
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(privilege, "is_admin", lambda: True)
    monkeypatch.setattr(
        privilege,
        "ensure_admin",
        lambda: pytest.fail("source execution attempted the installed elevation path"),
    )
    assert entry.main() == 2


_READY_ENDPOINT = "41234:" + "a" * 64
_ELEVATION_ARGS = [
    "Angerona.exe", "--operator-elevation", "--chill",
    f"--startup-ready={_READY_ENDPOINT}",
]


@pytest.fixture
def explicit_elevation(monkeypatch):
    import angerona.__main__ as entry
    from angerona.core import windows_package_identity

    monkeypatch.setattr(entry.sys, "argv", list(_ELEVATION_ARGS))
    monkeypatch.setattr(windows_package_identity, "require_current_package_image", lambda _name: None)


@pytest.mark.parametrize("elevated", [False, True])
def test_installed_default_opens_ordinary_console_without_uac(monkeypatch, elevated) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege, windows_package_identity

    calls = []
    monkeypatch.setattr(entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(entry.sys, "argv", ["Angerona.exe"])
    monkeypatch.setattr(privilege, "is_admin", lambda: elevated)
    monkeypatch.setattr(privilege, "ensure_admin", lambda: pytest.fail("default requested UAC"))
    monkeypatch.setattr(windows_package_identity, "verify_current_msix_authority",
                        lambda: windows_package_identity.PackageAuthority(True, "trusted"))
    monkeypatch.setattr(entry, "_run_engine_mode", lambda mode: calls.append(mode) or 73)

    assert entry.main() == (2 if elevated else 73)
    assert calls == ([] if elevated else ["--protection-console"])


def test_signed_ordinary_console_receives_only_readiness_endpoint(monkeypatch) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege, windows_package_identity

    calls = []
    monkeypatch.setattr(entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(entry.sys, "argv", [
        "Angerona.exe", "--protection-console", f"--startup-ready={_READY_ENDPOINT}",
    ])
    monkeypatch.setattr(privilege, "is_admin", lambda: False)
    monkeypatch.setattr(privilege, "ensure_admin", lambda: pytest.fail("ordinary console requested UAC"))
    monkeypatch.setattr(windows_package_identity, "verify_current_msix_authority",
                        lambda: windows_package_identity.PackageAuthority(True, "trusted"))
    monkeypatch.setattr(entry, "_run_engine_mode",
                        lambda mode, **kwargs: calls.append((mode, kwargs)) or 73)

    assert entry.main() == 73
    assert calls == [("--protection-console", {"startup_endpoint": _READY_ENDPOINT})]


@pytest.mark.parametrize("arguments,frozen", [
    (_ELEVATION_ARGS[1:], False),
    (_ELEVATION_ARGS[1:-1], True),
    ([*_ELEVATION_ARGS[1:], "--automatic-start"], True),
    ([*_ELEVATION_ARGS[1:], "--headless"], True),
])
def test_invalid_elevation_request_never_reaches_uac(monkeypatch, tmp_path, arguments, frozen) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege

    monkeypatch.setattr(entry.sys, "frozen", frozen, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(entry.sys, "argv", ["Angerona.exe", *arguments])
    monkeypatch.setattr(entry, "_source_storage_known_folder", lambda: tmp_path)
    monkeypatch.setattr(privilege, "ensure_admin", lambda: pytest.fail("invalid request reached UAC"))
    assert entry.main() == 2


def test_unpinned_frozen_entrypoint_never_requests_elevation(monkeypatch, explicit_elevation) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege

    monkeypatch.setattr(entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(
        privilege,
        "ensure_admin",
        lambda: pytest.fail("untrusted frozen code attempted the UAC path"),
    )
    assert entry.main() == 2


def test_exact_package_authority_is_rechecked_after_elevation(monkeypatch, explicit_elevation) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege, windows_package_identity

    monkeypatch.setattr(entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    decisions = iter(
        (
            windows_package_identity.PackageAuthority(True, "trusted"),
            windows_package_identity.PackageAuthority(False, "identity changed"),
        )
    )
    calls = []
    def package_decision():
        result = next(decisions)
        calls.append("package-before" if result.trusted else "package-after")
        return result

    monkeypatch.setattr(windows_package_identity, "verify_current_msix_authority", package_decision)
    monkeypatch.setattr(privilege, "ensure_admin", lambda: calls.append("uac"))

    assert entry.main() == 2
    assert calls == ["package-before", "uac", "package-after"]


@pytest.mark.parametrize("state", ("cancelled", "failed"))
def test_failed_uac_never_continues_frozen_runtime(monkeypatch, explicit_elevation, state: str) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege, windows_package_identity

    result_state = (
        privilege.ElevationState.CANCELLED_OR_DENIED
        if state == "cancelled"
        else privilege.ElevationState.FAILED
    )
    monkeypatch.setattr(entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_package_identity,
        "verify_current_msix_authority",
        lambda: windows_package_identity.PackageAuthority(True, "trusted"),
    )
    monkeypatch.setattr(
        privilege,
        "ensure_admin",
        lambda: privilege.ElevationResult(result_state, "inert UAC failure"),
    )
    monkeypatch.setattr(privilege, "is_admin", lambda: False)
    assert entry.main() == 2


def test_typed_elevation_result_cannot_replace_effective_token_proof(
    monkeypatch, explicit_elevation,
) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege, windows_package_identity

    monkeypatch.setattr(entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_package_identity,
        "verify_current_msix_authority",
        lambda: windows_package_identity.PackageAuthority(True, "trusted"),
    )
    monkeypatch.setattr(
        privilege,
        "ensure_admin",
        lambda: privilege.ElevationResult(
            privilege.ElevationState.EFFECTIVE_ADMINISTRATOR,
            "inert claimed success",
        ),
    )
    monkeypatch.setattr(privilege, "is_admin", lambda: False)
    assert entry.main() == 2


def test_uac_cancellation_returns_a_typed_fail_closed_result(monkeypatch) -> None:
    from angerona.core import privilege

    class _CancelledShellExecute:
        argtypes = None
        restype = None

        def __call__(self, *_args) -> int:
            return 5

    monkeypatch.setattr(privilege.sys, "platform", "win32")
    monkeypatch.setattr(privilege.sys, "frozen", True, raising=False)
    monkeypatch.setattr(privilege.sys, "argv", ["Angerona.exe"])
    monkeypatch.setattr(privilege, "is_admin", lambda: False)
    monkeypatch.setattr(
        privilege,
        "sanitize_privileged_bootstrap_environment",
        lambda: None,
    )
    monkeypatch.setattr(
        privilege.ctypes,
        "windll",
        SimpleNamespace(
            shell32=SimpleNamespace(ShellExecuteW=_CancelledShellExecute())
        ),
        raising=False,
    )
    result = privilege.ensure_admin()
    assert isinstance(result, privilege.ElevationResult)
    assert result.state is privilege.ElevationState.CANCELLED_OR_DENIED
    assert result.effective_administrator is False


def test_exact_package_authority_can_reach_uac(monkeypatch, explicit_elevation) -> None:
    import angerona.__main__ as entry
    from angerona.core import privilege, windows_package_identity

    monkeypatch.setattr(entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_package_identity,
        "verify_current_msix_authority",
        lambda: windows_package_identity.PackageAuthority(True, "trusted"),
    )

    def _installed_authority() -> None:
        raise SystemExit(73)

    monkeypatch.setattr(privilege, "ensure_admin", _installed_authority)
    with pytest.raises(SystemExit, match="73"):
        entry.main()


def test_installed_elevation_image_must_be_in_current_package(monkeypatch, tmp_path) -> None:
    from angerona.core import windows_package_identity as identity

    root = tmp_path / "package"
    root.mkdir()
    expected = root / "Angerona.exe"
    expected.touch()
    unexpected = tmp_path / "Angerona.exe"
    unexpected.touch()
    monkeypatch.setattr(identity, "_query_native_string", lambda _name: str(root))
    monkeypatch.setattr(identity.sys, "executable", str(expected))
    assert identity.require_current_package_image("Angerona.exe") == expected
    monkeypatch.setattr(identity.sys, "executable", str(unexpected))
    with pytest.raises(PermissionError, match="installed package image"):
        identity.require_current_package_image("Angerona.exe")


def test_msix_authority_requires_exact_family_and_publisher() -> None:
    from angerona.core.windows_package_identity import (
        NativePackageIdentity,
        verify_current_msix_authority,
    )

    expected_family = "AngeronaProject_7x7examplepublisher"
    expected_publisher = "7x7examplepublisher"
    observed = NativePackageIdentity(
        full_name="AngeronaProject_1.12.1.0_x64__7x7examplepublisher",
        family_name=expected_family,
    )
    accepted = verify_current_msix_authority(
        query=lambda: observed,
        expected_family_name=expected_family,
        expected_publisher_id=expected_publisher,
    )
    assert accepted.trusted is True

    wrong_publisher = NativePackageIdentity(
        full_name="AngeronaProject_1.12.1.0_x64__attacker",
        family_name="AngeronaProject_attacker",
    )
    refused = verify_current_msix_authority(
        query=lambda: wrong_publisher,
        expected_family_name=expected_family,
        expected_publisher_id=expected_publisher,
    )
    assert refused.trusted is False
    assert "not trusted" in refused.reason


def test_msix_authority_defaults_fail_closed_until_external_pin_exists() -> None:
    from angerona.core.windows_package_identity import verify_current_msix_authority

    result = verify_current_msix_authority(
        query=lambda: pytest.fail("unprovisioned authority queried native identity")
    )
    assert result.trusted is False
    assert "not provisioned" in result.reason


def test_public_install_truth_keeps_signed_msix_as_first_install() -> None:
    contract = _text("installer/windows-install-contract.json")
    readme = " ".join(_text("README.md").split())
    editions = _text("docs/enterprise/SUPPORTED_EDITIONS.md")
    assert '"artifact":"signed-msix"' in contract
    assert "Angerona-<version>-win64.msix" in readme
    assert "the classic Setup wrapper is not a public first-install path" in readme
    assert "Protect requires the signed installed authority" in readme
    assert "unelevated source runs in Observe/development scope" in readme
    assert "Full Windows Protect coverage requires the OS-validated signed MSIX" in editions
