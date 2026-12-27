from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from tools.build_release_hash_lock import build_lock
from tools.build_posix_release_locks import (
    build_lock as build_posix_lock,
    build_manifest,
    select_artifacts,
)
from tools.verify_wheelhouse import verify_wheelhouse


ROOT = Path(__file__).resolve().parents[1]
PIP_BOOTSTRAP_VERSION = "26.2.2"
PIP_BOOTSTRAP_SHA256 = (
    "fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70"
)
CERTIFI_VERSION = "2026.10.19"
# PyPI's hash for the universal wheel removing compromised emSign ECC G3 trust.
CERTIFI_SHA256 = "42d35340cc5b9ba78e818ddbff0c5b1c2b779de448a340fd1b989f5fa8670e1b"
CERTIFI_SIZE = 136464


@pytest.mark.parametrize("lock", [
    "requirements-bootstrap-pip.txt",
    "requirements-release-hashed.txt",
    "release/locks/posix/linux-x86_64.txt",
    "release/locks/posix/macos-arm64.txt",
    "release/locks/posix/source/linux-x86_64.txt",
    "release/locks/posix/source/macos-arm64.txt",
    "release/locks/posix/source/macos-x86_64-base.txt",
])
def test_pip_vendored_ca_fix_has_one_reviewed_hash_across_release_targets(lock: str) -> None:
    path = ROOT / lock
    blocks = [block for block in path.read_text(encoding="utf-8").split("\n\n")
              if any(line.startswith("pip==") for line in block.splitlines())]
    assert len(blocks) == 1
    assert blocks[0].splitlines() == [
        f"pip=={PIP_BOOTSTRAP_VERSION} \\",
        f"    --hash=sha256:{PIP_BOOTSTRAP_SHA256}",
    ]
    if lock.startswith("release/"):
        manifest = json.loads(path.with_suffix(".manifest.json").read_text(encoding="utf-8"))
        assert [row for row in manifest["artifacts"] if row["name"] == "pip"] == [{
            "name": "pip", "version": PIP_BOOTSTRAP_VERSION,
            "filename": f"pip-{PIP_BOOTSTRAP_VERSION}-py3-none-any.whl",
            "size": 1819850, "sha256": PIP_BOOTSTRAP_SHA256,
        }]


def test_every_install_input_excludes_the_compromised_certifi_bundle() -> None:
    import ast
    import re

    from packaging.requirements import Requirement

    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    dependencies = re.search(r"(?ms)^dependencies = (\[.*?^\])", project)
    assert dependencies is not None
    inputs = [ast.literal_eval(dependencies.group(1))]
    for name in (
        "requirements.txt", "requirements-posix-release.in",
        "constraints-release.txt", "constraints-posix-release.txt",
    ):
        inputs.append([
            line.split("#", 1)[0].strip()
            for line in (ROOT / name).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ])
    for requirements in inputs:
        certifi = [Requirement(line) for line in requirements
                   if Requirement(line).name.casefold() == "certifi"]
        assert len(certifi) == 1
        assert "2026.6.17" not in certifi[0].specifier
        assert "2026.10.18" not in certifi[0].specifier
        assert CERTIFI_VERSION in certifi[0].specifier


@pytest.mark.parametrize("lock", [
    "requirements-release-hashed.txt",
    "release/locks/posix/linux-x86_64.txt",
    "release/locks/posix/macos-arm64.txt",
    "release/locks/posix/source/linux-x86_64.txt",
    "release/locks/posix/source/macos-arm64.txt",
    "release/locks/posix/source/macos-x86_64-base.txt",
])
def test_certifi_security_fix_binds_the_same_universal_wheel(lock: str) -> None:
    path = ROOT / lock
    blocks = [block for block in path.read_text(encoding="utf-8").split("\n\n")
              if any(line.startswith("certifi==") for line in block.splitlines())]
    assert len(blocks) == 1
    assert blocks[0].splitlines() == [
        f"certifi=={CERTIFI_VERSION} \\", f"    --hash=sha256:{CERTIFI_SHA256}",
    ]
    if lock.startswith("release/"):
        manifest = json.loads(path.with_suffix(".manifest.json").read_text(encoding="utf-8"))
        certifi = [row for row in manifest["artifacts"] if row["name"] == "certifi"]
        assert certifi == [{
            "name": "certifi", "version": CERTIFI_VERSION,
            "filename": f"certifi-{CERTIFI_VERSION}-py3-none-any.whl",
            "size": CERTIFI_SIZE, "sha256": CERTIFI_SHA256,
        }]


def _wheel(path: Path, name: str, version: str, payload: bytes = b"wheel", *,
           requires=(), extras=(), python=">=3.9") -> Path:
    target = path / f"{name}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr(f"{name}-{version}.dist-info/WHEEL", "Wheel-Version: 1.0\nTag: py3-none-any\n")
        archive.writestr("fixture/payload", payload)
        metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nRequires-Python: {python}\n"
        metadata += "".join(f"Provides-Extra: {extra}\n" for extra in extras)
        metadata += "".join(f"Requires-Dist: {requirement}\n" for requirement in requires)
        archive.writestr(f"{name}-{version}.dist-info/METADATA", metadata + "\n")
    return target


def test_hash_lock_binds_exact_selected_wheel(tmp_path: Path) -> None:
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("Example-Pkg==1.2.3\n", encoding="utf-8")
    artifact = _wheel(tmp_path, "example_pkg", "1.2.3")

    lock = build_lock(constraints, tmp_path)

    assert "Example-Pkg==1.2.3 \\" in lock
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() in lock
    assert "--only-binary=:all:" in lock


def test_hash_lock_fails_when_selected_wheel_is_missing(tmp_path: Path) -> None:
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("missing==9.9.9\n", encoding="utf-8")

    with pytest.raises(ValueError, match="expected exactly one selected wheel"):
        build_lock(constraints, tmp_path)


@pytest.mark.parametrize("name,requirement", [
    ("cyclonedx_python_lib", 'typing_extensions>=4.6,<5; python_version < "3.13"'),
    ("referencing", 'typing-extensions>=4.4; python_version < "3.13"'),
])
def test_target_only_typing_dependency_cannot_disappear_on_a_python313_host(tmp_path, monkeypatch, name, requirement):
    from packaging import markers
    host = markers.default_environment()
    host.update(python_version="3.13", python_full_version="3.13.7", sys_platform="linux", os_name="posix")
    monkeypatch.setattr(markers, "default_environment", lambda: dict(host))
    constraints = tmp_path / "constraints.txt"
    constraints.write_text(f"{name}==1.0\n")
    _wheel(tmp_path, name, "1.0", requires=(requirement, 'unused-posix; sys_platform == "linux"'))
    with pytest.raises(ValueError, match="missing target dependency typing"):
        build_lock(constraints, tmp_path)
    _wheel(tmp_path, "typing_extensions", "4.16.0")
    constraints.write_text(f"{name}==1.0\ntyping-extensions==4.16.0\n")
    assert "typing-extensions==4.16.0" in build_lock(constraints, tmp_path)


def test_target_dependency_version_and_transitive_extra_closure_are_required(tmp_path):
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("parent==1\nchild==2\nleaf==2\n")
    _wheel(tmp_path, "parent", "1", requires=("child[feature]>=2",))
    _wheel(tmp_path, "child", "2", requires=('leaf>=3; extra == "feature"',), extras=("feature",))
    _wheel(tmp_path, "leaf", "2")
    with pytest.raises(ValueError, match="does not satisfy leaf>=3"):
        build_lock(constraints, tmp_path)
    constraints.write_text("parent==1\nchild==2\n")
    with pytest.raises(ValueError, match="missing target dependency leaf"):
        build_lock(constraints, tmp_path)
    _wheel(tmp_path, "leaf", "3")
    constraints.write_text("parent==1\nchild==2\nleaf==3\n")
    assert "leaf==3" in build_lock(constraints, tmp_path)


def test_local_reviewed_provider_is_explicit_and_cannot_shadow_an_external_pin(tmp_path):
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("parent==1\n")
    _wheel(tmp_path, "parent", "1", requires=("local-shim",))
    local = _wheel(tmp_path, "local_shim", "2")
    with pytest.raises(ValueError, match="missing target dependency local-shim"):
        build_lock(constraints, tmp_path)
    lock = build_lock(constraints, tmp_path, provided_wheels=(local,))
    assert "local-shim==" not in lock
    constraints.write_text("parent==1\nlocal-shim==2\n")
    with pytest.raises(ValueError, match="duplicate selected/provided"):
        build_lock(constraints, tmp_path, provided_wheels=(local,))


@pytest.mark.parametrize("failure", ["python", "platform", "duplicate"])
def test_target_python_tags_and_duplicate_pins_fail_closed(tmp_path, failure):
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("example==1\n")
    wheel = _wheel(tmp_path, "example", "1", python=">=3.13" if failure == "python" else ">=3.9")
    if failure == "platform":
        wheel.rename(wheel.with_name("example-1-cp313-cp313-win_amd64.whl"))
    elif failure == "duplicate":
        constraints.write_text("example==1\nExample==1\n")
    with pytest.raises(ValueError, match="Requires-Python|incompatible|duplicate"):
        build_lock(constraints, tmp_path)


def test_vendored_metadata_is_not_confused_with_the_selected_wheel_metadata(tmp_path):
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("example==1\n")
    wheel = _wheel(tmp_path, "example", "1")
    with zipfile.ZipFile(wheel, "a") as archive:
        archive.writestr("example/_vendor/other-9.dist-info/METADATA", "Name: other\nVersion: 9\n")
    assert "example==1" in build_lock(constraints, tmp_path)


@pytest.mark.parametrize("failure", ["wrong-tags", "missing-wheel", "wrong-dist-info"])
def test_wheel_headers_and_dist_info_must_match_the_selected_filename(tmp_path, failure):
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("example==1\n")
    path = tmp_path / "example-1-py3-none-any.whl"
    prefix = "unrelated-9" if failure == "wrong-dist-info" else "example-1"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(prefix + ".dist-info/METADATA", "Name: example\nVersion: 1\n")
        if failure != "missing-wheel":
            tag = "cp311-cp311-linux_x86_64" if failure == "wrong-tags" else "py3-none-any"
            archive.writestr(prefix + ".dist-info/WHEEL", "Wheel-Version: 1.0\nTag: " + tag + "\n")
    with pytest.raises(ValueError, match="WHEEL|dist-info directory identity"):
        build_lock(constraints, tmp_path)


def test_reviewed_windows_typing_pin_has_the_official_exact_wheel_hash():
    constraints = (ROOT / "constraints-release.txt").read_text()
    lock = (ROOT / "requirements-release-hashed.txt").read_text()
    assert "typing-extensions==4.16.0\n" in constraints
    assert "typing-extensions==4.16.0 \\\n    --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8" in lock


def test_release_workflow_requires_committed_hash_lock() -> None:
    constraints = {
        line.strip().split("==", 1)[0].casefold().replace("_", "-")
        for line in (ROOT / "constraints-release.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    lock = (ROOT / "requirements-release-hashed.txt").read_text(encoding="utf-8")
    locked = {
        line.split("==", 1)[0].casefold().replace("_", "-")
        for line in lock.splitlines()
        if "==" in line and not line.lstrip().startswith("#")
    }
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
        encoding="utf-8"
    )

    assert locked == constraints
    requirement_blocks = []
    for block in lock.split("\n\n"):
        pins = [
            line
            for line in block.splitlines()
            if "==" in line and not line.lstrip().startswith("#")
        ]
        if not pins:
            continue
        assert len(pins) == 1
        hashes = [
            line.strip().removeprefix("--hash=sha256:").removesuffix(" \\")
            for line in block.splitlines()
            if line.strip().startswith("--hash=sha256:")
        ]
        assert hashes
        assert all(len(digest) == 64 for digest in hashes)
        assert all(set(digest) <= set("0123456789abcdef") for digest in hashes)
        requirement_blocks.append(block)
    assert len(requirement_blocks) == len(constraints)
    assert lock.count("--hash=sha256:") >= len(constraints)
    assert "--require-hashes --no-deps" in workflow
    assert "-r requirements-release-hashed.txt" in workflow
    assert "--no-build-isolation --no-deps ." in workflow


def test_windows_pip_bootstrap_is_exact_hash_locked_and_ordered() -> None:
    bootstrap = (ROOT / "requirements-bootstrap-pip.txt").read_text(
        encoding="utf-8"
    )
    main_lock = (ROOT / "requirements-release-hashed.txt").read_text(
        encoding="utf-8"
    )
    constraints = (ROOT / "constraints-release.txt").read_text(encoding="utf-8")
    pin = f"pip=={PIP_BOOTSTRAP_VERSION}"
    digest = f"--hash=sha256:{PIP_BOOTSTRAP_SHA256}"

    assert "--only-binary=:all:" in bootstrap
    assert bootstrap.count(pin) == 1
    assert bootstrap.count(digest) == 1
    assert bootstrap.count("--hash=sha256:") == 1
    assert f"{pin} \\" in main_lock
    assert digest in main_lock
    assert f"{pin}\n" in constraints

    launcher = (ROOT / "start-angerona.bat").read_text(encoding="utf-8")
    supervisor = (ROOT / "tools" / "Invoke-AngeronaSourceStartup.ps1").read_text(encoding="utf-8")
    assert "verify_startup_recovery_bundle.ps1" in launcher
    verifier = (ROOT / "tools" / "verify_startup_recovery_bundle.ps1").read_text(encoding="utf-8")
    assert "Invoke-AngeronaSourceStartup.ps1" in verifier
    assert "-RunSupervisor" in launcher
    assert "Invoke-AngeronaStartupRepair.ps1" in supervisor
    assert "pip install --upgrade" not in launcher.casefold()

    installer = (ROOT / "Install-Angerona.bat").read_text(encoding="utf-8")
    assert 'call "%~dp0start-angerona.bat" --source-setup' in installer

    repair = (ROOT / "Repair-Angerona-Python.ps1").read_text(encoding="utf-8")
    bootstrap_install = repair.rindex(
        "(Join-Path $root 'requirements-bootstrap-pip.txt')"
    )
    dependency_install = repair.rindex(
        "(Join-Path $root 'requirements-release-hashed.txt')"
    )
    assert bootstrap_install < dependency_install
    assert "--require-hashes --no-deps" in repair
    assert f"m.version('pip') == '{PIP_BOOTSTRAP_VERSION}'" in repair

    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
        encoding="utf-8"
    )
    assert workflow.index("-r requirements-bootstrap-pip.txt") < workflow.index(
        "-r requirements-release-hashed.txt"
    )
    assert "--require-hashes --no-deps" in workflow


def test_release_workflow_does_not_build_candidate_controlled_inno_setup() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
        encoding="utf-8"
    )

    for forbidden in (
        "innosetup-6.7.1.exe",
        "Get-FileHash -Algorithm SHA256 $innoInstaller",
        "Join-Path $innoDir 'ISCC.exe'",
        "win64-migration-setup",
    ):
        assert forbidden not in workflow
    assert "prepared-windows-publisher-request" in workflow
    assert "finalized-windows-release-assets" in workflow


def test_unelevated_source_bootstrap_has_no_unhashed_dependency_path() -> None:
    launcher = (ROOT / "start-angerona.bat").read_text(encoding="utf-8")
    source = (ROOT / "tools" / "Invoke-AngeronaSourceStartup.ps1").read_text(encoding="utf-8")
    text = (ROOT / "Repair-Angerona-Python.ps1").read_text(encoding="utf-8")

    assert "--require-hashes --no-deps" in text
    assert "requirements-release-hashed.txt" in text
    assert "'--no-build-isolation', '--no-deps', '-e'" in text
    assert "srt-0.0.0+angerona.1-py3-none-any.whl" in text
    assert "verify_startup_recovery_bundle.ps1" in launcher
    assert "-RunSupervisor" in launcher
    assert "'-FailureCategory', $Category, '-Attempt', '1'" in source
    assert "-c constraints-release.txt" not in text
    assert "-r requirements.txt" not in text
    assert "--upgrade \"pip==" not in text
    assert "--no-deps \"vosk==" not in text
    assert "sys.version_info[:2] == (3, 12)" in source
    assert "sysconfig.get_platform() == 'win-amd64'" in source


def test_source_installer_is_an_unelevated_exact_setup_delegate() -> None:
    installer = (ROOT / "Install-Angerona.bat").read_text(encoding="utf-8")
    launcher = (ROOT / "start-angerona.bat").read_text(encoding="utf-8")

    assert 'call "%~dp0start-angerona.bat" --source-setup' in installer
    source = (ROOT / "tools" / "Invoke-AngeronaSourceStartup.ps1").read_text(encoding="utf-8")
    assert "verify_startup_recovery_bundle.ps1" in launcher
    assert "-RunSupervisor" in launcher
    assert "-SetupOnly" in launcher
    assert "sys.version_info[:2] == (3, 12)" in source
    assert "sysconfig.get_platform() == 'win-amd64'" in source
    for text in (installer, launcher):
        lowered = text.casefold()
        assert "-verb runas" not in lowered
        assert "net.exe\" session" not in lowered
        assert "--scope machine" not in lowered


def test_posix_manifest_rejects_a_one_byte_wheel_mutation(tmp_path: Path) -> None:
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("Example-Pkg==1.2.3\n", encoding="utf-8")
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    artifact = _wheel(wheelhouse, "example_pkg", "1.2.3")
    selected = select_artifacts(constraints, wheelhouse)
    lock_path = tmp_path / "lock.txt"
    manifest_path = tmp_path / "manifest.json"
    lock_path.write_text(build_posix_lock("linux-x86_64", selected), encoding="utf-8")
    manifest_path.write_text(
        build_manifest("linux-x86_64", selected), encoding="utf-8"
    )

    assert verify_wheelhouse(
        manifest_path, lock_path, wheelhouse, "linux-x86_64"
    ) == 1
    artifact.write_bytes(artifact.read_bytes() + b"x")
    with pytest.raises(ValueError, match="size mismatch"):
        verify_wheelhouse(manifest_path, lock_path, wheelhouse, "linux-x86_64")


def test_posix_lock_checks_dependencies_for_the_target_and_rejects_missing_mac_wheels(tmp_path):
    shared = tmp_path / "constraints-posix-release.txt"
    mac = tmp_path / "constraints-macos-release.txt"
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    shared.write_text("parent==1\n", encoding="utf-8")
    mac.write_text("", encoding="utf-8")
    _wheel(wheels, "parent", "1", requires=(
        'mac-helper>=1; sys_platform == "darwin" and platform_release >= "24.0"',
        'unrelated; sys_platform == "win32"',
    ))
    assert len(select_artifacts(shared, wheels, target="linux-x86_64")) == 1
    with pytest.raises(ValueError, match="missing target dependency mac-helper"):
        select_artifacts(shared, wheels, target="macos-arm64")
    mac.write_text("mac-helper==1\n", encoding="utf-8")
    _wheel(wheels, "mac_helper", "1")
    assert len(select_artifacts(shared, wheels, target="macos-arm64")) == 2
    with pytest.raises(ValueError, match="unreviewed extra"):
        select_artifacts(shared, wheels, target="linux-x86_64")


def test_each_posix_target_has_an_exact_complete_artifact_lock() -> None:
    def pin_set(filename: str) -> set[str]:
        return {
            line.strip()
            for line in (ROOT / filename).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }

    shared = pin_set("constraints-posix-release.txt")
    mac = pin_set("constraints-macos-release.txt")
    assert pin_set("requirements-posix-release.in") <= shared
    assert {"hypothesis==6.163.0", "blake3==1.0.11", "typing-extensions==4.16.0"} <= shared
    assert {"macholib", "pyobjc", "pyobjc-core"} <= {pin.split("==")[0] for pin in mac}
    lock_root = ROOT / "release" / "locks" / "posix"
    for target in ("linux-x86_64", "macos-arm64"):
        pins = shared | mac if target == "macos-arm64" else shared
        lock = (lock_root / f"{target}.txt").read_text(encoding="utf-8")
        locked = {
            line.split()[0]
            for line in lock.splitlines()
            if "==" in line and not line.lstrip().startswith("#")
        }
        manifest = json.loads(
            (lock_root / f"{target}.manifest.json").read_text(encoding="utf-8")
        )
        artifacts = manifest["artifacts"]
        assert {f"{item['name']}=={item['version']}" for item in artifacts} == pins

        assert locked == pins
        assert manifest["target"] == target
        assert manifest["python"] == "cp312"
        assert len(artifacts) == len(pins)
        assert len({item["filename"] for item in artifacts}) == len(pins)
        assert len({item["sha256"] for item in artifacts}) == len(pins)
        assert lock.count("--hash=sha256:") == len(pins)
        assert {item["sha256"] for item in artifacts} == {
            line.rsplit(":", 1)[1].strip()
            for line in lock.splitlines()
            if "--hash=sha256:" in line
        }


def test_posix_release_job_is_independently_hash_locked() -> None:
    import yaml

    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["build-posix"]
    scripts = [step.get("run", "") for step in job["steps"]]
    names = [step.get("name", "") for step in job["steps"]]
    combined = "\n".join(scripts)

    assert "release/locks/posix/${{ matrix.artifact }}.txt" in combined
    assert "--only-binary=:all:" in combined
    assert "--require-hashes --no-deps -r \"$lock\"" in combined
    assert "tools/verify_wheelhouse.py" in combined
    assert "--no-index --find-links \"$wheelhouse\"" in combined
    assert "--no-build-isolation --no-deps ." in combined
    assert "pip install --upgrade" not in combined
    assert "pip install --constraint" not in combined
    assert names.index("Download and verify locked platform wheels") < names.index(
        "Install verified platform dependencies offline"
    )


def test_posix_source_installer_is_independently_hash_locked() -> None:
    installer = (ROOT / "install-angerona.sh").read_text(encoding="utf-8")

    assert "linux-x86_64" in installer
    assert "macos-arm64" in installer
    assert "--build-intel-crypto" in installer
    assert "macos-x86_64-base" in installer
    assert "tools/build_macos_intel_crypto.py" in installer
    assert "tools/build_macos_intel_yara.py" in installer
    assert "tools/prepare_unsupported_macos_lock.py" in installer
    assert "--unsupported-macos-dev" in installer
    assert "sys.version_info[:2] != (3, 12)" in installer
    assert "--only-binary=:all: --require-hashes --no-deps" in installer
    assert "tools/verify_wheelhouse.py" in installer
    assert '--no-index --find-links "$WHEELHOUSE" --require-hashes --no-deps' in installer
    assert '--no-build-isolation --no-deps \\\n    -e "$ROOT"' in installer
    assert "--constraint" not in installer
    assert "pip install --upgrade" not in installer
    assert installer.index("tools/verify_wheelhouse.py") < installer.index(
        '"$VENV/bin/python" -m pip install'
    )


def test_local_build_backend_is_exact_pinned() -> None:
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10 test lane
        import tomli as tomllib

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    backend_pins = project["build-system"]["requires"]
    assert [pin.split("==", 1)[0] for pin in backend_pins] == [
        "setuptools",
        "wheel",
    ]
    assert all(pin.count("==") == 1 for pin in backend_pins)
    assert all(not any(marker in pin for marker in (">", "<", "~=", "!=", ","))
               for pin in backend_pins)
    for source in (
        "constraints-release.txt",
        "constraints-posix-release.txt",
        "requirements-posix-release.in",
    ):
        lines = (ROOT / source).read_text(encoding="utf-8").splitlines()
        source_pins = [
            line.strip()
            for line in lines
            if line.strip().split("==", 1)[0] in {"setuptools", "wheel"}
        ]
        assert source_pins == backend_pins
