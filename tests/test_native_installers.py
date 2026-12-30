from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tarfile

import pytest

from tools import build_macos_intel_crypto as intel
from tools import build_macos_intel_yara as yara
from tools import check_native_gui as gui_probe
from tools import posix_install_support as support
from tools import prepare_unsupported_macos_lock as ventura_lock

ROOT = Path(__file__).resolve().parents[1]


def _available_posix_shell() -> str:
    if os.name == "nt":
        git = shutil.which("git")
        if git:
            for parent in tuple(Path(git).parents)[:3]:
                candidate = parent / "bin/bash.exe"
                if candidate.is_file():
                    return str(candidate)
        pytest.skip("Git Bash is required for the native shell regression on Windows")
    return "/bin/sh"


@pytest.mark.parametrize("architecture", ["arm64", "x86_64"])
@pytest.mark.parametrize("custom_data", [False, True])
def test_macos_installer_keeps_application_support_paths_in_one_argument(tmp_path: Path, architecture: str, custom_data: bool) -> None:
    """Execute real installer setup; stop before its first directory mutation."""
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    scripts = {
        "uname": 'case "$1" in -s) printf "Darwin\\n" ;; -m) printf "%s\\n" "$TEST_ARCH" ;; *) exit 2 ;; esac',
        "id": 'printf "1000\\n"',
        "sw_vers": 'printf "15.0\\n"',
        "python3.12": "exit 0",
        "mkdir": 'printf "%s\\0" "$@" > "$TEST_CAPTURE"\nexit 72',
    }
    for name, script in scripts.items():
        entry = fake / name
        entry.write_text("#!/bin/sh\n" + script + "\n", encoding="utf-8", newline="\n")
        entry.chmod(0o700)
    driver = r'''
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) fixture=$(cygpath -u "$1"); installer=$(cygpath -u "$2") ;;
    *) fixture=$1; installer=$2 ;;
esac
export PATH="$fixture/fake-bin:$PATH"
export HOME="$fixture/User space"
export PYTHON="$fixture/fake-bin/python3.12"
export TEST_CAPTURE="$fixture/captured-arguments"
unset ANGERONA_DATA
if [ "$TEST_CUSTOM_DATA" = 1 ]; then
    export ANGERONA_DATA="$fixture/Custom data folder"
fi
exec /bin/sh "$installer" --no-autostart --build-intel-crypto
'''
    env = dict(os.environ, TEST_ARCH=architecture, TEST_CUSTOM_DATA="1" if custom_data else "0")
    result = subprocess.run([_available_posix_shell(), "-c", driver, "fixture", str(tmp_path), str(ROOT / "install-angerona.sh")], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 72, result.stderr
    arguments = (tmp_path / "captured-arguments").read_bytes().decode().split("\0")[:-1]
    assert len(arguments) == 4 and arguments[0] == "-p"
    assert arguments[1].endswith("/User space/Library/Application Support/Angerona/runtime")
    expected_data = "/Custom data folder" if custom_data else "/User space/Library/Application Support/Angerona"
    assert arguments[2].endswith(expected_data)
    assert arguments[3].endswith("/User space/.local/bin")
    assert not (tmp_path / "User space").exists()  # All filesystem writes were intercepted.


@pytest.mark.parametrize("purge", [False, True])
def test_macos_uninstaller_passes_whole_paths_to_inert_removal(tmp_path: Path, purge: bool) -> None:
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    for name, script in {
        "uname": 'printf "Darwin\\n"',
        "rm": 'printf "%s\\0" "$@" >> "$TEST_CAPTURE"',
    }.items():
        entry = fake / name
        entry.write_text("#!/bin/sh\n" + script + "\n", encoding="utf-8", newline="\n")
        entry.chmod(0o700)
    driver = r'''
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) fixture=$(cygpath -u "$1"); uninstaller=$(cygpath -u "$2") ;;
    *) fixture=$1; uninstaller=$2 ;;
esac
export PATH="$fixture/fake-bin:$PATH"
export HOME="$fixture/User space"
export TEST_CAPTURE="$fixture/captured-arguments"
unset ANGERONA_DATA
if [ "$TEST_PURGE" = 1 ]; then
    exec /bin/sh "$uninstaller" --purge-data
fi
exec /bin/sh "$uninstaller"
'''
    env = dict(os.environ, TEST_PURGE="1" if purge else "0")
    result = subprocess.run([_available_posix_shell(), "-c", driver, "fixture", str(tmp_path), str(ROOT / "uninstall-angerona.sh")], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    arguments = (tmp_path / "captured-arguments").read_bytes().decode().split("\0")[:-1]
    assert any(value.endswith("/User space/Library/Application Support/Angerona/runtime") for value in arguments)
    data_targets = [value for value in arguments if value.endswith("/User space/Library/Application Support/Angerona")]
    assert len(data_targets) == int(purge)


def test_launcher_round_trips_shell_metacharacters_without_evaluation() -> None:
    value = "/Users/A 'quoted' $USER `touch marker` %name\\folder"
    payload = support.shell_launcher(value + "/python", value, value + "/data", setup=True)
    commands = [shlex.split(line) for line in payload.splitlines()[1:]]
    assert commands == [
        ["export", "ANGERONA_HOME=" + value],
        ["export", "ANGERONA_DATA=" + value + "/data"],
        ["cd", value, "||", "exit", "1"],
        ["exec", value + "/python", "-m", "angerona", "--setup", "$@"],
    ]
    assert '`touch marker`' in payload  # retained literal path text, inside shell quotes


def test_unsupported_macos_launcher_keeps_visible_development_marker() -> None:
    payload = support.shell_launcher(
        "/runtime/python", "/source", "/data", unsupported_macos_dev=True
    )
    assert "export ANGERONA_UNSUPPORTED_MACOS_DEV=1" in payload
    assert "unsupported macOS developer/Observe build" in payload
    assert "Protect authority is not claimed" in payload


@pytest.mark.parametrize("value", ["/tmp/a\nb", "/tmp/a\rb", "/tmp/a\x00b", ""])
def test_launcher_rejects_control_characters(value: str) -> None:
    with pytest.raises(ValueError):
        support.shell_launcher("/python", value, "/data")


def test_systemd_path_does_not_expand_specifiers_or_environment() -> None:
    value = '/tmp/quoted "a"/$HOME/%h'
    assert support.systemd_argument(value, command=True) == '"/tmp/quoted \\"a\\"/$$HOME/%%h"'
    assert support.systemd_argument(value) == '"/tmp/quoted \\"a\\"/$HOME/%%h"'
    assert "%%h" in support.desktop_argument(value)
    assert "\\\\$HOME" in support.desktop_argument(value)


def test_cleanup_cannot_remove_runtime_or_sibling(tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    previous = runtime / "venv"
    previous.mkdir()
    (previous / "keep").write_text("old runtime")
    sibling = tmp_path / "install.outside"
    sibling.mkdir()
    for target in (runtime, previous, sibling):
        with pytest.raises(ValueError):
            support.remove_staging(runtime, target)
    stage = runtime / "install.fixture"
    stage.mkdir()
    (stage / "incomplete").write_text("new")
    support.remove_staging(runtime, stage)
    assert not stage.exists()
    assert (previous / "keep").read_text() == "old runtime"


def test_publish_validates_all_paths_before_replacing_working_launcher(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    runtime = tmp_path / "runtime"
    stage = runtime / "install.fixture"
    (stage / "venv/bin").mkdir(parents=True)
    (stage / "venv/bin/python").write_text("interpreter")
    launcher = tmp_path / ".local/bin/angerona"
    launcher.parent.mkdir(parents=True)
    launcher.write_text("old working launcher")
    with pytest.raises(ValueError):
        support.publish(tmp_path, runtime, stage, Path("/bad\npath"), "Linux")
    assert launcher.read_text() == "old working launcher"
    support.publish(tmp_path, runtime, stage, tmp_path / "data", "Darwin")
    assert str(stage).replace("\\", "") in launcher.read_text().replace("\\", "")
    assert (tmp_path / "Applications/Angerona.command").is_file()


def test_exact_intel_base_lock_omits_only_separately_built_crypto() -> None:
    base = ROOT / "release/locks/posix/source"
    arm = json.loads((base / "macos-arm64.manifest.json").read_text())
    intel_base = json.loads((base / "macos-x86_64-base.manifest.json").read_text())
    names = lambda document: {entry["name"].casefold(): entry["version"] for entry in document["artifacts"]}
    expected = names(arm)
    assert expected.pop("cryptography") == "50.0.0"
    assert names(intel_base) == expected
    assert intel_base["target"] == "macos-x86_64-base"
    hashes = {line.strip().split(":", 1)[1] for line in (base / "macos-x86_64-base.txt").read_text().splitlines() if "--hash=sha256:" in line}
    assert hashes == {entry["sha256"] for entry in intel_base["artifacts"]}


def test_ventura_development_lock_omits_only_locally_built_yara(tmp_path: Path) -> None:
    base = ROOT / "release/locks/posix/source"
    output_lock = tmp_path / "ventura.txt"
    output_manifest = tmp_path / "ventura.manifest.json"
    count = ventura_lock.derive(
        base / "macos-x86_64-base.txt",
        base / "macos-x86_64-base.manifest.json",
        output_lock,
        output_manifest,
    )
    source = json.loads((base / "macos-x86_64-base.manifest.json").read_text())
    derived = json.loads(output_manifest.read_text())
    assert derived["target"] == "macos-x86_64-ventura-dev"
    assert count == len(source["artifacts"]) - 1 == len(derived["artifacts"])
    removed = [
        item for item in source["artifacts"] if item not in derived["artifacts"]
    ]
    assert removed == [ventura_lock.YARA_ARTIFACT]
    assert "yara-x==" not in output_lock.read_text().casefold()
    assert output_lock.read_text().count("--hash=sha256:") == count


def _archive(path: Path, members: list[tuple[str, bytes, bytes]]) -> None:
    with tarfile.open(path, "w:gz") as stream:
        for name, payload, kind in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(payload)
            if kind == tarfile.SYMTYPE:
                info.linkname = "../../outside"
            stream.addfile(info, io.BytesIO(payload))


@pytest.mark.parametrize("name,kind", [("../outside", tarfile.REGTYPE), ("/outside", tarfile.REGTYPE), ("cryptography-50.0.0/link", tarfile.SYMTYPE)])
def test_source_extraction_rejects_escapes_and_links(tmp_path: Path, name: str, kind: bytes) -> None:
    path = tmp_path / "source.tar.gz"
    _archive(path, [(name, b"bad", kind)])
    with pytest.raises(ValueError, match="unsafe member"):
        intel.unpack_source(path, tmp_path / "source")
    assert not (tmp_path / "outside").exists()


def test_yara_source_extraction_rejects_links(tmp_path: Path) -> None:
    path = tmp_path / "source.tar.gz"
    _archive(path, [(yara.ROOT_NAME + "/link", b"bad", tarfile.SYMTYPE)])
    with pytest.raises(ValueError, match="unsafe member"):
        yara.unpack_source(path, tmp_path / "source")


def test_pinned_fetch_rejects_changed_bytes_before_they_execute(tmp_path: Path, monkeypatch) -> None:
    class Response(io.BytesIO):
        url = "https://files.pythonhosted.org/reviewed"
    monkeypatch.setattr(intel.urllib.request, "urlopen", lambda *a, **k: Response(b"changed"))
    item = {"filename": "source.tar.gz", "url": "https://files.pythonhosted.org/reviewed", "size": 7, "sha256": hashlib.sha256(b"trusted").hexdigest()}
    with pytest.raises(ValueError, match="SHA-256"):
        intel.fetch_pinned(item, tmp_path)


def test_build_environment_ignores_injected_compiler_and_index_settings(tmp_path: Path, monkeypatch) -> None:
    for key in ("RUSTC_WRAPPER", "RUSTFLAGS", "CARGO_HOME", "PIP_INDEX_URL", "PYTHONPATH", "OPENSSL_DIR"):
        monkeypatch.setenv(key, "attacker-controlled")
    env = intel.build_environment(tmp_path, tmp_path / "openssl")
    assert "RUSTC_WRAPPER" not in env and "RUSTFLAGS" not in env
    assert "PIP_INDEX_URL" not in env and "PYTHONPATH" not in env
    assert env["CARGO_HOME"] == str(tmp_path / "cargo")
    assert env["CARGO_BUILD_JOBS"] == "2"
    assert env["OPENSSL_STATIC"] == "1"


def test_ventura_build_environments_are_explicit_and_isolated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("RUSTFLAGS", "attacker-controlled")
    monkeypatch.setenv("RUSTUP_HOME", str(tmp_path / "reviewed-rustup"))
    crypto = intel.build_environment(tmp_path, tmp_path / "openssl", "13.0")
    yara_env = yara.build_environment(tmp_path)
    assert crypto["MACOSX_DEPLOYMENT_TARGET"] == "13.0"
    assert yara_env["MACOSX_DEPLOYMENT_TARGET"] == "13.0"
    assert "RUSTFLAGS" not in crypto and "RUSTFLAGS" not in yara_env
    assert crypto["RUSTUP_HOME"] == yara_env["RUSTUP_HOME"]


def test_linux_gui_probe_reports_the_missing_native_library(monkeypatch) -> None:
    def load(name: str):
        if name == "libxcb-cursor.so.0":
            raise OSError("not installed")
        return object()
    monkeypatch.setattr(gui_probe.ctypes, "CDLL", load)
    assert gui_probe.missing_linux_libraries() == ["libxcb-cursor.so.0"]


@pytest.mark.parametrize("manager,expected", [("apt-get", "libxcb-cursor0"), ("dnf", "xcb-util-cursor")])
def test_linux_prerequisite_install_uses_fixed_package_arguments(monkeypatch, manager: str, expected: str) -> None:
    monkeypatch.setattr(gui_probe.shutil, "which", lambda name: "/usr/bin/" + name if name == manager else None)
    commands = gui_probe.package_commands(noninteractive=True)
    assert commands[-1][:3] == ["sudo", manager, "install"]
    assert expected in commands[-1]
    assert "-y" in commands[-1]
    assert not any(";" in item or "$" in item for item in commands[-1])


def test_linux_prerequisite_check_does_not_install_without_explicit_request(monkeypatch, capsys) -> None:
    monkeypatch.setattr(gui_probe.sys, "platform", "linux")
    monkeypatch.setattr(gui_probe, "missing_linux_libraries", lambda: ["libxcb-cursor.so.0"])
    monkeypatch.setattr(gui_probe, "package_commands", lambda **kwargs: [["sudo", "apt-get", "install", "libxcb-cursor0"]])
    monkeypatch.setattr(gui_probe.subprocess, "run", lambda *args, **kwargs: pytest.fail("readiness check tried to install packages"))
    assert gui_probe.check_system_libraries() == 3
    assert "sudo apt-get install libxcb-cursor0" in capsys.readouterr().err


def test_gui_probe_runs_bounded_isolated_offscreen_child(monkeypatch) -> None:
    monkeypatch.setenv("QT_PLUGIN_PATH", "injected-plugin-path")
    monkeypatch.setenv("PYTHONPATH", "injected-python-path")
    seen = {}
    def run(command, **kwargs):
        seen.update(command=command, **kwargs)
        return subprocess.CompletedProcess(command, 0, '{"rendered":true}', "")
    monkeypatch.setattr(gui_probe.subprocess, "run", run)
    assert gui_probe.check_gui() == 0
    assert "-I" in seen["command"] and seen["command"][-1] == "--qt-child"
    assert seen["timeout"] == 40
    assert seen["env"]["QT_QPA_PLATFORM"] == "offscreen"
    assert "QT_PLUGIN_PATH" not in seen["env"] and "PYTHONPATH" not in seen["env"]


def test_gui_render_probe_accepts_retina_pixel_dimensions() -> None:
    from types import SimpleNamespace
    image = SimpleNamespace(isNull=lambda: False, devicePixelRatio=lambda: 2.0, width=lambda: 600, height=lambda: 140)
    assert gui_probe.rendered_size_matches(image, 300, 70)
    assert not gui_probe.rendered_size_matches(image, 600, 140)


def test_aborted_gui_child_is_an_install_failure(monkeypatch, capsys) -> None:
    monkeypatch.setattr(gui_probe.subprocess, "run", lambda command, **kwargs: subprocess.CompletedProcess(command, -6, "", "Qt plugin initialization failed"))
    monkeypatch.setattr(gui_probe, "check_system_libraries", lambda: 3)
    assert gui_probe.check_gui() == 3
    assert "previous runtime is unchanged" in capsys.readouterr().err


def test_native_ci_and_installer_gate_launchers_on_real_gui_probe() -> None:
    installer = (ROOT / "install-angerona.sh").read_text()
    assert installer.index('"$VENV/bin/python" "$ROOT/tools/check_native_gui.py"') < installer.index('posix_install_support.py" publish')
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "Install runtime and render an offscreen QApplication" in workflow
    assert "check_native_gui.py --install-system-libraries --yes" in workflow


def test_macos_quickstart_keeps_one_session_for_supported_prerequisites() -> None:
    launcher = (ROOT / "tools" / "native-quickstart.sh").read_text(encoding="utf-8")
    assert "x-apple.systempreferences:com.apple.Software-Update-Settings.extension" in launcher
    assert "Angerona did not install or change this Mac" in launcher
    assert "wait_for_macos_prerequisite command-line-tools 'Apple Command Line Tools'" in launcher
    assert "wait_for_macos_prerequisite homebrew 'Homebrew from its official guide'" in launcher
    assert "Install Homebrew using its official instructions, then run this launcher again" not in launcher
    assert launcher.index("xcode-select --install") < launcher.index(
        "wait_for_macos_prerequisite command-line-tools 'Apple Command Line Tools'"
    )
    assert "unsupported Intel Ventura developer build" in launcher
    assert "find_intel_prerequisites" in launcher
    assert "--unsupported-macos-dev" in launcher


@pytest.mark.skipif(os.name == "nt", reason="native shell fixture runs in Linux/macOS CI")
def test_failed_download_preserves_existing_runtime_and_launcher(tmp_path: Path) -> None:
    """Execute the installer through a deliberate download failure, without networking."""
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    scripts = {
        "uname": 'case "$1" in -s) printf "Linux\\n" ;; -m) printf "x86_64\\n" ;; *) exit 2 ;; esac',
        "id": "printf '1000\\n'",
        "python3.12": "case \"$*\" in *'pip download'*) exit 71 ;; *'posix_install_support.py'*) exec \"$REAL_PYTHON\" \"$@\" ;; esac\nexit 0",
    }
    for name, script in scripts.items():
        entry = fake / name
        entry.write_text("#!/bin/sh\n" + script + "\n")
        entry.chmod(0o700)
    runtime = tmp_path / ".local/share/angerona"
    old = runtime / "venv"
    old.mkdir(parents=True)
    (old / "keep").write_text("previous runtime")
    launcher = tmp_path / ".local/bin/angerona"
    launcher.parent.mkdir(parents=True)
    launcher.write_text("working")
    env = dict(os.environ, HOME=str(tmp_path), PATH=str(fake) + os.pathsep + os.environ["PATH"], PYTHON=str(fake / "python3.12"), REAL_PYTHON=shutil.which("python3") or "python3")
    for key in ("XDG_DATA_HOME", "XDG_STATE_HOME", "ANGERONA_DATA"):
        env.pop(key, None)
    result = subprocess.run(["/bin/sh", str(ROOT / "install-angerona.sh"), "--no-autostart"], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 71, result.stderr
    assert (old / "keep").read_text() == "previous runtime"
    assert launcher.read_text() == "working"
    assert not list(runtime.glob("install.*"))
    assert not (runtime / ".install-lock").exists()


@pytest.mark.skipif(os.name == "nt", reason="Native POSIX checkout and interpreter paths")
def test_desktop_launcher_resolves_checkout_helpers_from_unrelated_directory(tmp_path):
    import sys

    root = tmp_path / "Angerona's source"
    outside = tmp_path / "outside"
    data = tmp_path / "User Data"
    root.mkdir()
    outside.mkdir()
    (outside / "angerona.py").write_text("raise AssertionError('wrong module')", encoding="utf-8")
    (root / "angerona.py").write_text(
        "import os, sys\nfrom pathlib import Path\n"
        "assert Path.cwd() == Path(os.environ['ANGERONA_HOME']).resolve()\n"
        "assert sys.argv[1:] == ['--setup', 'one value']\n"
        "print(os.environ['ANGERONA_DATA'])\n", encoding="utf-8")
    launcher = support.shell_launcher(sys.executable, str(root), str(data), setup=True)
    result = subprocess.run(["/bin/sh", "-c", launcher, "launcher", "one value"], cwd=outside,
                            capture_output=True, text=True, check=True)
    assert result.stdout.strip() == str(data)
