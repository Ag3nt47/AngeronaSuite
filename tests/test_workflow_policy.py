from pathlib import Path
import re

import yaml

from tools.validate_workflow_policy import validate


def test_repository_workflows_follow_security_policy():
    root = Path(__file__).resolve().parents[1]
    assert validate(root) == []


def test_apple_silicon_runs_both_gates_in_one_allocation():
    root = Path(__file__).resolve().parents[1]
    jobs = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    smoke = jobs["platform-smoke"]
    native = jobs["native-source-install"]
    assert {row["platform"] for row in smoke["strategy"]["matrix"]["include"]} == {"linux", "windows"}
    assert sorted(native["strategy"]["matrix"]["os"]) == ["macos-15-intel", "macos-26", "ubuntu-24.04"]
    assert native["runs-on"] == "${{ matrix.os }}"
    assert not native.get("continue-on-error")
    assert not any(step.get("continue-on-error") for step in native["steps"])
    steps = {step["name"]: step for step in native["steps"] if "name" in step}
    arch = steps["Verify Apple Silicon runner and Python"]
    assert arch["if"] == "matrix.os == 'macos-26'"
    assert '"$RUNNER_ARCH" = ARM64' in arch["run"] and "platform.machine()" in arch["run"]
    contract = steps["macos-arm64 platform contract"]
    assert "matrix.os == 'macos-26'" in contract["if"]
    assert ".[macos,ugcap]" in contract["run"] and "compileall" in contract["run"]
    # Future additions to the platform gate must also run on Apple Silicon.
    reference = next(step["run"] for step in smoke["steps"]
                     if step.get("name") == "Exercise platform contracts and packaging policy")
    suites = r"tests/test_\w+\.py"
    assert set(re.findall(suites, contract["run"])) == set(re.findall(suites, reference))
    install = steps["Install runtime and render an offscreen QApplication"]
    assert "if" not in install and "sh install-angerona.sh --no-autostart" in install["run"]
    runtime = steps["Check Flow and macOS Observe modules in the freshly installed runtime"]
    assert "if" not in runtime and '"$py" -I' in runtime["run"]
    assert '"$py" tools/benchmark_blood_flow.py' in runtime["run"]
    benchmark = steps["Compare native Blood with the portable guest and Python"]
    assert "runner.arch == 'ARM64'" in benchmark["if"]
    assert '"$FLOW_PYTHON" tools/benchmark_native_blood.py' in benchmark["run"]


def test_validator_rejects_dangerous_trigger_and_unpinned_action(tmp_path):
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "bad.yml").write_text(
        """name: bad
on:
  pull_request_target:
permissions:
  contents: read
concurrency:
  group: bad
jobs:
  bad:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: owner/action@main
""", encoding="utf-8")
    errors = validate(tmp_path)
    assert any("pull_request_target" in item for item in errors)
    assert any("not SHA-pinned" in item for item in errors)


def test_validator_requires_oidc_for_published_scorecard_results(tmp_path):
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "scorecard.yml").write_text(
        """name: scorecard
on:
  push:
permissions:
  contents: read
concurrency:
  group: scorecard
jobs:
  scorecard:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: ossf/scorecard-action@1111111111111111111111111111111111111111
        with:
          publish_results: true
""",
        encoding="utf-8",
    )

    errors = validate(tmp_path)

    assert any("requires id-token: write" in item for item in errors)
