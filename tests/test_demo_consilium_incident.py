"""Regression checks for the standalone, offline Consilium exercise."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from tools import demo_consilium_incident as demo


@pytest.fixture(scope="module")
def receipt():
    # Keep the offscreen prompt and all its fixtures out of the test process.
    result = subprocess.run([sys.executable, "-I", demo.__file__], check=True, timeout=30,
                            capture_output=True, text=True)
    assert demo.CANARY not in result.stdout
    assert "ANGERONA_CONSILIUM_SESSION" not in result.stdout
    return json.loads(result.stdout)


def test_approval_only_shares_a_bounded_aggregate(receipt):
    assert receipt["request_parser"] == "contract only"
    assert receipt["protocol"] == "2025-11-25"
    assert receipt["canary_and_session_absent_from_rpc"] is True
    assert receipt["analysis"] == {
        "verdict": "review_active_signals", "advisory_only": True,
        "interval_seconds": 600, "window": 32,
        "by_disposition": {"active": 1, "exposure": 1, "health": 1},
        "by_severity": {"HIGH": 2, "CRITICAL": 1},
        "coverage": {
            "scope": "current_bus_tail", "examined": 5, "verified": 4, "invalid": 0,
            "observe_only": 1, "outside_interval": 1, "unverified": 0,
            "outside_window": 0, "unclassified": 0, "incomplete": True,
        },
    }


def test_denied_follow_up_never_reaches_action_dispatch(receipt):
    assert receipt["scripted_qt_choices"] == ["Yes", "No"]
    assert receipt["bridge_history"] == [["analysis", "approved"], ["analysis", "shared"],
                                         ["local_network", "denied"]]
    assert receipt["declined"] == {"error": "Denied by the local administrator"}
    assert receipt["dispatched"] == ["analysis"]
    assert receipt["network_review_starts"] == 0


def test_unreviewed_client_code_is_never_executed(tmp_path, monkeypatch):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/mcp.mjs").write_text("/* different revision */", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected Node launch"))
    with pytest.raises(RuntimeError, match="reviewed Consilium"):
        demo.requests(tmp_path)


def test_request_contract_matches_frontend_replay(receipt):
    saved = Path(__file__).resolve().parents[1] / "analysis/validation-1.17.3/consilium/receipt.json"
    recorded = json.loads(saved.read_text(encoding="utf-8"))
    assert recorded["request_parser"] == "Consilium 0.5.11 src/mcp.mjs"
    assert recorded == {**receipt, "request_parser": recorded["request_parser"]}
