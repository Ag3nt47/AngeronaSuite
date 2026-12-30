"""Contract, packaging and evidence gates for a Git checkout. No workers started."""
from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace

import pytest

from angerona.core.capability_manifest import verify_external_module
from angerona.core.eventbus import EventBus
from angerona.core.module_manager import ModuleManager

ROOT = Path(__file__).resolve().parents[1]
DB = re.compile(r"\.(?:db|sqlite3?)(?:-(?:shm|wal|journal))?$", re.I)
BASELINE = Path(__file__).with_name("suite_contract_baseline.json")


def test_all_declarations_and_exports(monkeypatch):
    # Match the review's discovery-only Windows target on any test platform.
    # Suppress any developer-local extensions in the inventory fixture.
    m = ModuleManager(EventBus(), SimpleNamespace(module_states={}), target_platform="windows")
    monkeypatch.setattr(m, "_external_classes", lambda: [])
    m.discover()
    assert not m.discovery_errors
    rows = {}
    for module in m.modules.values():
        c = module._angerona_contract
        assert c.schema_version == 12 and c.self_test == "module-specific"
        exported = c.as_dict()
        assert exported == asdict(c)
        exported["settings_schema"]["properties"]["probe"] = {}
        exported["resource_budget"].clear()
        assert c.as_dict() == asdict(c)
        rows[c.capability_id] = list(c.metadata_gaps)
    expected = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert set(rows) == set(expected), "Review additions or removals to the built-in inventory"
    for name, gaps in rows.items():
        assert set(gaps) <= set(expected[name]), f"{name} lost a reviewed declaration"


def test_no_tracked_state_or_unverified_dropins():
    if not (ROOT / ".git").exists():
        if os.getenv("GITHUB_ACTIONS") == "true":
            pytest.fail("Git checkout required to inspect tracked release contents")
        pytest.skip("source archive without Git inventory")
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode("utf-8").split("\0")
    assert not [p for p in tracked if DB.search(p)]
    for relative in tracked:
        if relative.casefold().startswith("modules/") and relative.casefold().endswith(".py"):
            store = os.environ.get("ANGERONA_CI_PUBLISHER_STORE")
            assert store and Path(store).is_absolute(), "Release drop-ins require an approved CI publisher store"
            store_path = Path(store).resolve(strict=True)
            assert ROOT not in store_path.parents and store_path.is_file()
            decision = verify_external_module(ROOT / relative, store_path, allow_unsigned=False)
            assert decision.accepted and decision.trust == "signed", relative


@pytest.mark.parametrize("suffix", [".db", ".sqlite", ".sqlite3"])
@pytest.mark.parametrize("kind", ["", "-wal", "-shm", "-journal"])
def test_private_sqlite_patterns(suffix, kind):
    assert DB.search("profile/sample" + suffix + kind)
    assert not DB.search("sample" + suffix + kind + ".py")
    assert "*" + suffix + kind in (ROOT / ".gitignore").read_text().splitlines()
