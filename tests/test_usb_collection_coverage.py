"""Inert volume inventory fixtures. No mounted drives or policy writes."""
from types import SimpleNamespace

import pytest

from angerona.core.eventbus import EventBus
from angerona.core.usb_policy import AutoRunPolicyResult, UsbApprovalPolicy
from angerona.modules import usb_monitor as usb


def _monitor(monkeypatch):
    module = usb.USBMonitorModule()
    module.bind(EventBus())
    module._approval_policy = UsbApprovalPolicy(pin_loader=lambda: "246810", require_identity=True)
    module._drive_provider = lambda: {}
    monkeypatch.setattr(module, "_enforce_autorun_policy", lambda: None)
    monkeypatch.setattr(module, "_verify_autorun_policy_if_due", lambda: None)
    return module


def _row(name, device):
    return SimpleNamespace(mountpoint=f"/media/{name}", device=device, fstype="vfat", opts="rw")


def test_one_posix_enumeration_per_poll_and_fresh_identity_at_approval(monkeypatch):
    rows = [_row("card", "device-a"), _row("stick", "device-b")]
    calls = []

    def partitions(*, all):
        calls.append(all)
        return rows

    monkeypatch.setattr(usb, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(usb, "psutil", SimpleNamespace(disk_partitions=partitions))
    module = _monitor(monkeypatch)
    assert module._check() and module._check()
    assert calls == [False, False]
    request = next(item for item in module.pending_approvals() if item.mountpoint.endswith("card"))
    rows[0].device = "device-c"
    decision = module.approve_media(request.approval_id, "246810")
    assert not decision.approved and decision.reason == "identity_changed"
    assert calls == [False, False, True]


def test_failed_enumeration_holds_automatic_review_and_preserves_pending_gate(monkeypatch):
    monkeypatch.setattr(usb, "sys", SimpleNamespace(platform="linux"))
    row = _row("card", "device-a")
    samples = iter(([row], None, [], []))

    def partitions(*, all):
        assert not all
        sample = next(samples)
        if sample is None:
            raise PermissionError("inert fixture")
        return sample

    monkeypatch.setattr(usb, "psutil", SimpleNamespace(disk_partitions=partitions))
    module = _monitor(monkeypatch)
    module._identity_provider = lambda _mount: usb._partition_identity(row)
    reviews = []
    module._run_pending_media_scan = lambda: reviews.append(True)
    polls = []

    def sleep(_duration):
        polls.append((module.health, module.health_note, module.pending_approvals(),
                      module._cached_volume_inventory, len(reviews)))
        if len(polls) == 3:
            module.stop()

    module.sleep = sleep
    module.run()
    first, gap, recovered = polls
    assert first[0] == 100 and len(first[2]) == 1 and first[3] and first[4] == 1
    assert gap[0] == 35 and "incomplete" in gap[1] and gap[2:] == first[2:]
    assert recovered[0] == 100 and recovered[2:] == ((), (), 2)


def test_partial_inventory_keeps_new_and_prior_observations(monkeypatch):
    monkeypatch.setattr(usb, "sys", SimpleNamespace(platform="linux"))
    module = _monitor(monkeypatch)
    module._mount_provider = lambda: {"/media/card": "vfat"}
    module._identity_provider = lambda _mount: "fixture"
    assert module._check()

    def partial(**_kwargs):
        yield _row("disk", "device-b")
        raise OSError("inert partial inventory")

    monkeypatch.setattr(usb, "psutil", SimpleNamespace(disk_partitions=partial))
    module._mount_provider = usb._removable_mounts
    assert not module._check()
    assert module._known == {"/media/card", "/media/disk"}
    assert len(module.pending_approvals()) == 2


@pytest.mark.parametrize("mask", [0, 4])
def test_unavailable_windows_drive_list_cannot_seed_internal_drive_prompts(monkeypatch, mask):
    api = SimpleNamespace(GetLogicalDrives=lambda: mask, GetDriveTypeW=lambda _root: 0)
    probe = usb._WindowsVolumeProbe()
    monkeypatch.setattr(probe, "_api", lambda: api)
    module = _monitor(monkeypatch)
    module._mount_provider = lambda: {}
    module._drive_provider = probe.local_drive_letters
    module._identity_provider = lambda _mount: "fixture"
    assert not module._check()
    api.GetLogicalDrives = lambda: 4 | 16
    api.GetDriveTypeW = lambda root: 3 if root.startswith("C:") else 2
    assert module._check()
    assert module._known == {"E:\\"}
    assert len(module.pending_approvals()) == 1
    api.GetLogicalDrives = lambda: 0
    assert not module._check()
    assert module._known_local_mounts == {"C:\\", "E:\\"}
    assert module._known == {"E:\\"}


def test_partial_machine_autorun_enforcement_degrades_health(monkeypatch):
    module = _monitor(monkeypatch)
    monkeypatch.setattr(usb, "psutil", SimpleNamespace())
    module._mount_provider = lambda: {}
    module._policy_result = AutoRunPolicyResult(True, True, True, False, 3)
    module.sleep = lambda _duration: module.stop()
    module.run()
    assert module.health == 65
    assert "could not be fully verified" in module.health_note


def test_approval_identity_gap_recovers_using_the_polled_windows_drive_key(monkeypatch):
    monkeypatch.setattr(usb, "sys", SimpleNamespace(platform="win32"))
    module = _monitor(monkeypatch)
    module._mount_provider = lambda: {"Q:\\": "removable"}
    module._identity_provider = lambda _mount: "volume-a"
    assert module._check()
    # Model the policy's Windows normcase binding even on a POSIX test host.
    approval = module.pending_approvals()[0]
    monkeypatch.setattr(module._approval_policy, "approval_binding", lambda _id: ("q:\\", "volume-a"))
    module._identity_provider = lambda _mount: ""
    assert not module.approve_media(approval.approval_id, "246810").approved
    assert module._identity_blind_mounts == {"Q:\\"}
    module._identity_provider = lambda _mount: "volume-b"
    assert module._check()
    assert not module._identity_blind_mounts
    assert module.trust_state("Q:\\") == "pending"
