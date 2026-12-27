"""An onboarding request is inert data, never installation/signing authority."""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess

import pytest
import yaml

from tools import prepare_windows_service_request as request


COMMIT = "0123456789abcdef" * 2 + "01234567"


@pytest.mark.parametrize("value", [None, True, b"a" * 40, "", "a" * 39, "a" * 41,
    "A" * 40, "g" * 40, "a" * 40 + "\n", "a" * 39 + "\x00", "https://example.invalid/commit"])
def test_commit_is_strict_bounded_metadata(value):
    with pytest.raises(ValueError, match="40 lowercase"):
        request.build_request(value)


def test_request_is_canonical_deterministic_and_always_untrusted():
    first = request.request_bytes(COMMIT)
    assert first == request.request_bytes(COMMIT)
    assert first.endswith(b"\n") and len(first) <= 16 * 1024
    body = json.loads(first)
    assert first == json.dumps(body, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=True, allow_nan=False).encode("ascii") + b"\n"
    assert body["schema"] == "angerona.windows-service-review-request/v1"
    assert body["classification"] == "UNTRUSTED_REVIEW_REQUEST" and body["planning_only"] is True
    assert body["source"] == {"repository": "Ag3nt47/AngeronaSuite", "commit": COMMIT,
                               "identity_verified": False}
    assert body["authorization"] and not any(body["authorization"].values())


def test_fixed_service_profiles_do_not_substitute_builtin_engine_account():
    body = request.build_request(COMMIT)
    engine, watchdog = body["requested_services"]
    assert (engine["name"], engine["image_package_relative"], engine["image_arguments"],
            engine["account"], engine["service_type"], engine["service_sid_type"]) == (
        "AngeronaProtection", "Angerona.exe", ["--engine-service"],
        "NT SERVICE\\AngeronaProtection", 0x10, 3)
    assert engine["restricted_virtual_service_sid_required"] is True
    assert engine["token_user_and_owner_must_equal_service_sid"] is True
    assert (watchdog["name"], watchdog["image_package_relative"], watchdog["image_arguments"],
            watchdog["account"], watchdog["service_type"], watchdog["service_sid_type"]) == (
        "AngeronaWatchdog3", "watchdog3.exe", ["--service"], "LocalSystem", 0x10, 0)
    assert watchdog["account_sid"] == "S-1-5-18"
    assert not engine["registration_and_runtime_verified"]
    assert not watchdog["registration_and_runtime_verified"]


def test_request_keeps_v2_public_bootstrap_and_migration_boundary():
    contract = request.build_request(COMMIT)["windows_install_contract"]
    assert contract["schema"] == "angerona.windows-install-contract/v2"
    assert contract["public_first_install"] == "signed-msix"
    assert contract["public_windows_install_artifacts"] == ["signed-msix", "threshold-authorized-zip"]
    assert contract["protected_upgrade_requires_prior_authority"]
    assert contract["classic_setup_role"] == "approved-installation-migration-only"
    assert contract["classic_setup_public_trust_bootstrap"] is False
    assert contract["classic_setup_public_release_asset"] is False
    assert contract["enterprise_clean_install_requires_separate_governed_artifact"] is True


def test_missing_publisher_provisioner_and_platform_acceptance_are_explicit():
    body = request.build_request(COMMIT)
    blockers = body["integration_blockers"]
    assert "independent_release_authority_not_provisioned" in blockers
    assert "approved_service_profile_provisioner_not_integrated" in blockers
    assert "msix_builtin_service_accounts_do_not_match_protection_virtual_account_profile" in blockers
    assert "current_msix_capability_contract_does_not_declare_packaged_services" in blockers
    assert "isolated_vm_install_upgrade_uninstall_and_stop_acceptance_not_completed" in blockers
    assert body["proposed_native_layout"]["layout_provisioned_or_accepted"] is False
    assert body["required_msix_identity"]["independently_enrolled"] is False
    assert all(pin["sha256"] is None and pin["publisher_subject"] is None
               and pin["independently_verified"] is False for pin in body["required_final_signed_pins"])


def test_request_covers_all_windows_builder_executables_once():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["prepare-windows"]["steps"]
    script = "\n".join(step.get("run", "") for step in steps)
    # PyInstaller names include the release verifier, which has no explicit
    # dist path check. The native helpers have literal .exe paths instead.
    produced = {f"{name}.exe" for name in re.findall(r"--name\s+([\w.-]+)", script)}
    produced.update(re.findall(r"dist/Angerona/([\w.-]+\.exe)\b", script))
    names = [pin["image"] for pin in request.build_request(COMMIT)["required_final_signed_pins"]]
    assert set(names) == produced
    assert len(names) == len(produced) == 7


def test_review_order_binds_final_sidecars_before_core_and_helper_before_bootstrap():
    body = request.build_request(COMMIT)
    publisher = body["release_authority_requirements"]["windows_publisher_role"]
    sidecars = ["AngeronaBlackBox.exe", "frz_watchdog_v2.exe", "watchdog3.exe"]
    assert publisher["signed_sidecars_to_pin_before_core_freeze"] == sidecars
    assert [pin["image"] for pin in body["required_final_signed_pins"]] == [
        *sidecars, "Angerona.exe", "AngeronaReleaseVerifier.exe",
        "AngeronaStartup.exe", "AngeronaSafeStart.exe",
    ]
    assert publisher["signed_startup_helper_then_rebuilt_and_signed_safestart_required"]
    assert publisher["final_signed_payload_manifest_catalog_and_statement_recomputed"]


def test_release_threshold_and_windows_publisher_roles_remain_separate():
    authority = request.build_request(COMMIT)["release_authority_requirements"]
    assert authority["provisioned"] is False
    assert authority["candidate_repository_is_signing_authority"] is False
    assert authority["candidate_code_execution_by_authority_permitted"] is False
    assert authority["threshold_role"]["statement_schema"] == "angerona.release-authorization/v2"
    assert authority["threshold_role"]["algorithm"] == "Ed25519"
    assert authority["threshold_role"]["signed_message"] == "canonical statement bytes"
    assert authority["threshold_role"]["signature_threshold"] == 2
    assert authority["threshold_role"]["independently_administered_non_exportable_signers_required"]
    publisher = authority["windows_publisher_role"]
    assert publisher["separate_non_exportable_identity_required"]
    assert publisher["publisher_certificate_sha256"] is None
    assert publisher["repository_runner_receives_private_key_material"] is False
    assert publisher["signed_startup_helper_then_rebuilt_and_signed_safestart_required"]


def test_candidate_bytes_and_environment_cannot_enroll_any_pin(monkeypatch, tmp_path):
    candidate = tmp_path / "Angerona.exe"
    candidate.write_bytes(b"untrusted candidate one")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANGERONA_DATA", str(tmp_path / "do-not-create"))
    monkeypatch.setenv("WATCHDOG3_SHA256", "f" * 64)
    monkeypatch.setenv("PUBLISHER_SUBJECT", "CN=Untrusted environment")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k:
                        pytest.fail("Planning request executed a command"))
    before = request.request_bytes(COMMIT)
    candidate.write_bytes(b"different untrusted candidate")
    assert request.request_bytes(COMMIT) == before
    assert not (tmp_path / "do-not-create").exists()


def test_output_is_new_canonical_file_and_does_not_create_other_state(tmp_path):
    output = tmp_path / "review.json"
    request.write_request(COMMIT, output)
    assert output.read_bytes() == request.request_bytes(COMMIT)
    assert set(tmp_path.iterdir()) == {output}


def test_existing_output_and_invalid_commit_never_overwrite_or_create(tmp_path):
    output = tmp_path / "existing.json"
    output.write_bytes(b"preserve existing artifact")
    with pytest.raises(FileExistsError):
        request.write_request(COMMIT, output)
    assert output.read_bytes() == b"preserve existing artifact"
    absent = tmp_path / "absent.json"
    with pytest.raises(ValueError):
        request.write_request("A" * 40, absent)
    assert not absent.exists()


def test_missing_output_parent_is_not_created(tmp_path):
    output = tmp_path / "missing" / "review.json"
    with pytest.raises(OSError):
        request.write_request(COMMIT, output)
    assert not output.parent.exists()


@pytest.mark.parametrize("name", ["review.json:stream", "trailing.", "space ", "NUL", "CON.json",
    "AUX.log", "PRN", "CLOCK$.json", "CONIN$", "CONOUT$", "COM1.txt", "LPT9.txt",
    "COM\u00b9.txt", "LPT\u00b3.txt", "wild*.json", "bad|name", "bad\x00name"])
def test_output_rejects_ads_devices_reserved_names_and_ambiguous_components(tmp_path, name):
    before = set(tmp_path.iterdir())
    with pytest.raises(ValueError):
        request.write_request(COMMIT, tmp_path / name)
    assert set(tmp_path.iterdir()) == before


@pytest.mark.parametrize("name", ["C:relative.json", "\\rooted.json", "\\\\?\\C:\\review.json",
    "\\\\.\\NUL", "\\\\server\\share\\review.json"])
def test_output_rejects_drive_relative_remote_and_device_names_on_every_platform(name):
    with pytest.raises(ValueError):
        request._plain_output(Path(name))


def test_redirected_parent_is_refused_without_touching_target(tmp_path):
    outside, linked = tmp_path / "outside", tmp_path / "linked"
    outside.mkdir()
    try:
        linked.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlink creation is unavailable on this host")
    with pytest.raises(ValueError, match="plain directory"):
        request.write_request(COMMIT, linked / "review.json")
    assert not list(outside.iterdir())


def test_cli_reports_only_request_creation_not_installation_readiness(tmp_path, capsys):
    output = tmp_path / "review.json"
    assert request.main(["--source-commit", COMMIT, "--output", str(output)]) == 0
    text = capsys.readouterr().out
    assert "UNTRUSTED" in text and "remain unverified" in text
    assert request.main(["--source-commit", COMMIT, "--output", str(output)]) != 0


def test_azure_review_is_optional_and_cannot_enroll_a_publisher(tmp_path, monkeypatch):
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "DO_NOT_INCLUDE")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: pytest.fail("Executed a command"))
    original = request.build_request(COMMIT)
    assert "azure_artifact_signing" not in original["release_authority_requirements"]["windows_publisher_role"]
    output = tmp_path / "review.json"
    assert request.main(["--source-commit", COMMIT, "--output", str(output),
                         "--azure-public-trust"]) == 0
    raw = output.read_bytes()
    assert b"DO_NOT_INCLUDE" not in raw
    body = json.loads(raw)
    publisher = body["release_authority_requirements"]["windows_publisher_role"]
    azure = publisher["azure_artifact_signing"]
    assert azure["required_profile_type"] == "PublicTrust"
    assert azure["proposed_metadata"] is None and not azure["profile_verified"]
    assert azure["timestamp_required"] and not azure["certificate_renewal_tested"]
    assert publisher["publisher_certificate_sha256"] is None
    assert body["required_msix_identity"] == original["required_msix_identity"]
    assert not any(body["authorization"].values())
    assert set(original["integration_blockers"]) < set(body["integration_blockers"])


@pytest.mark.parametrize("region", ["West US 2", "westus2", "https://wus2.codesigning.azure.net/"])
def test_azure_public_metadata_is_canonical_and_still_untrusted(region, tmp_path):
    output = tmp_path / "review.json"
    assert request.main(["--source-commit", COMMIT, "--output", str(output),
                         "--azure-public-trust", "Example-Account", "Public-Profile", region]) == 0
    body = json.loads(output.read_bytes())
    role = body["release_authority_requirements"]["windows_publisher_role"]
    assert role["azure_artifact_signing"]["proposed_metadata"] == {
        "Endpoint": "https://wus2.codesigning.azure.net",
        "CodeSigningAccountName": "Example-Account",
        "CertificateProfileName": "Public-Profile",
    }
    assert body["classification"] == "UNTRUSTED_REVIEW_REQUEST"
    assert not role["azure_artifact_signing"]["profile_verified"]
    assert not body["release_authority_requirements"]["provisioned"]
    assert not any(body["authorization"].values())


@pytest.mark.parametrize("fields", [
    ["acct", "signer", "https://eus.codesigning.azure.net.example.invalid"],
    ["acct", "signer", "https://user@eus.codesigning.azure.net"],
    ["acct", "signer", "https://eus.codesigning.azure.net/?key=DO_NOT_ECHO"],
    ["acct", "signer", "http://eus.codesigning.azure.net"],
    ["acct", "signer", "eastus\n"], ["acct", "signer", "unknown"],
    ["oneName", "signer", "eastus"], ["a" * 25, "signer", "eastus"],
    ["acct", "a--bcde", "eastus"], ["acct", "a" * 101, "eastus"],
    ["acct", "signer/other", "eastus"], ["acct", "x", "eastus"],
])
def test_azure_review_rejects_malformed_names_and_endpoints(fields, tmp_path, capsys):
    output = tmp_path / "review.json"
    assert request.main(["--source-commit", COMMIT, "--output", str(output),
                         "--azure-public-trust", *fields]) == 1
    assert not output.exists()
    assert "DO_NOT_ECHO" not in capsys.readouterr().err


@pytest.mark.parametrize("extra", [["--pfx", "DO_NOT_ECHO_SECRET"],
    ["--token", "DO_NOT_ECHO_SECRET"], ["--install"], ["--source", COMMIT],
    ["--azure-public-trust", "DO_NOT_ECHO_SECRET"],
    ["--azure-public-trust", "--azure-public-trust"]])
def test_cli_rejects_authority_or_abbreviated_options_without_echoing_values(tmp_path, capsys, extra):
    output = tmp_path / "review.json"
    with pytest.raises(SystemExit) as stopped:
        request.main(["--source-commit", COMMIT, "--output", str(output), *extra])
    assert stopped.value.code == 2
    captured = capsys.readouterr()
    assert "DO_NOT_ECHO_SECRET" not in captured.err + captured.out
    assert not output.exists()
