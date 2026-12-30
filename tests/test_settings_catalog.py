import pytest

from angerona.core.settings_catalog import (
    AREAS, SettingsArea, resolve_area, validate_catalog,
)


def test_settings_catalog_has_one_owner_and_routes_common_terms():
    validate_catalog()
    assert len({area.key for area in AREAS}) == len(AREAS)
    assert resolve_area("microphone input").title == "ARIA"
    assert resolve_area("Proton VPN false positive").title == "Trusted Processes"
    assert resolve_area("AuthentiCode process baseline learning").title == (
        "Trusted Processes"
    )
    assert resolve_area("startup performance").title == "System"
    assert resolve_area("performance tuning").title == "System"
    assert resolve_area("Signal phone").title == "Mobile Integration"
    assert resolve_area("fleet RBAC").title == "Enterprise"
    assert resolve_area("configure SIEM collector").title == "Integrations"
    assert resolve_area("remote bridge").title == "Integrations"
    assert resolve_area("restore privacy defaults").title == "ARIA"
    assert resolve_area("privacy").title == "ARIA"
    assert resolve_area("voice model").title == "ARIA"
    assert resolve_area("choose a microphone").title == "ARIA"
    assert resolve_area("configure a cloud API key").title == "API Keys"
    assert resolve_area("rotate API keys").title == "API Keys"
    assert resolve_area("unknown phrase") is None


def test_settings_catalog_uses_phrase_aware_deterministic_scoring():
    # The specific phrase wins over incidental single-word matches in other areas.
    assert resolve_area("voice model").title == "ARIA"
    assert resolve_area("cloud API key").title == "API Keys"

    # Matching uses complete words rather than arbitrary substrings.
    assert resolve_area("capital planning") is None

    # A true cross-area tie remains unresolved instead of depending on AREAS order.
    assert resolve_area("cloud theme") is None


def test_settings_catalog_rejects_overlapping_ownership():
    duplicate = (
        SettingsArea("one", "One", "First", ("shared",), "local"),
        SettingsArea("two", "Two", "Second", ("shared",), "local"),
    )
    with pytest.raises(ValueError, match="overlapping"):
        validate_catalog(duplicate)


def test_all_areas_and_normalized_aliases_have_a_single_owner():
    from angerona.core.settings_catalog import exact_area, resolve_setting

    for area in AREAS:
        for name in (area.key, area.title):
            assert exact_area(name.upper()) is area
        for alias in area.keywords:
            assert resolve_area(alias) is area
        for group in area.sections:
            for alias in group:
                assert resolve_setting(alias.upper().replace(" ", "_")) == (area, group[0])
    assert exact_area("integrat") is None


@pytest.mark.parametrize("term, expected", [
    ("USB approval PIN", "System"), ("Signal PIN", "Mobile Integration"),
    ("startup_recovery_enabled", "General"), ("startup", "System"),
    ("Python / Qt crash-log storage", "System"), ("shadow_cache_max_mib", "System"),
    ("independent recorder integrity", "System"), ("live_debug_enabled", "System"),
    ("UI compact header", "General"), ("adaptive scan pacing", "General"),
    ("SIEM allow plaintext", "Integrations"), ("notification channel", "ARIA"),
    ("fleet service", "Enterprise"), ("alert_analysis_cloud_fallback", "ARIA"),
    ("openrouter", "API Keys"), ("selftest_timeout_seconds", "Self-Test"),
])
def test_specific_search_owns_the_real_destination(term, expected):
    assert resolve_area(term).title == expected


def test_catalog_validation_uses_search_normalization_and_includes_destinations():
    first = SettingsArea("one", "One", "First", ("live debug",), "local")
    for second in (
        SettingsArea("two", "Two", "Second", ("Live-debug",), "local"),
        SettingsArea("two", "Two", "Second", (), "local", sections=(("LIVE_DEBUG",),)),
        SettingsArea("two", "Live _ Debug", "Second", (), "local"),
        SettingsArea("two", "Two", "Second", (" ... ",), "local"),
        SettingsArea("two", "Two", "Second", (), "local", sections=((),)),
    ):
        with pytest.raises(ValueError):
            validate_catalog((first, second))
