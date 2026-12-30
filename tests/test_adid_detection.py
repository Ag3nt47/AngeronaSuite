"""Inert collector records for cleartext advertising identifier detection."""
import pytest

from angerona.core.spyware_behavior import SpywareBehaviorEngine


_UUID = "e93233c8-bace-4f6a-9204-9f81441f6731"
_HTTP = {"event_type": "http_request", "scheme": "HTTP", "host": "Example.test:80"}


@pytest.fixture
def engine():
    return SpywareBehaviorEngine(clock=lambda: 1234.0)


@pytest.mark.parametrize("source, expected", [
    ({"query": "?google%5Fadvertising%5Fid=private"}, "gaid"),
    ({"query_string": "gps_adid=private"}, "gaid"),
    ({"headers": {"X-Android-Ad-ID": "private"}}, "gaid"),
    ({"field_names": ["AAID"]}, "gaid"),
    ({"fields": {"identifierForAdvertising": "private"}}, "idfa"),
    ({"url": "/metrics?apple-idfa=private"}, "idfa"),
    ({"headers": {"X-Advertising-Id": "private"}}, "advertising_id"),
    ({"query": {"mobileAdvertisingId": ["", "private"]}}, "advertising_id"),
    ({"query": {"advertising_identifier": "private"}}, "advertising_id"),
])
def test_explicit_aliases_report_only_canonical_type_and_host(engine, source, expected):
    finding, = engine.observe({**_HTTP, **source})
    assert finding["kind"] == "cleartext_advertising_identifier"
    assert finding["evidence"] == {"identifier_types": [expected], "host": "example.test"}
    assert finding["response_authorized"] is False
    assert "private" not in repr((finding, vars(engine)))


@pytest.mark.parametrize("name", ["maid", "ifa", "device.ifa", "device[ifa]"])
def test_ambiguous_short_names_need_a_nonzero_uuid(engine, name):
    assert not engine.observe({**_HTTP, "field_names": [name]})
    for value in ("desktop", "12345", _UUID + "extra", "0" * 32):
        assert not engine.observe({**_HTTP, "query": {name: value}})
    finding, = engine.observe({**_HTTP, "url": f"/?{name}={_UUID.upper()}"})
    assert finding["evidence"]["identifier_types"] == ["advertising_id"]
    assert _UUID not in repr((finding, vars(engine))).lower()


@pytest.mark.parametrize("value", [
    None, [], {}, True, 3, "", " ", "Null", "undefined", "false", "unavailable", "denied",
    "00000000-0000-0000-0000-000000000000",
])
def test_absent_or_opted_out_values_do_not_alert(engine, value):
    assert not engine.observe({**_HTTP, "query": {"gaid": value}, "fields": {"idfa": value},
                               "field_names": ["GAID", "IDFA"]})


@pytest.mark.parametrize("source", [
    {"url": "https://example.test/?gaid=data"},
    {"url": "http://example.test/?idfa=data", "scheme": "https"},
    {"url": "http://example.test/?idfa=data", "encrypted": True},
    {"url": "http://example.test:70000/?idfa=data"},
    {"url": "http://999.0.0.1/?gaid=data"},
    {"url": "/?idfa=", "field_names": ["IDFA"]},
    {"url": "/?gaid=%00"},
    {"url": "http://[bad/?idfa=data"},
    {"url": "http:///missing?gaid=data"},
    {"url": "http://example.test/path#fragment?gaid=data"},
    {"url": "http://example.test/?next=gaid%3Ddata&advertising_id_enabled=yes"},
    {"query": {"device_id": _UUID, "android_id": _UUID, "advertiser_id": _UUID}},
    {"query": "idfa=&gaid=%20%20&%2567aid=data"},
    {"query": "k=v&" * 64 + "gaid=data"},
    {"headers": {"X-GAID-Consent": "granted"}},
])
def test_no_inference_from_other_data_or_invalid_transport(engine, source):
    assert not engine.observe({**_HTTP, **source})


def test_url_redaction_and_alias_deduplication(engine):
    request = {"event_type": "http_request",
               "url": "HTTP://private:private@Example.test:80/private?gaid=&AAID=private"}
    finding, = engine.observe(request)
    assert finding["evidence"] == {"identifier_types": ["gaid"], "host": "example.test"}
    assert not engine.observe({**_HTTP, "query": "gaid=changed"})
    assert "private" not in repr((finding, vars(engine)))


@pytest.mark.parametrize("field", ["adid", "ad_id", "identifier", "device_id"])
def test_typed_uuid_requires_unambiguous_same_source_device_context(engine, field):
    assert not engine.observe({**_HTTP, "query": {field: _UUID}})
    assert not engine.observe({**_HTTP, "query": {field: _UUID}, "headers": {"id_type": "IDFA"}})
    assert not engine.observe({**_HTTP, "query": {field: _UUID, "id_type": "advertiser"}})
    assert not engine.observe({**_HTTP, "query": {field: _UUID, "id_type": "IDFA", "id": _UUID}})
    finding, = engine.observe({**_HTTP, "query": {field: _UUID, "id_type": "IDFA"}})
    assert finding["evidence"]["identifier_types"] == ["idfa"]
    assert _UUID not in repr((finding, vars(engine)))


def test_explicit_empty_header_overrides_collector_name_hint(engine):
    assert not engine.observe({**_HTTP, "headers": {"X-GAID": "disabled"}, "field_names": ["gaid"]})


@pytest.mark.parametrize("name", ["deviceAdvertisingId", "device_ad_id", "X-Device-Ad-Id"])
def test_device_qualified_fields_are_distinct_from_campaign_ids(engine, name):
    assert not engine.observe({**_HTTP, "headers": {name: "opt-out", "ad_id": _UUID}})
    finding, = engine.observe({**_HTTP, "headers": {name: _UUID}})
    assert finding["evidence"]["identifier_types"] == ["advertising_id"]
    assert _UUID not in repr((finding, vars(engine)))


@pytest.mark.parametrize("macro", ["{device}", "{{var}}", "${IDFA}", "[DEVICE_ID]", "%%token%%", "<variable>"])
def test_unexpanded_field_templates_are_not_identifiers(engine, macro):
    assert not engine.observe({**_HTTP, "fields": {"advertisingId": macro}})


def test_explicit_path_identifier_requires_adjacent_uuid_and_stays_redacted(engine):
    for path in (f"listing/ad_id/{_UUID}", "gaid/logo.png", f"gaid/extra/{_UUID}",
                 f"page#path/gaid/{_UUID}", f"link?ref=/gaid/{_UUID}"):
        assert not engine.observe({**_HTTP, "url": "/" + path})
    hit, = engine.observe({**_HTTP, "url": "/track/gaid/" + _UUID})
    assert hit["evidence"]["identifier_types"] == ["gaid"]
    assert _UUID not in repr((hit, vars(engine)))
