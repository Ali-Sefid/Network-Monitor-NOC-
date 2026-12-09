"""Read-only iLO Redfish tests: every HTTP and TLS interaction is fake."""
import asyncio
import base64
import hashlib
import ssl
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from app import api
from app import database as db
from app import ilo
from app.collector import collect_target
from app.config import settings
from app.main import app
from app.targets import validate_target

SECRET = "fake-readonly-password"


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "ilo.db"))
    db.init_db()
    api._deleted_targets.clear()
    api._deleted_history.clear()
    yield
    api._deleted_targets.clear()
    api._deleted_history.clear()


def configured(**overrides):
    payload = {
        "name": "Fake iLO", "type": "ilo", "address": "10.0.0.8",
        "transport": "redfish", "username": "noc-readonly", "password": SECRET,
    }
    payload.update(overrides)
    return validate_target(payload)


def run_collect(target, handler):
    calls = []

    def recording_handler(request):
        calls.append(request)
        return handler(request)

    sample = asyncio.run(ilo.collect(target, transport=httpx.MockTransport(recording_handler)))
    return sample, calls


def document_handler(documents, calls=None, overrides=None):
    overrides = overrides or {}

    def handler(request):
        if calls is not None:
            calls.append(request)
        if request.method != "GET":
            return httpx.Response(405, json={"error": "read-only"})
        path = urlsplit(str(request.url)).path
        if path in overrides:
            response = overrides[path]
            if callable(response):
                return response(request)
            return response
        document = documents.get(path)
        if document is None:
            return httpx.Response(404, json={"error": "not found"})
        return httpx.Response(200, json=document)

    return handler


# --- address, pin and target validation -------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("10.0.0.8", ("10.0.0.8", 443)),
    ("https://ilo.corp.local/", ("ilo.corp.local", 443)),
    ("ilo.corp.local:8443", ("ilo.corp.local", 8443)),
    ("[fe80::1]:443", ("fe80::1", 443)),
])
def test_normalize_host_accepts_management_addresses(raw, expected):
    assert ilo.normalize_host(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "http://ilo.local", "https://ilo.local/ui/", "https://user:pass@ilo.local",
    "https://ilo.local?x=1", "not a host!", "ilo.local:0", "ilo.local:70000",
])
def test_normalize_host_rejects_ambiguous_or_insecure_addresses(raw):
    with pytest.raises(ValueError):
        ilo.normalize_host(raw)


def test_normalize_host_rejects_port_disagreement():
    with pytest.raises(ValueError):
        ilo.normalize_host("ilo.local:8443", 443)


def test_clean_pin_accepts_display_forms_and_rejects_other_hashes():
    pin = "ab" * 32
    assert ilo.clean_pin(f"SHA256:{':'.join(pin[i:i + 2] for i in range(0, 64, 2))}") == pin
    assert ilo.clean_pin(None) == ""
    with pytest.raises(ValueError):
        ilo.clean_pin("aabb")
    with pytest.raises(ValueError):
        ilo.clean_pin("zz" * 32)


def test_fingerprint_der_math():
    der = b"fake-der-certificate"
    info = ilo.fingerprint_der(der)
    assert info["sha256"] == hashlib.sha256(der).hexdigest()
    assert info["display"].count(":") == 31
    assert info["pem"].startswith("-----BEGIN CERTIFICATE-----")


def test_ilo_target_defaults_and_mock_needs_no_credentials():
    target = configured(address="https://ILO.corp.local/")
    assert target["address"] == "ilo.corp.local"
    assert target["port"] == 443 and target["timeout"] == 5 and target["tls_pin"] == ""
    mock = validate_target({"name": "Mock", "type": "ilo", "address": "mock-ilo", "transport": "mock"})
    assert mock["transport"] == "mock" and mock["username"] == "" and mock["password"] == ""


@pytest.mark.parametrize("patch", [
    {"transport": "soap"},
    {"username": ""},
    {"password": ""},
    {"port": 0},
    {"timeout": 31},
    {"tls_pin": "not-a-pin"},
    {"address": "http://ilo.local"},
])
def test_ilo_target_validation_rejects_bad_config(patch):
    with pytest.raises(ValueError):
        configured(**patch)


@pytest.mark.parametrize("patch", [{"name": None}, {"address": None}])
def test_ilo_target_validation_rejects_null_required_fields(patch):
    with pytest.raises(ValueError):
        configured(**patch)


# --- fake Redfish reads -----------------------------------------------------------

def test_mock_transport_polls_without_network_and_normalizes_hardware():
    target = validate_target({"name": "Mock iLO", "type": "ilo", "address": "mock-ilo", "transport": "mock"})
    sample = ilo.poll_target(target)
    assert sample["up"] is True and sample["status_code"] == 200
    assert sample["cpu"] is None and sample["mem"] is None
    extra = sample["extra"]
    assert extra["kind"] == "ilo" and extra["mode"] == "mock"
    assert extra["health"] == "ok" and extra["power_state"] == "On"
    assert extra["system_model"] == "HPE ProLiant DL380 Gen11"
    assert extra["ilo_firmware"] == "2.82"
    assert extra["cpu_core_count"] == 48 and extra["cpu_thread_count"] == 96
    assert extra["memory_total_gib"] == 256
    assert extra["fan_count"] == extra["healthy_fan_count"] == 2
    assert extra["max_fan_percent"] >= 32
    assert 318 <= extra["power_watts"] <= 339
    assert extra["power_capacity_watts"] == 800
    assert 61 <= extra["max_temperature_c"] <= 64


def test_live_path_uses_basic_auth_and_only_get_requests():
    calls = []
    documents = ilo._mock_documents()
    sample, recorded = run_collect(
        configured(), document_handler(documents, calls))
    assert sample["up"] is True
    assert recorded == calls and len(calls) == 6
    assert all(request.method == "GET" for request in calls)
    expected = "Basic " + base64.b64encode(f"noc-readonly:{SECRET}".encode()).decode()
    assert all(request.headers.get("authorization") == expected for request in calls)
    assert {urlsplit(str(request.url)).path for request in calls} == {path for path in documents if "/LogServices" not in path}


def test_critical_health_is_reported_without_calling_the_management_peer_down():
    documents = ilo._mock_documents()
    documents["/redfish/v1/Systems/1"]["Status"] = {"Health": "Critical", "HealthRollup": "Critical"}
    documents["/redfish/v1/Chassis/1"]["Status"] = {"Health": "Warning"}
    sample, _ = run_collect(configured(), document_handler(documents))
    assert sample["up"] is True
    assert sample["extra"]["health"] == "critical"
    assert sample["extra"]["health_rollup"] == "critical"


def test_powered_off_hardware_still_has_reachable_management():
    documents = ilo._mock_documents()
    documents["/redfish/v1/Systems/1"]["PowerState"] = "Off"
    sample, _ = run_collect(configured(), document_handler(documents))
    assert sample["up"] is True and sample["extra"]["power_state"] == "Off"


def test_optional_thermal_404_keeps_poll_up_and_visible_in_warnings():
    documents = ilo._mock_documents()
    sample, _ = run_collect(configured(), document_handler(
        documents, overrides={"/redfish/v1/Chassis/1/Thermal": httpx.Response(404, json={})}))
    assert sample["up"] is True
    assert sample["extra"]["max_temperature_c"] is None
    assert any("thermal" in warning for warning in sample["extra"]["warnings"])


@pytest.mark.parametrize("path,field,value", [
    ("/redfish/v1/Systems/1", "Status", "critical"),
    ("/redfish/v1/Systems/1", "Links", []),
    ("/redfish/v1/Systems/1", "ProcessorSummary", "two CPUs"),
    ("/redfish/v1/Chassis/1/Thermal", "Temperatures", {"ReadingCelsius": 50}),
    ("/redfish/v1/Chassis/1/Thermal", "Fans", ["Fan 1"]),
    ("/redfish/v1/Chassis/1/Power", "PowerControl", {"PowerConsumedWatts": 300}),
])
def test_malformed_redfish_shapes_are_protocol_failures(path, field, value):
    documents = ilo._mock_documents()
    documents[path][field] = value
    sample, _ = run_collect(configured(), document_handler(documents))
    assert sample["up"] is False and sample["latency_ms"] is None
    assert sample["extra"]["error_kind"] == "protocol"


# --- TLS pinning and redirect safety ----------------------------------------------

def test_matching_pin_is_checked_before_credentialed_requests(monkeypatch):
    certificate = ilo.fingerprint_der(b"fake-pinned-certificate")
    monkeypatch.setattr(ilo, "probe_certificate", lambda host, port, timeout: dict(certificate))
    monkeypatch.setattr(ilo, "pinned_context", lambda pem: ssl.create_default_context())
    sample, calls = run_collect(
        configured(tls_pin=certificate["sha256"]), document_handler(ilo._mock_documents()))
    assert sample["up"] is True and len(calls) == 6


def test_pin_mismatch_sends_no_http_request_or_credential(monkeypatch):
    certificate = ilo.fingerprint_der(b"different-certificate")
    monkeypatch.setattr(ilo, "probe_certificate", lambda host, port, timeout: dict(certificate))
    sample, calls = run_collect(
        configured(tls_pin="00" * 32), document_handler(ilo._mock_documents()))
    assert sample["up"] is False and calls == []
    assert sample["extra"]["error_kind"] == "tls-pin"


def test_same_origin_redirect_is_followed_with_get():
    documents = ilo._mock_documents()

    def handler(request):
        path = urlsplit(str(request.url)).path
        if path == "/redfish/v1/" and "from" not in request.url.params:
            return httpx.Response(308, headers={"Location": "/redfish/v1/?from=redirect"})
        return httpx.Response(200, json=documents[path])

    sample, calls = run_collect(configured(), handler)
    assert sample["up"] is True
    assert [urlsplit(str(request.url)).path for request in calls[:2]] == [
        "/redfish/v1/", "/redfish/v1/"]
    assert calls[1].url.params["from"] == "redirect"
    assert all(request.method == "GET" for request in calls)


@pytest.mark.parametrize("location", [
    "https://other.example/redfish/v1/Systems/1",
    "http://10.0.0.8/redfish/v1/Systems/1",
    "/outside/redfish/v1/Systems/1",
    "/redfish/v1/%2e%2e/%2e%2e/outside",
    "/redfish/v1/%252e%252e/%252e%252e/outside",
    "/redfish/v1%2f..%2f..%2foutside",
    "/redfish/v1/..%5c..%5coutside",
])
def test_cross_origin_or_out_of_tree_redirect_is_rejected(location):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(308, headers={"Location": location})

    sample, _ = run_collect(configured(), handler)
    assert sample["up"] is False and len(calls) == 1
    assert sample["extra"]["error_kind"] == "unsafe-link"


def test_cross_origin_system_link_is_never_requested():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={
            "Systems": {"@odata.id": "https://other.example/redfish/v1/Systems/1"}})

    sample, _ = run_collect(configured(), handler)
    assert sample["up"] is False and len(calls) == 1
    assert sample["extra"]["error_kind"] == "unsafe-link"


# --- failures ---------------------------------------------------------------------

@pytest.mark.parametrize("status,kind", [
    (401, "auth"), (403, "permission"), (404, "not-found"), (500, "server"),
])
def test_http_failures_are_classified(status, kind):
    sample, calls = run_collect(configured(), lambda request: httpx.Response(status, json={}))
    assert sample["up"] is False and sample["status_code"] == status
    assert sample["latency_ms"] is None
    assert sample["extra"]["error_kind"] == kind and len(calls) == 1


def test_invalid_json_is_a_protocol_failure():
    sample, _ = run_collect(configured(), lambda request: httpx.Response(
        200, text="not-json", headers={"content-type": "application/json"}))
    assert sample["up"] is False and sample["extra"]["error_kind"] == "protocol"


def test_timeout_is_a_down_sample_with_an_operator_hint():
    def handler(request):
        raise httpx.ReadTimeout("fake timeout", request=request)

    sample, _ = run_collect(configured(), handler)
    assert sample["up"] is False and sample["latency_ms"] is None
    assert sample["extra"]["error_kind"] == "timeout"
    assert sample["extra"]["hint"]


def test_timeout_is_a_poll_wide_budget_not_a_budget_per_request():
    documents = ilo._mock_documents()
    calls = []

    async def slow_handler(request):
        calls.append(request)
        await asyncio.sleep(0.3)
        return document_handler(documents)(request)

    sample = asyncio.run(ilo.collect(
        configured(timeout=1), transport=httpx.MockTransport(slow_handler)))
    assert sample["up"] is False and sample["latency_ms"] is None
    assert sample["extra"]["error_kind"] == "timeout"
    assert 1 <= len(calls) < len(documents)


def test_collector_dispatches_ilo_targets():
    target = validate_target({"name": "Mock iLO", "type": "ilo", "address": "mock-ilo", "transport": "mock"})
    sample = collect_target(target)
    assert sample["target"] == "Mock iLO" and sample["up"] is True
    assert sample["extra"]["kind"] == "ilo"


# --- API secrecy and certificate inspection ---------------------------------------

def test_api_redacts_password_and_partial_edit_preserves_it(temp_db):
    client = TestClient(app)
    created = client.post("/api/targets", json={
        "name": "iLO-01", "type": "ilo", "address": "10.0.0.8",
        "username": "noc-readonly", "password": SECRET, "tls_pin": "ab" * 32,
    })
    assert created.status_code == 201
    assert created.json()["password"] == "" and created.json()["password_set"] is True
    assert SECRET not in created.text

    edited = client.put("/api/targets/iLO-01", json={"address": "10.0.0.9", "password": ""})
    assert edited.status_code == 200
    stored = db.get_target("iLO-01")
    assert stored["password"] == SECRET and stored["address"] == "10.0.0.9"
    assert stored["port"] == 443 and stored["tls_pin"] == "ab" * 32
    assert edited.json()["password"] == "" and edited.json()["password_set"] is True

    listed = client.get("/api/targets").json()[0]
    assert listed["password"] == "" and listed["password_set"] is True
    assert SECRET not in client.get("/api/targets").text


@pytest.mark.parametrize("field", ["name", "address"])
def test_api_partial_edit_rejects_null_required_fields(temp_db, field):
    client = TestClient(app)
    client.post("/api/targets", json={
        "name": "iLO-01", "type": "ilo", "address": "10.0.0.8",
        "username": "noc-readonly", "password": SECRET,
    })
    response = client.put("/api/targets/iLO-01", json={field: None})
    assert response.status_code == 422
    stored = db.get_target("iLO-01")
    assert stored["name"] == "iLO-01" and stored["address"] == "10.0.0.8"


def test_api_can_replace_password_and_explicitly_clear_pin(temp_db):
    client = TestClient(app)
    client.post("/api/targets", json={
        "name": "iLO-01", "type": "ilo", "address": "10.0.0.8",
        "username": "noc-readonly", "password": SECRET, "tls_pin": "ab" * 32,
    })
    edited = client.put("/api/targets/iLO-01", json={"password": "new-fake-password", "tls_pin": ""})
    assert edited.status_code == 200
    stored = db.get_target("iLO-01")
    assert stored["password"] == "new-fake-password" and stored["tls_pin"] == ""


def test_delete_and_restore_keeps_write_only_credential(temp_db):
    client = TestClient(app)
    client.post("/api/targets", json={
        "name": "iLO-01", "type": "ilo", "address": "10.0.0.8",
        "username": "noc-readonly", "password": SECRET,
    })
    assert client.delete("/api/targets/iLO-01").status_code == 204
    restored = client.post("/api/targets/iLO-01/restore")
    assert restored.status_code == 200 and restored.json()["password"] == ""
    assert db.get_target("iLO-01")["password"] == SECRET


def test_certificate_route_inspects_only_address_and_returns_pin(temp_db, monkeypatch):
    observed = []
    certificate = ilo.fingerprint_der(b"fake-api-certificate")

    def probe(host, port, timeout):
        observed.append((host, port, timeout))
        return dict(certificate)

    monkeypatch.setattr(ilo, "probe_certificate", probe)
    response = TestClient(app).post("/api/targets/ilo/certificate", json={
        "address": "https://ilo.corp.local:8443/", "port": 8443, "timeout": 7,
        "username": "ignored", "password": "never-used",
    })
    assert response.status_code == 200
    assert observed == [("ilo.corp.local", 8443, 7)]
    assert response.json()["sha256"] == certificate["sha256"]
    assert response.json()["address"] == "ilo.corp.local"


def test_certificate_route_reports_tls_failure_without_secrets(temp_db, monkeypatch):
    def probe(host, port, timeout):
        raise ilo.ILOError("unreachable", "fake unreachable", "check the address")

    monkeypatch.setattr(ilo, "probe_certificate", probe)
    response = TestClient(app).post("/api/targets/ilo/certificate", json={"address": "10.0.0.8"})
    assert response.status_code == 422
    assert "fake unreachable" in response.json()["detail"]
