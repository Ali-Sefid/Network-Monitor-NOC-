"""SNMP protocol versions, credential secrecy, typed errors and the OID explorer.

No real network I/O: pysnmp's command generator is replaced with fakes that return
the same (errorIndication, errorStatus, errorIndex, varBinds) shape the real one does.
"""
import asyncio
import functools

import pytest
from pysnmp.proto.rfc1902 import (
    Counter32, Counter64, Gauge32, Integer32, IpAddress, ObjectIdentifier, OctetString, TimeTicks,
)
from pysnmp.proto.rfc1905 import NoSuchInstance
from pysnmp.smi.rfc1902 import ObjectIdentity, ObjectType

from app import database as db, snmp
from app.config import settings
from app.targets import validate_target


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "snmp.db"))
    db.init_db()
    yield


@pytest.fixture()
def client(temp_db):
    from fastapi.testclient import TestClient

    from app.main import app
    return TestClient(app)  # no context manager: keep the collector stopped


def snmp_target(**kw):
    base = {"name": "rtr", "type": "snmp", "address": "192.0.2.10", "transport": "pysnmp"}
    return validate_target({**base, **kw})


# --- protocol validation -----------------------------------------------------

def test_protocol_defaults_to_v2c():
    assert snmp_target()["protocol"] == "v2c"


@pytest.mark.parametrize("proto", ["v1", "v2c", "v3"])
def test_every_protocol_is_accepted(proto):
    kw = {"protocol": proto}
    if proto == "v3":
        kw["v3_user"] = "noc"
    assert snmp_target(**kw)["protocol"] == proto


def test_an_unknown_protocol_is_rejected():
    with pytest.raises(ValueError, match="protocol"):
        snmp_target(protocol="v4")


def test_v3_needs_a_username():
    with pytest.raises(ValueError, match="username"):
        snmp_target(protocol="v3")


def test_v3_auth_requires_a_key_of_at_least_8_chars():
    with pytest.raises(ValueError, match="at least 8"):
        snmp_target(protocol="v3", v3_user="noc", v3_auth_protocol="sha", v3_auth_key="short")
    t = snmp_target(protocol="v3", v3_user="noc", v3_auth_protocol="sha", v3_auth_key="authpass123")
    assert t["v3_auth_key"] == "authpass123"


def test_v3_privacy_without_authentication_is_rejected():
    with pytest.raises(ValueError, match="privacy requires authentication"):
        snmp_target(protocol="v3", v3_user="noc", v3_priv_protocol="aes128", v3_priv_key="privpass123")


def test_v3_authpriv_keeps_both_keys():
    t = snmp_target(protocol="v3", v3_user="noc", v3_auth_protocol="sha256",
                    v3_auth_key="authpass123", v3_priv_protocol="aes256", v3_priv_key="privpass123")
    assert t["v3_auth_protocol"] == "sha256" and t["v3_priv_protocol"] == "aes256"
    assert t["v3_priv_key"] == "privpass123"


def test_v3_rejects_unknown_auth_and_priv_protocols():
    with pytest.raises(ValueError, match="auth protocol"):
        snmp_target(protocol="v3", v3_user="noc", v3_auth_protocol="rot13")
    with pytest.raises(ValueError, match="privacy protocol"):
        snmp_target(protocol="v3", v3_user="noc", v3_auth_protocol="sha",
                    v3_auth_key="authpass123", v3_priv_protocol="xor")


def test_a_community_is_not_stored_for_v3():
    t = snmp_target(protocol="v3", v3_user="noc", community="public")
    assert "community" not in t


def test_v2c_still_takes_a_community_and_port():
    t = snmp_target(community="test-community", port=1161)
    assert t["community"] == "test-community" and t["port"] == 1161


# --- credential secrecy ------------------------------------------------------

def test_api_never_returns_snmp_secrets(client):
    created = client.post("/api/targets", json={
        "name": "rtr", "type": "snmp", "address": "192.0.2.10", "protocol": "v3",
        "v3_user": "noc", "v3_auth_protocol": "sha", "v3_auth_key": "authpass123",
        "v3_priv_protocol": "aes128", "v3_priv_key": "privpass123",
    }).json()
    assert created["v3_auth_key"] == "" and created["v3_priv_key"] == ""
    assert created["v3_auth_key_set"] is True and created["v3_priv_key_set"] is True
    assert created["v3_user"] == "noc"  # the username is not a secret

    listed = client.get("/api/targets").json()[0]
    assert listed["v3_auth_key"] == "" and listed["v3_priv_key"] == ""
    assert "authpass123" not in str(listed) and "privpass123" not in str(listed)
    assert db.get_target("rtr")["v3_auth_key"] == "authpass123"  # stored, just never served


def test_editing_another_field_keeps_the_stored_secrets(client):
    client.post("/api/targets", json={
        "name": "rtr", "type": "snmp", "address": "192.0.2.10",
        "protocol": "v3", "v3_user": "noc", "v3_auth_protocol": "sha",
        "v3_auth_key": "authpass123", "v3_priv_protocol": "aes128", "v3_priv_key": "privpass123",
    })
    client.put("/api/targets/rtr", json={"name": "rtr", "type": "snmp", "address": "192.0.2.99"})
    stored = db.get_target("rtr")
    assert stored["address"] == "192.0.2.99"
    assert stored["v3_auth_key"] == "authpass123" and stored["v3_priv_key"] == "privpass123"
    assert stored["protocol"] == "v3" and stored["v3_user"] == "noc"
    assert stored["v3_auth_protocol"] == "sha" and stored["v3_priv_protocol"] == "aes128"


def test_switching_to_v2c_drops_the_v3_credentials(client):
    client.post("/api/targets", json={
        "name": "rtr", "type": "snmp", "address": "192.0.2.10",
        "protocol": "v3", "v3_user": "noc", "v3_auth_protocol": "sha",
        "v3_auth_key": "authpass123",
    })
    client.put("/api/targets/rtr", json={"name": "rtr", "type": "snmp",
                                         "address": "192.0.2.10", "protocol": "v2c",
                                         "community": "test-community"})
    stored = db.get_target("rtr")
    assert stored["protocol"] == "v2c" and stored["community"] == "test-community"
    assert "v3_auth_key" not in stored and "v3_user" not in stored


def test_a_new_secret_replaces_the_old_one(client):
    client.post("/api/targets", json={"name": "rtr", "type": "snmp", "address": "192.0.2.10",
                                      "community": "old-pass"})
    client.put("/api/targets/rtr", json={"name": "rtr", "type": "snmp",
                                         "address": "192.0.2.10", "community": "test-community"})
    assert db.get_target("rtr")["community"] == "test-community"


def test_undo_restores_the_credentials_the_browser_never_saw(client):
    client.post("/api/targets", json={
        "name": "rtr", "type": "snmp", "address": "192.0.2.10", "protocol": "v3",
        "v3_user": "noc", "v3_auth_protocol": "sha", "v3_auth_key": "authpass123",
        "v3_priv_protocol": "aes128", "v3_priv_key": "privpass123",
    })
    assert client.delete("/api/targets/rtr").status_code == 204
    assert db.get_target("rtr") is None
    restored = client.post("/api/targets/rtr/restore")
    assert restored.status_code == 200
    body = restored.json()
    assert body["v3_auth_key"] == "" and body["v3_auth_key_set"] is True
    assert "authpass123" not in str(body) and "privpass123" not in str(body)
    stored = db.get_target("rtr")
    assert stored["v3_auth_key"] == "authpass123" and stored["v3_priv_key"] == "privpass123"
    assert stored["protocol"] == "v3" and stored["v3_user"] == "noc"


def test_restore_refuses_to_overwrite_a_live_target(client):
    client.post("/api/targets", json={"name": "rtr", "type": "snmp", "address": "192.0.2.10",
                                      "community": "test-community"})
    client.delete("/api/targets/rtr")
    client.post("/api/targets", json={"name": "rtr", "type": "snmp", "address": "192.0.2.11",
                                      "community": "other"})
    assert client.post("/api/targets/rtr/restore").status_code == 409
    assert db.get_target("rtr")["community"] == "other"


def test_restore_without_a_snapshot_says_so(client):
    r = client.post("/api/targets/never-existed/restore")
    assert r.status_code == 404 and "Nothing to restore" in r.json()["detail"]


# --- credentials reach pysnmp ------------------------------------------------

def test_v1_and_v2c_build_community_auth_with_the_right_model():
    from pysnmp.hlapi.v3arch.asyncio import CommunityData
    v1 = snmp._auth_data({"protocol": "v1", "community": "test-community"})
    v2 = snmp._auth_data({"protocol": "v2c", "community": "test-community"})
    assert isinstance(v1, CommunityData) and isinstance(v2, CommunityData)
    assert v1.security_model == 1 and v2.security_model == 2
    assert str(v1.communityName) == "test-community"


def test_v3_builds_usm_auth_with_the_selected_protocols():
    from pysnmp.hlapi.v3arch.asyncio import UsmUserData, usmHMAC192SHA256AuthProtocol, usmAesCfb128Protocol
    auth = snmp._auth_data({"protocol": "v3", "v3_user": "noc", "v3_auth_protocol": "sha256",
                            "v3_auth_key": "authpass123", "v3_priv_protocol": "aes128",
                            "v3_priv_key": "privpass123"})
    assert isinstance(auth, UsmUserData)
    assert str(auth.userName) == "noc"
    assert auth.authentication_protocol == usmHMAC192SHA256AuthProtocol
    assert auth.privacy_protocol == usmAesCfb128Protocol


def test_v3_without_auth_is_noauthnopriv():
    from pysnmp.hlapi.v3arch.asyncio import usmNoAuthProtocol, usmNoPrivProtocol
    auth = snmp._auth_data({"protocol": "v3", "v3_user": "noc"})
    assert auth.authentication_protocol == usmNoAuthProtocol
    assert auth.privacy_protocol == usmNoPrivProtocol


# --- error classification ----------------------------------------------------

def test_a_timeout_is_diagnosed_as_no_response_with_a_hint():
    err = snmp._classify("No SNMP response received before timeout", None, "1.3.6.1.2.1.1.1.0")
    assert err.kind == "no-response"
    assert "1.3.6.1.2.1.1.1.0" in err.message
    assert "community" in err.hint


def test_v3_credential_errors_are_diagnosed_as_auth():
    for text in ("Wrong SNMP PDU digest", "SNMP message marked as not authentic",
                 "Unknown security name", "Decryption error"):
        assert snmp._classify(text, None).kind == "auth"


def test_agent_refusals_are_diagnosed_separately_from_silence():
    class Status:
        def __init__(self, t): self.t = t
        def prettyPrint(self): return self.t
    assert snmp._classify(None, Status("noSuchName"), "1.2.3").kind == "no-such-oid"
    assert snmp._classify(None, Status("authorizationError")).kind == "authorization"
    assert snmp._classify(None, Status("tooBig")).kind == "too-big"


def test_v2c_missing_values_are_not_rendered_as_data():
    from pysnmp.proto.rfc1905 import NoSuchObject
    err = snmp._missing(NoSuchObject(), "1.3.6.1.2.1.1.9.0")
    assert err is not None and err.kind == "no-such-oid"
    assert snmp._missing(OctetString("RouterOS"), "1.2.3") is None


# --- OID normalization -------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.1.0"),
    (".1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.1.0"),
    ("iso.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.1.0"),
    ("ISO.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.1.0"),
    ("iso", "1"),
    ("  1.3.6.1.2.1.2.2  ", "1.3.6.1.2.1.2.2"),
])
def test_oid_forms_operators_paste_are_accepted(raw, expected):
    assert snmp.normalize_oid(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "sysDescr.0", "SNMPv2-MIB::sysDescr.0", "1.2.x", "1..2", "99999999999"])
def test_bad_oids_are_rejected_with_guidance(raw):
    with pytest.raises(ValueError):
        snmp.normalize_oid(raw)


# --- value rendering ---------------------------------------------------------

def test_values_render_with_their_snmp_type():
    assert snmp._render(OctetString("RouterOS RB1100Dx4")) == ("STRING", "RouterOS RB1100Dx4")
    assert snmp._render(Integer32(17)) == ("INTEGER", "17")
    assert snmp._render(Counter32(123456)) == ("Counter32", "123456")
    assert snmp._render(Counter64(2**40)) == ("Counter64", str(2**40))
    assert snmp._render(Gauge32(7)) == ("Gauge32", "7")
    assert snmp._render(IpAddress("192.0.2.10")) == ("IpAddress", "192.0.2.10")
    assert snmp._render(ObjectIdentifier("1.3.6.1.4.1.14988.1"))[0] == "OID"


def test_binary_strings_render_as_hex_not_mojibake():
    label, value = snmp._render(OctetString(bytes([0x00, 0x01, 0xFF])))
    assert label == "Hex-STRING" and value == "00 01 FF"


def test_timeticks_render_as_ticks_and_a_readable_duration():
    label, value = snmp._render(TimeTicks(899110200))
    assert label == "Timeticks"
    assert value.startswith("(899110200) 104d ")


# --- the explorer ------------------------------------------------------------

class FakeEngine:
    def close_dispatcher(self): pass


def fake_session(monkeypatch, get_result=None, walk_pages=None):
    """Replace the pysnmp transport with canned responses."""
    async def session(self, *a, **kw):
        return FakeEngine(), None, None, None
    monkeypatch.setattr(snmp.PysnmpClient, "_session", session)

    async def get_cmd(*a, **kw):
        return get_result

    async def walk_cmd(*a, **kw):
        for page in walk_pages or []:
            yield page

    import pysnmp.hlapi.v3arch.asyncio as hlapi
    monkeypatch.setattr(hlapi, "get_cmd", get_cmd)
    monkeypatch.setattr(hlapi, "walk_cmd", walk_cmd)


def vb(oid, value):
    """A varbind as pysnmp hands it back: resolved, so [0]/[1] are readable."""
    return (ObjectType(ObjectIdentity(oid), value).resolve_with_mib(_mib_view()),)


@functools.lru_cache(maxsize=1)
def _mib_view():
    from pysnmp.smi import builder, view
    mib_builder = builder.MibBuilder()
    mib_builder.load_modules("SNMPv2-SMI", "SNMPv2-MIB")
    return view.MibViewController(mib_builder)


def test_explorer_get_returns_a_typed_row(monkeypatch):
    fake_session(monkeypatch, get_result=(None, 0, 0, vb("1.3.6.1.2.1.1.1.0", OctetString("RouterOS RB1100Dx4"))))
    out = asyncio.run(snmp.query_target(snmp_target(), "iso.3.6.1.2.1.1.1.0", "get"))
    assert out["oid"] == "1.3.6.1.2.1.1.1.0" and out["mode"] == "get"
    assert out["rows"] == [{"oid": "1.3.6.1.2.1.1.1.0", "type": "STRING", "value": "RouterOS RB1100Dx4"}]
    assert out["truncated"] is False and out["protocol"] == "v2c"


def test_explorer_walk_stays_inside_the_subtree(monkeypatch):
    pages = [
        (None, 0, 0, vb("1.3.6.1.2.1.2.2.1.2.1", OctetString("ether1"))),
        (None, 0, 0, vb("1.3.6.1.2.1.2.2.1.2.2", OctetString("ether2"))),
        (None, 0, 0, vb("1.3.6.1.2.1.3.1.1.1.1", Integer32(1))),  # left the subtree
    ]
    fake_session(monkeypatch, walk_pages=pages)
    out = asyncio.run(snmp.query_target(snmp_target(), "1.3.6.1.2.1.2.2.1.2", "walk"))
    assert [r["value"] for r in out["rows"]] == ["ether1", "ether2"]
    assert out["truncated"] is False


def test_explorer_walk_caps_rows_and_flags_truncation(monkeypatch):
    pages = [(None, 0, 0, vb(f"1.3.6.1.2.1.2.2.1.2.{i}", OctetString(f"ether{i}"))) for i in range(1, 12)]
    fake_session(monkeypatch, walk_pages=pages)
    out = asyncio.run(snmp.query_target(snmp_target(), "1.3.6.1.2.1.2.2.1.2", "walk", max_rows=5))
    assert len(out["rows"]) == 5 and out["truncated"] is True


def test_explorer_walk_of_an_empty_subtree_is_empty_not_an_error(monkeypatch):
    fake_session(monkeypatch, walk_pages=[])
    out = asyncio.run(snmp.query_target(snmp_target(), "1.3.6.1.4.1.99999", "walk"))
    assert out["rows"] == [] and out["truncated"] is False


def test_explorer_get_of_a_missing_oid_raises_a_typed_error(monkeypatch):
    from pysnmp.proto.rfc1905 import NoSuchInstance
    fake_session(monkeypatch, get_result=(None, 0, 0, vb("1.2.3.0", NoSuchInstance())))
    with pytest.raises(snmp.SNMPError) as exc:
        asyncio.run(snmp.query_target(snmp_target(), "1.2.3.0", "get"))
    assert exc.value.kind == "no-such-oid"


def test_explorer_refuses_the_mock_transport():
    with pytest.raises(ValueError, match="mock transport"):
        asyncio.run(snmp.query_target(snmp_target(transport="mock"), "1.2.3", "get"))


def test_explorer_refuses_non_snmp_targets():
    with pytest.raises(ValueError, match="SNMP targets"):
        asyncio.run(snmp.query_target({"name": "p", "type": "ping", "address": "1.1.1.1"}, "1.2.3"))


def test_explorer_rejects_a_bad_mode():
    with pytest.raises(ValueError, match="mode"):
        asyncio.run(snmp.query_target(snmp_target(), "1.2.3", "set"))


def test_explorer_clamps_the_row_cap(monkeypatch):
    pages = [(None, 0, 0, vb(f"1.2.3.{i}", Integer32(i))) for i in range(1, 600)]
    fake_session(monkeypatch, walk_pages=pages)
    out = asyncio.run(snmp.query_target(snmp_target(), "1.2.3", "walk", max_rows=99999))
    assert len(out["rows"]) == snmp.QUERY_MAX_ROWS


# --- explorer API ------------------------------------------------------------

def test_api_explorer_get(client, monkeypatch):
    client.post("/api/targets", json={"name": "rtr", "type": "snmp", "address": "192.0.2.10"})
    fake_session(monkeypatch, get_result=(None, 0, 0, vb("1.3.6.1.2.1.1.5.0", OctetString("Banino-Jouybar-1100"))))
    r = client.post("/api/targets/rtr/snmp/query", json={"oid": "iso.3.6.1.2.1.1.5.0", "mode": "get"})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["rows"][0]["value"] == "Banino-Jouybar-1100"
    assert body["address"] == "192.0.2.10"


def test_api_explorer_reports_a_failure_without_a_500(client, monkeypatch):
    client.post("/api/targets", json={"name": "rtr", "type": "snmp", "address": "192.0.2.10"})
    fake_session(monkeypatch, get_result=("No SNMP response received before timeout", 0, 0, ()))
    body = client.post("/api/targets/rtr/snmp/query", json={"oid": "1.2.3.0"}).json()
    assert body["ok"] is False and body["error_kind"] == "no-response"
    assert body["rows"] == [] and body["hint"]


def test_api_explorer_validates_input(client):
    client.post("/api/targets", json={"name": "rtr", "type": "snmp", "address": "192.0.2.10"})
    client.post("/api/targets", json={"name": "p", "type": "ping", "address": "1.1.1.1"})
    assert client.post("/api/targets/rtr/snmp/query", json={"oid": "nonsense"}).status_code == 422
    assert client.post("/api/targets/p/snmp/query", json={"oid": "1.2.3"}).status_code == 422
    assert client.post("/api/targets/nope/snmp/query", json={"oid": "1.2.3"}).status_code == 404
    assert client.post("/api/targets/rtr/snmp/query", json={"oid": "1.2.3", "mode": "set"}).status_code == 422


def test_api_explorer_never_leaks_credentials(client, monkeypatch):
    client.post("/api/targets", json={"name": "rtr", "type": "snmp", "address": "192.0.2.10",
                                      "community": "test-community"})
    fake_session(monkeypatch, get_result=("No SNMP response received before timeout", 0, 0, ()))
    body = client.post("/api/targets/rtr/snmp/query", json={"oid": "1.2.3.0"}).json()
    assert "test-community" not in str(body)


# --- memory from the HOST-RESOURCES storage table -----------------------------

def fake_poll_session(monkeypatch, gets, walks):
    """Per-OID canned GETs and walks, matching the OIDs poll() actually sends."""
    async def session(self, *a, **kw):
        return FakeEngine(), None, None, None

    async def get_cmd(*a, **kw):
        oid = str(a[4].resolve_with_mib(_mib_view())[0])
        # A real agent answers NoSuchInstance for a GET on a subtree or a dead index.
        return (None, 0, 0, vb(oid, gets.get(oid, NoSuchInstance())))

    async def walk_cmd(*a, **kw):
        for page in walks.get(str(a[4].resolve_with_mib(_mib_view())[0]), []):
            yield page

    import pysnmp.hlapi.v3arch.asyncio as hlapi
    monkeypatch.setattr(snmp.PysnmpClient, "_session", session)
    monkeypatch.setattr(hlapi, "get_cmd", get_cmd)
    monkeypatch.setattr(hlapi, "walk_cmd", walk_cmd)


POLL_GETS = {
    snmp.OID_SYS_NAME: OctetString("rtr"),
    snmp.OID_SYS_DESCR: OctetString("RouterOS"),
    snmp.OID_SYS_UPTIME: TimeTicks(8640000),
}


def poll_walks(storage_rows=()):
    return {
        snmp.OID_IF_DESCR: [(None, 0, 0, vb(f"{snmp.OID_IF_DESCR}.1", OctetString("ether1")))],
        snmp.OID_IF_OPER_STATUS: [(None, 0, 0, vb(f"{snmp.OID_IF_OPER_STATUS}.1", Integer32(1)))],
        snmp.OID_IF_IN_OCTETS: [(None, 0, 0, vb(f"{snmp.OID_IF_IN_OCTETS}.1", Counter32(100)))],
        snmp.OID_IF_OUT_OCTETS: [(None, 0, 0, vb(f"{snmp.OID_IF_OUT_OCTETS}.1", Counter32(200)))],
        snmp.OID_HR_CPU_LOAD: [(None, 0, 0, vb(f"{snmp.OID_HR_CPU_LOAD}.1", Integer32(7)))],
        snmp.OID_HR_STORAGE: [(None, 0, 0, tuple(r[0] for r in storage_rows))] if storage_rows else [],
    }


def test_poll_computes_memory_from_the_ram_storage_row(monkeypatch):
    rows = (
        vb(f"{snmp.OID_HR_STORAGE}.2.65536", ObjectIdentifier(snmp.OID_HR_STORAGE_RAM)),
        vb(f"{snmp.OID_HR_STORAGE}.3.65536", OctetString("main memory")),
        vb(f"{snmp.OID_HR_STORAGE}.5.65536", Integer32(1048576)),
        vb(f"{snmp.OID_HR_STORAGE}.6.65536", Integer32(117868)),
        vb(f"{snmp.OID_HR_STORAGE}.5.131072", Integer32(131072)),
        vb(f"{snmp.OID_HR_STORAGE}.6.131072", Integer32(74616)),
    )
    fake_poll_session(monkeypatch, POLL_GETS, poll_walks(rows))
    out = snmp.PysnmpClient(snmp_target()).poll()
    assert out["mem_percent"] == 11.2
    assert out["cpu_percent"] == 7.0


def test_poll_memory_falls_back_to_the_storage_description(monkeypatch):
    rows = (
        vb(f"{snmp.OID_HR_STORAGE}.3.1", OctetString("Main Memory")),
        vb(f"{snmp.OID_HR_STORAGE}.5.1", Integer32(1000)),
        vb(f"{snmp.OID_HR_STORAGE}.6.1", Integer32(250)),
    )
    fake_poll_session(monkeypatch, POLL_GETS, poll_walks(rows))
    out = snmp.PysnmpClient(snmp_target()).poll()
    assert out["mem_percent"] == 25.0


def test_poll_memory_is_none_without_a_storage_table(monkeypatch):
    fake_poll_session(monkeypatch, POLL_GETS, poll_walks())
    out = snmp.PysnmpClient(snmp_target()).poll()
    assert out["mem_percent"] is None and out["cpu_percent"] == 7.0


# --- sweep 2: one unreadable varbind must not fail the whole poll -------------

def test_poll_survives_garbage_and_missing_interface_counters(monkeypatch):
    from app.bandwidth import interface_rates

    walks = poll_walks()
    walks[snmp.OID_IF_OPER_STATUS] = [
        (None, 0, 0, vb(f"{snmp.OID_IF_OPER_STATUS}.1", OctetString("n/a")))]
    fake_poll_session(monkeypatch, POLL_GETS, walks)
    earlier = snmp.PysnmpClient(snmp_target()).poll()
    walks[snmp.OID_IF_IN_OCTETS] = []  # the agent omitted this subtree
    out = snmp.PysnmpClient(snmp_target()).poll()
    iface = out["interfaces"][0]
    assert iface["oper_status"] == "down", "an unreadable status must not be reported as up"
    assert iface["in_octets"] is None and iface["out_octets"] == 200
    rates = interface_rates([{"ts": 0, "extra": earlier}, {"ts": 15, "extra": out}])
    assert rates[0]["points"] == [{"ts": 15, "in_bps": None, "out_bps": 0.0}]


def test_poll_skips_an_unreadable_cpu_core(monkeypatch):
    walks = poll_walks()
    walks[snmp.OID_HR_CPU_LOAD] = [
        (None, 0, 0, vb(f"{snmp.OID_HR_CPU_LOAD}.1", Integer32(10))),
        (None, 0, 0, vb(f"{snmp.OID_HR_CPU_LOAD}.2", OctetString("busy"))),
    ]
    fake_poll_session(monkeypatch, POLL_GETS, walks)
    assert snmp.PysnmpClient(snmp_target()).poll()["cpu_percent"] == 10.0


def test_poll_cpu_is_none_when_no_core_is_readable(monkeypatch):
    walks = poll_walks()
    walks[snmp.OID_HR_CPU_LOAD] = [
        (None, 0, 0, vb(f"{snmp.OID_HR_CPU_LOAD}.1", OctetString("?")))]
    fake_poll_session(monkeypatch, POLL_GETS, walks)
    assert snmp.PysnmpClient(snmp_target()).poll()["cpu_percent"] is None


# --- sweep 2: a walk that dies halfway must say so ----------------------------

def test_walk_error_after_rows_is_flagged_truncated(monkeypatch):
    pages = [
        (None, 0, 0, vb("1.3.6.1.2.1.2.2.1.2.1", OctetString("ether1"))),
        ("No SNMP response received before timeout", 0, 0, ()),
    ]
    fake_session(monkeypatch, walk_pages=pages)
    out = asyncio.run(snmp.query_target(snmp_target(), "1.3.6.1.2.1.2.2.1.2", "walk"))
    assert len(out["rows"]) == 1
    assert out["truncated"] is True, "partial results were presented as the whole subtree"


def test_end_of_mib_after_rows_is_a_clean_stop(monkeypatch):
    pages = [
        (None, 0, 0, vb("1.3.6.1.2.1.2.2.1.2.1", OctetString("ether1"))),
        ("endOfMibView", 0, 0, ()),
    ]
    fake_session(monkeypatch, walk_pages=pages)
    out = asyncio.run(snmp.query_target(snmp_target(), "1.3.6.1.2.1.2.2.1.2", "walk"))
    assert len(out["rows"]) == 1 and out["truncated"] is False


def test_walk_error_before_any_row_is_a_typed_failure(monkeypatch):
    fake_session(monkeypatch, walk_pages=[("No SNMP response received before timeout", 0, 0, ())])
    with pytest.raises(snmp.SNMPError):
        asyncio.run(snmp.query_target(snmp_target(), "1.3.6.1.2.1.2.2.1.2", "walk"))


def test_a_trailing_dot_oid_gets_a_clear_message():
    with pytest.raises(ValueError, match="empty sub-identifier"):
        snmp.normalize_oid("1.3.6.")


# --- explorer OIDs drive monitoring only when the user turns them on ----------

CUSTOM_CPU = "1.3.6.1.4.1.14988.1.1.3.10"     # a vendor CPU subtree (per-core rows)
CUSTOM_MEM = "1.3.6.1.4.1.14988.1.1.3.11.0"   # a vendor memory instance


def test_custom_oid_fields_default_off_and_are_normalized():
    t = snmp_target()
    assert t["custom_oids"] is False and t["cpu_oid"] == "" and t["mem_oid"] == ""
    t = snmp_target(custom_oids=True, cpu_oid="iso.3.6.1.4.1.14988.1.1.3.10", mem_oid=".1.2.3.0")
    assert t["custom_oids"] is True
    assert t["cpu_oid"] == CUSTOM_CPU and t["mem_oid"] == "1.2.3.0"


def test_a_bad_custom_oid_is_rejected_at_save():
    with pytest.raises(ValueError, match="CPU monitoring OID"):
        snmp_target(cpu_oid="hrProcessorLoad")
    with pytest.raises(ValueError, match="memory monitoring OID"):
        snmp_target(mem_oid="1.3.6.")


def test_stored_custom_oids_are_ignored_while_the_toggle_is_off(monkeypatch):
    walks = poll_walks()
    walks[CUSTOM_CPU] = [(None, 0, 0, vb(f"{CUSTOM_CPU}.1", Integer32(91)))]
    fake_poll_session(monkeypatch, {**POLL_GETS, CUSTOM_MEM: Integer32(63)}, walks)
    out = snmp.PysnmpClient(snmp_target(cpu_oid=CUSTOM_CPU, mem_oid=CUSTOM_MEM)).poll()
    assert out["cpu_percent"] == 7.0      # standard hrProcessorLoad, not the vendor OID
    assert out["mem_percent"] is None     # standard hrStorageTable, which is empty here
    assert out["custom_oid_error"] is None


def test_enabled_custom_oids_replace_the_defaults(monkeypatch):
    walks = poll_walks()
    walks[CUSTOM_CPU] = [
        (None, 0, 0, vb(f"{CUSTOM_CPU}.1", Integer32(40))),
        (None, 0, 0, vb(f"{CUSTOM_CPU}.2", Integer32(60))),
    ]
    fake_poll_session(monkeypatch, {**POLL_GETS, CUSTOM_MEM: Gauge32(63)}, walks)
    out = snmp.PysnmpClient(snmp_target(custom_oids=True, cpu_oid=CUSTOM_CPU, mem_oid=CUSTOM_MEM)).poll()
    assert out["cpu_percent"] == 50.0   # subtree averaged
    assert out["mem_percent"] == 63.0   # instance GET
    assert out["custom_oid_error"] is None


def test_an_adopted_explorer_row_is_read_as_an_instance(monkeypatch):
    """The regression: walking hrProcessorLoad.2 returns nothing (the next OID already
    leaves the subtree), so an adopted row reported 'no percentage' while GET showed one."""
    row = f"{snmp.OID_HR_CPU_LOAD}.2"
    walks = poll_walks()
    walks[snmp.OID_HR_CPU_LOAD] = [
        (None, 0, 0, vb(f"{snmp.OID_HR_CPU_LOAD}.1", Integer32(90))),
        (None, 0, 0, vb(row, Integer32(12))),
    ]
    fake_poll_session(monkeypatch, {**POLL_GETS, row: Integer32(12)}, walks)
    out = snmp.PysnmpClient(snmp_target(custom_oids=True, cpu_oid=row)).poll()
    assert out["cpu_percent"] == 12.0   # the adopted core, not the 51.0 subtree average
    assert out["custom_oid_error"] is None


def test_enabled_toggle_with_blank_fields_still_uses_the_defaults(monkeypatch):
    fake_poll_session(monkeypatch, POLL_GETS, poll_walks())
    out = snmp.PysnmpClient(snmp_target(custom_oids=True)).poll()
    assert out["cpu_percent"] == 7.0 and out["custom_oid_error"] is None


def test_an_unanswered_custom_oid_does_not_mark_the_device_down(monkeypatch):
    fake_poll_session(monkeypatch, {**POLL_GETS, CUSTOM_MEM: Integer32(4000)}, poll_walks())
    t = snmp_target(custom_oids=True, cpu_oid="1.3.6.1.4.1.99999.1", mem_oid=CUSTOM_MEM)
    out = snmp.PysnmpClient(t).poll()
    assert out["sys_name"] == "rtr"                 # the poll itself succeeded
    assert out["cpu_percent"] is None and out["mem_percent"] is None
    assert "did not return a percentage" in out["custom_oid_error"]
    assert "CPU OID" in out["custom_oid_error"] and "Memory OID" in out["custom_oid_error"]


def test_a_missing_custom_instance_is_reported_not_fatal(monkeypatch):
    fake_poll_session(monkeypatch, {**POLL_GETS, CUSTOM_MEM: NoSuchInstance()}, poll_walks())
    out = snmp.PysnmpClient(snmp_target(custom_oids=True, mem_oid=CUSTOM_MEM)).poll()
    assert out["mem_percent"] is None
    assert "Memory OID" in out["custom_oid_error"]
    assert out["cpu_percent"] == 7.0                # the untouched default still works


def test_poll_snmp_surfaces_the_custom_oid_problem(monkeypatch):
    fake_poll_session(monkeypatch, POLL_GETS, poll_walks())
    sample = snmp.poll_snmp(snmp_target(custom_oids=True, cpu_oid="1.3.6.1.4.1.99999.1"))
    assert sample["up"] is True and sample["cpu"] is None
    assert "CPU OID" in sample["extra"]["custom_oid_error"]


def test_api_stores_the_toggle_and_the_oids(client):
    r = client.post("/api/targets", json={
        "name": "rtr", "type": "snmp", "address": "192.0.2.10",
        "custom_oids": True, "cpu_oid": CUSTOM_CPU, "mem_oid": CUSTOM_MEM,
    })
    assert r.status_code == 201
    stored = db.get_target("rtr")
    assert stored["custom_oids"] is True and stored["cpu_oid"] == CUSTOM_CPU
    listed = client.get("/api/targets").json()[0]
    assert listed["custom_oids"] is True and listed["mem_oid"] == CUSTOM_MEM
    # Turning the toggle off keeps the OIDs so turning it back on loses nothing.
    client.put("/api/targets/rtr", json={"name": "rtr", "type": "snmp", "address": "192.0.2.10",
                                         "custom_oids": False, "cpu_oid": CUSTOM_CPU})
    stored = db.get_target("rtr")
    assert stored["custom_oids"] is False and stored["cpu_oid"] == CUSTOM_CPU


def test_connection_diagnostics_identify_collector_on_timeout(client, monkeypatch):
    from app import api
    client.post("/api/targets", json={"name": "diag", "type": "snmp", "address": "127.0.0.2", "port": 1161})
    monkeypatch.setattr(api, "_source_address", lambda address, port: "127.0.0.1")
    fake_session(monkeypatch, get_result=("No SNMP response received before timeout", 0, 0, ()))
    response = client.post("/api/targets/diag/snmp/query", json={"oid": "1.3.6.1.2.1.1.3.0", "diagnostics": True})
    result = response.json()
    assert result["collector"] and result["source_ip"] == "127.0.0.1"
    assert result["protocol"] == "v2c" and result["port"] == 1161
    assert result["error_kind"] == "no-response"
