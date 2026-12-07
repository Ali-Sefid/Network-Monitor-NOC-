"""Tests for ESXi / vCenter monitoring: a fake vSphere object graph, no network.

pyVmomi is used for its type model only. SmartConnect, the TLS handshake and every
SOAP call are replaced, so nothing here opens a socket to a management interface
(AGENTS.md §7). The fake content returns property pages in the shape a real
hypervisor sends, which is what lets the live read path be tested at all.
"""
import asyncio
import hashlib
import json
import socket
import ssl
import time

import pytest
from pyVmomi import vim

from app import database as db
from app import scheduler, vmware
from app.collector import collect_target
from app.config import settings
from app.targets import validate_target

SECRET = "sup3r-s3cret-pw"


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    """Every test here touches the connection row, so none may see the real database."""
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "vmware.db"))
    db.init_db()
    _reset()
    yield
    _reset()


def _reset():
    """Module globals are per-process: a leaked session or task would poison the next test."""
    vmware._session.update(si=None, stamp="")
    vmware._state = None
    vmware._task = None
    vmware._UNSUPPORTED_PATHS.clear()
    vmware._cancel = None
    vmware._forgotten = None


# --- fake vSphere -------------------------------------------------------------------

class _Bag:
    """Object with arbitrary attributes — stands in for any vSphere data object."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


class FakeStub:
    """ServiceInstance stub: ManagedObject constructors only store it."""


class FakeRef:
    """Managed-object reference: the vSphere read path only ever reads _moId off it."""

    def __init__(self, moid):
        self._moId = moid

    def __str__(self):
        return self._moId


def live_rows():
    """Property pages in exactly the shape the mock host/VM/datastore rows already use."""
    return {
        "HostSystem": [dict(vmware._MOCK_HOST_ROW)],
        "VirtualMachine": [vmware._mock_vm_row(spec) for spec in vmware._MOCK_VM_SPECS],
        "Datastore": [dict(row) for row in vmware._MOCK_DATASTORE_ROWS],
    }


class FakePropertyCollector:
    """Answers a FilterSpec the way vSphere does: rows of the type, requested paths only."""

    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    def reject(self, paths):
        """Hook for a build that hides a path; the base collector answers every request."""

    def RetrieveContents(self, specs):
        pages = []
        for spec in specs:
            obj = spec.objectSet[0].obj
            prop = spec.propSet[0]
            label = vmware._type_name(prop.type)
            paths = list(prop.pathSet or [])
            # A container view asks for every object of the type; a spec rooted at one
            # managed object (the poll path) asks for that object alone.
            moid = None if isinstance(obj, vim.view.ContainerView) else getattr(obj, "_moId", None)
            self.calls.append({"type": label, "paths": paths, "moid": moid})
            self.reject(paths)
            for row in self.rows.get(label, []):
                if moid is not None and row["_moid"] != moid:
                    continue
                pages.append(_Bag(obj=FakeRef(row["_moid"]),
                                  propSet=[_Bag(name=name, val=row.get(name))
                                           for name in paths]))
        return pages


class FakeContainerView(vim.view.ContainerView):
    """CreateContainerView's answer. pyVmomi type-checks ObjectSpec.obj, so the view
    has to be a real ManagedObject; only the tracked `destroyed` flag is ours."""

    def __init__(self, moid, objs):
        vim.view.ContainerView.__init__(self, moid, FakeStub())
        object.__setattr__(self, "_objs", objs)
        object.__setattr__(self, "destroyed", False)

    def Destroy(self):
        object.__setattr__(self, "destroyed", True)


class FakeViewManager:
    def __init__(self, rows):
        self.rows = rows
        self.views = []

    def CreateContainerView(self, root, types, recursive):
        label = vmware._type_name(types[0])
        view = FakeContainerView(f"view-{len(self.views) + 1}",
                                 [FakeRef(row["_moid"]) for row in self.rows.get(label, [])])
        self.views.append((label, view))
        return view


def fake_about(api_type="HostAgent"):
    return _Bag(apiType=api_type, name="VMware ESXi", fullName="VMware ESXi 8.0.3",
                vendor="VMware, Inc.", version="8.0.3", build="24022510",
                instanceUuid="500-fake-instance")


class FakeServiceInstance:
    def __init__(self, rows=None, about=None):
        self._stub = FakeStub()
        rows = rows or live_rows()
        self._content = _Bag(
            rootFolder=FakeRef("domain-c1"), about=about or fake_about(),
            propertyCollector=FakePropertyCollector(rows), viewManager=FakeViewManager(rows))

    def RetrieveContent(self):
        return self._content


class FakeSDK:
    """Replaces SmartConnect/Disconnect so a login is recorded instead of attempted."""

    def __init__(self, si=None):
        self.si = si or FakeServiceInstance()
        self.logins = []
        self.disconnects = []

    def SmartConnect(self, **kwargs):
        self.logins.append(kwargs)
        return self.si

    def Disconnect(self, si):
        self.disconnects.append(si)

    def sdk(self):
        from pyVmomi import vim, vmodl
        return vim, vmodl, self.SmartConnect, self.Disconnect


def cert_for(seed: str) -> dict:
    info = vmware.fingerprint_der(seed.encode())
    info["tls_version"] = "TLSv1.2"
    return info


def live_env(monkeypatch, *, api_type="HostAgent", seed="esx-fake-cert", rows=None):
    """Patch out the handshake and the SDK; returns (certificate, fake sdk)."""
    cert = cert_for(seed)
    monkeypatch.setattr(vmware, "probe_certificate",
                        lambda host, port=vmware.DEFAULT_PORT, timeout=None: dict(cert))
    fake = FakeSDK(FakeServiceInstance(rows=rows, about=fake_about(api_type)))
    monkeypatch.setattr(vmware, "_sdk", fake.sdk)
    return cert, fake


def connect_live(monkeypatch, host="10.0.0.5", *, api_type="HostAgent", seed="esx-fake-cert",
                 rows=None, **kwargs):
    """The full approval dance against fakes, so a test starts from a live connection."""
    cert, fake = live_env(monkeypatch, api_type=api_type, seed=seed, rows=rows)
    result = asyncio.run(vmware.connect(host, user="readonly@vsphere.local", password=SECRET,
                                        approve=cert["sha256"], **kwargs))
    assert result["status"] == "connected"
    return result, fake, cert


def configured(mode="mock", pin="ab" * 32):
    vmware.save_connection({"host": "10.0.0.5", "user": "r", "password": SECRET,
                            "pin": pin, "mock": mode == "mock"})


# --- address + fingerprint parsing ---------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("10.0.0.5", ("10.0.0.5", None)),
    ("  10.0.0.5  ", ("10.0.0.5", None)),
    ("https://10.0.0.5/ui/", ("10.0.0.5", None)),
    ("ESX-Corp.Local", ("esx-corp.local", None)),
    ("esx.corp.local:8443", ("esx.corp.local", 8443)),
    ("http://vc.corp.local:443/folder/mob", ("vc.corp.local", 443)),
    ("[fe80::1]:443", ("fe80::1", 443)),
])
def test_normalize_host_accepts_what_an_operator_pastes(raw, expected):
    assert vmware.normalize_host(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "https://", "not a host!", "10.0.0.5:0",
                                 "10.0.0.5:70000", "10.0.0.5:abc", "-esx.corp.local"])
def test_normalize_host_rejects_ambiguity(raw):
    with pytest.raises(ValueError):
        vmware.normalize_host(raw)


def test_clean_pin_accepts_colons_and_case():
    assert vmware.clean_pin("AB:CD:" + "ef" * 30) == "abcd" + "ef" * 30


def test_clean_pin_bounds_and_empty():
    assert vmware.clean_pin("") == ""
    assert vmware.clean_pin(None) == ""
    with pytest.raises(ValueError):
        vmware.clean_pin("aabb")            # not a SHA-256
    with pytest.raises(ValueError):
        vmware.clean_pin("ab" * 64)         # a SHA-512 is not what this feature pins


def test_fingerprint_der_math():
    der = b"fake-der-certificate-bytes"
    info = vmware.fingerprint_der(der)
    assert info["sha256"] == hashlib.sha256(der).hexdigest()
    assert info["display"].count(":") == 31
    assert info["algorithm"] == "SHA-256" and info["bytes"] == len(der)
    assert info["pem"].startswith("-----BEGIN CERTIFICATE-----")


def test_client_context_does_not_chain_verify():
    ctx = vmware.client_context()
    assert ctx.verify_mode == ssl.CERT_NONE and ctx.check_hostname is False


# --- the handshake, mocked at the socket ---------------------------------------------

class _FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeTLS:
    def __init__(self, der):
        self._der = der

    def version(self):  # ssl.SSLSocket.version() is a method — an attribute here hid a bug
        return "TLSv1.2"

    def getpeercert(self, binary_form=False):
        return self._der

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _patch_handshake(monkeypatch, *, der=None, error=None):
    if error is not None:
        def connect(*args, **kwargs):
            raise error
        monkeypatch.setattr(vmware.socket, "create_connection", connect)
        return

    def connect(*args, **kwargs):
        return _FakeSocket()

    monkeypatch.setattr(vmware.socket, "create_connection", connect)
    monkeypatch.setattr(vmware, "client_context",
                        lambda: _Bag(wrap_socket=lambda sock, server_hostname=None: _FakeTLS(der)))


def test_probe_certificate_pins_without_touching_the_sdk(monkeypatch):
    der = b"real-ish-der"
    _patch_handshake(monkeypatch, der=der)
    info = vmware.probe_certificate("10.0.0.5")
    assert info["sha256"] == hashlib.sha256(der).hexdigest()
    assert info["tls_version"] == "TLSv1.2"


def test_probe_certificate_without_a_certificate_is_not_vsphere(monkeypatch):
    _patch_handshake(monkeypatch, der=b"")
    with pytest.raises(vmware.VMwareError) as excinfo:
        vmware.probe_certificate("10.0.0.5")
    assert excinfo.value.kind == "not-vsphere"


def test_probe_certificate_tls_failure_kind(monkeypatch):
    _patch_handshake(monkeypatch, error=ssl.SSLError("no appropriate protocol"))
    with pytest.raises(vmware.VMwareError) as excinfo:
        vmware.probe_certificate("10.0.0.5", 443)
    assert excinfo.value.kind == "tls" and "TLS" in excinfo.value.message


def test_probe_certificate_refused_is_unreachable(monkeypatch):
    _patch_handshake(monkeypatch, error=OSError(111, "Connection refused"))
    with pytest.raises(vmware.VMwareError) as excinfo:
        vmware.probe_certificate("10.0.0.5", 8443)
    assert excinfo.value.kind == "unreachable"
    assert "8443" in excinfo.value.message and "refused" in excinfo.value.message.lower()


# --- fault diagnosis -----------------------------------------------------------------

def test_classify_falls_back_to_client():
    err = vmware.classify(RuntimeError("something the SDK never documented"))
    assert err.kind == "client" and err.hint


def test_classify_uses_the_vsphere_fault_name():
    for name, kind in [("InvalidLogin", "auth"), ("UnknownCredentialType", "auth"),
                       ("NoPermission", "permission"), ("NotAuthenticated", "session"),
                       ("InvalidSession", "session")]:
        fault = type(name, (Exception,), {})
        err = vmware.classify(fault())
        assert err.kind == kind, name
        assert err.hint and "vSphere endpoint" in err.message


def test_classify_permission_hint_knows_an_esxi_host():
    fault = type("NoPermission", (Exception,), {})
    esxi = vmware.classify(fault(), "172.16.100.1:443", api_type="HostAgent")
    assert esxi.kind == "permission"
    assert "Propagate to this object and its children" in esxi.hint
    center = vmware.classify(fault(), "vc.corp.local:443", api_type="VirtualCenter")
    assert "datacenter" in center.hint and "Propagate" not in center.hint
    assert "datacenter" in vmware.classify(fault()).hint  # a build we never identified


def test_classify_an_unsupported_property_is_not_a_generic_failure():
    fault = type("InvalidProperty", (Exception,), {})
    bare = vmware.classify(fault("vmodl.query.InvalidProperty"), "10.0.0.5:443")
    assert bare.kind == "property" and "refresh" in bare.hint.lower()
    named = fault("vmodl.query.InvalidProperty")
    named.name = "summary.quickStats.compressedMemory"
    assert "compressedMemory" in vmware.classify(named).message


def test_classify_matches_the_qualified_pyvmomi_fault_names():
    """A live endpoint raises `vmodl.fault.InvalidLogin` — an unqualified match never fires."""
    for qualified, kind in [("vmodl.fault.InvalidLogin", "auth"),
                            ("vim.fault.NoPermission", "permission"),
                            ("vmodl.fault.InvalidSession", "session"),
                            ("vmodl.query.InvalidProperty", "property")]:
        err = vmware.classify(type(qualified, (Exception,), {})("no"), "10.0.0.5:443",
                              api_type="HostAgent")
        assert err.kind == kind, qualified


def test_classify_thumbprint_mismatch_is_a_cert_change():
    fault = type("ThumbprintMismatchException", (Exception,), {})
    err = vmware.classify(fault("Thumbprint for the certificate does not match"))
    assert err.kind == "cert-changed"
    assert "man-in-the-middle" in err.hint


def test_classify_timeouts_and_socket_errors_are_unreachable():
    assert vmware.classify(socket.timeout("timed out")).kind == "unreachable"
    assert vmware.classify(TimeoutError("nothing")).kind == "unreachable"
    assert vmware.classify(OSError("no route")).kind == "unreachable"
    assert vmware.classify(ssl.SSLError("handshake")).kind == "tls"


def test_classify_recognises_a_non_vsphere_endpoint():
    assert vmware.classify(RuntimeError("HTTP Error 404")).kind == "not-vsphere"
    assert vmware.classify(RuntimeError("vmodl.fault.MethodNotFound")).kind == "not-vsphere"
    assert vmware.classify(RuntimeError("InvalidRequest")).kind == "not-vsphere"


def test_classify_names_the_endpoint_in_the_message():
    err = vmware.classify(RuntimeError("boom"), "10.0.0.5:443")
    assert "10.0.0.5:443" in err.message
    assert set(err.as_dict()) == {"error", "error_kind", "hint"}


# --- pure row math -------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    (12, 12.0), ("3456", 3456.0), (0, 0.0), (None, None), (True, None),
    (-1, None), ("abc", None),
])
def test_num_coerces_without_inventing_zero(value, expected):
    assert vmware._num(value) == expected


def test_num_scale():
    assert vmware._num(1024 ** 3, 1 / vmware._GB) == 1.0


@pytest.mark.parametrize("part,whole,expected", [
    (50, 200, 25.0), (0, 100, 0.0), (10, 0, None), (None, 10, None),
    ("abc", 10, None), (5000, 1, 1000.0), (-10, 100, 0.0),
])
def test_pct_clamps_and_refuses_to_divide_by_zero(part, whole, expected):
    assert vmware._pct(part, whole) == expected


def test_guest_ips_is_the_single_tools_address():
    """GuestSummary publishes one ipAddress, so an empty one is honestly no address."""
    assert vmware._guest_ips(None) == []
    assert vmware._guest_ips("") == []
    assert vmware._guest_ips("10.0.0.1") == ["10.0.0.1"]


def test_host_row_matches_the_esxi_console():
    host = vmware.host_row(vmware._MOCK_HOST_ROW)
    assert host["moid"] == "host-11" and host["name"] == "esx01.corp.local"
    assert host["api_type"] == "HostAgent" and host["version"] == "8.0.3"
    assert host["cpu_packages"] == 2 and host["cpu_cores"] == 16 and host["cpu_threads"] == 32
    assert host["cpu_capacity_ghz"] == 38.4          # 16 cores x 2400 MHz
    assert host["cpu_pct"] == 13.6                   # 5210 MHz in use
    assert host["mem_total_mb"] == 393216.0 and host["mem_pct"] == 42.0
    assert host["vm_count"] == 4
    # Ballooning, swapping and compression are per-VM counters: a bare host row does not
    # know them, and build_inventory sums the host's VMs into the first two.
    assert host["ballooned_mb"] is None and host["compressed_mb"] is None


def test_host_card_sums_the_memory_pressure_of_its_vms():
    rows = [dict(vmware._MOCK_HOST_ROW)] + [
        {**vmware._mock_vm_row(spec), "summary.quickStats.balloonedMemory": balloon,
         "summary.quickStats.swappedMemory": swapped}
        for spec, balloon, swapped in ((vmware._MOCK_VM_SPECS[0], 300, 40),
                                       (vmware._MOCK_VM_SPECS[1], 200, 0))]
    host = vmware.build_inventory(rows)["hosts"][0]
    assert host["ballooned_mb"] == 500.0 and host["swapped_mb"] == 40.0
    assert host["model"] == "PowerEdge R650" and host["uptime_seconds"] == 1209600


def test_host_row_survives_an_empty_page():
    host = vmware.host_row({})
    assert host["cpu_pct"] is None and host["mem_pct"] is None
    assert host["cpu_capacity_ghz"] is None
    assert host["moid"] == "" and host["vm_count"] == 0 and host["maintenance"] is False


def test_vm_row_normalizes_cpu_against_the_host_core_speed():
    rows = {spec[0]: vmware._mock_vm_row(spec) for spec in vmware._MOCK_VM_SPECS}
    hosts = {"host-11": {"name": "esx01.corp.local", "cpu_mhz": 2400}}
    names = {"ds-21": "datastore-ssd", "ds-22": "datastore-hdd"}
    dc = vmware.vm_row(rows["vm-101"], hosts, names)
    assert dc["cpu_pct"] == 6.4                     # 610 MHz / (4 vCPU x 2400 MHz)
    assert dc["mem_pct"] == 62.5 and dc["mem_mb"] == 8192.0
    assert dc["host"] == "esx01.corp.local" and dc["host_moid"] == "host-11"
    assert dc["ips"] == ["10.0.0.11"] and dc["guest_hostname"] == "dc-01.corp.local"
    assert dc["committed_gb"] == 120.4 and dc["datastore"] == "datastore-ssd"
    off = vmware.vm_row(rows["vm-104"], hosts, names)
    assert off["template"] is True and off["power_state"] == "poweredOff"
    assert off["ips"] == [] and off["guest_state"] == "notRunning"


def test_vm_row_memory_prefers_the_guest_figure():
    """guestMemoryUsage is the in-guest number; hostMemoryUsage only stands in without tools."""
    row = vmware._mock_vm_row(vmware._MOCK_VM_SPECS[0])
    row["summary.quickStats.guestMemoryUsage"] = 4096
    row["summary.quickStats.hostMemoryUsage"] = 5000
    vm = vmware.vm_row(row, {}, None)
    total = row["config.hardware.memoryMB"]
    assert vm["mem_usage_mb"] == 4096 and abs(vm["mem_pct"] - 4096 / total * 100) < 0.11
    row.pop("summary.quickStats.guestMemoryUsage")
    assert vmware.vm_row(row, {}, None)["mem_usage_mb"] == 5000


def test_vm_row_derives_guest_state_from_power_and_tools():
    """GuestSummary publishes no guestState; power and running tools decide the badge."""
    row = vmware._mock_vm_row(vmware._MOCK_VM_SPECS[0])
    assert vmware.vm_row(row, {}, None)["guest_state"] == "running"
    row["summary.guest.toolsRunningStatus"] = "guestToolsNotRunning"
    assert vmware.vm_row(row, {}, None)["guest_state"] == ""       # on, but the guest is dark
    row["runtime.powerState"] = "poweredOff"
    assert vmware.vm_row(row, {}, None)["guest_state"] == "notRunning"


def test_vm_row_without_host_speed_leaves_cpu_unknown():
    row = vmware._mock_vm_row(vmware._MOCK_VM_SPECS[0])
    vm = vmware.vm_row(row, {}, None)
    assert vm["cpu_pct"] is None and vm["host"] == ""
    assert vm["datastore"] == "ds-21"               # unresolved moid, not a wrong name


def test_datastore_row():
    ds = vmware.datastore_row(vmware._MOCK_DATASTORE_ROWS[0])
    assert ds["name"] == "datastore-ssd" and ds["capacity_gb"] == 3600.0
    assert ds["free_gb"] == 1180.0 and ds["used_gb"] == 2420.0 and ds["used_pct"] == 67.2
    empty = vmware.datastore_row({"_moid": "ds-1"})
    assert empty["used_gb"] is None and empty["used_pct"] is None and empty["accessible"] is False


# --- inventory assembly --------------------------------------------------------------

def test_build_inventory_sorts_and_counts():
    rows = [dict(vmware._MOCK_HOST_ROW)]
    rows += [vmware._mock_vm_row(spec) for spec in reversed(vmware._MOCK_VM_SPECS)]
    rows += [dict(row) for row in vmware._MOCK_DATASTORE_ROWS]
    inv = vmware.build_inventory(rows, about={"api_type": "HostAgent"}, collected_at=1.0)
    assert inv["collected_at"] == 1.0
    assert [v["name"] for v in inv["vms"]] == ["DC-01", "FILE-01", "MONITOR-01", "TEMPLATE-win2022"]
    assert [h["moid"] for h in inv["hosts"]] == ["host-11"]
    assert [d["name"] for d in inv["datastores"]] == ["datastore-hdd", "datastore-ssd"]
    stats = inv["stats"]
    assert stats["hosts"] == 1 and stats["vms"] == 4 and stats["powered_on"] == 3
    assert stats["templates"] == 1 and stats["powered_off"] == 0 and stats["datastores"] == 2
    assert stats["storage_used_gb"] == 460.4
    assert stats["cpu_cores"] == 16 and stats["cpu_threads"] == 32
    assert stats["mem_total_mb"] == 393216.0 and stats["mem_usage_mb"] == 165000.0


def test_build_inventory_falls_back_to_the_host_product_api_type():
    inv = vmware.build_inventory([dict(vmware._MOCK_HOST_ROW)], about={})
    assert inv["api_type"] == "HostAgent"


def test_build_inventory_refuses_an_oversized_read():
    rows = [dict(vmware._MOCK_HOST_ROW)]
    for i in range(vmware.MAX_VMS + 1):
        row = vmware._mock_vm_row(vmware._MOCK_VM_SPECS[i % 4])
        row["_moid"] = f"vm-{i}"
        rows.append(row)
    with pytest.raises(ValueError, match=str(vmware.MAX_VMS)):
        vmware.build_inventory(rows)


def test_build_inventory_refuses_too_many_hosts():
    rows = []
    for i in range(vmware.MAX_HOSTS + 1):
        row = dict(vmware._MOCK_HOST_ROW)
        row["_moid"], row["name"] = f"host-{i}", f"esx{i:02}.corp.local"
        rows.append(row)
    with pytest.raises(ValueError, match=str(vmware.MAX_HOSTS)):
        vmware.build_inventory(rows)


# --- the live read path, against the fake object graph -------------------------------

def test_read_inventory_uses_one_round_trip_per_type_and_cleans_up():
    si = FakeServiceInstance()
    inv = vmware.read_inventory(si)
    content = si.RetrieveContent()
    collector = content.propertyCollector
    assert [call["type"] for call in collector.calls] == ["HostSystem", "VirtualMachine", "Datastore"]
    assert collector.calls[0]["moid"] is None                  # container-rooted, not one object
    assert "vm" in collector.calls[0]["paths"]                 # the inventory read wants the VM list
    assert "summary.storage.committed" in collector.calls[1]["paths"]
    assert len(content.viewManager.views) == 3
    assert all(view.destroyed for _, view in content.viewManager.views)
    assert inv["hosts"] == vmware.mock_inventory()["hosts"]
    assert inv["stats"]["vms"] == 4 and inv["stats"]["datastores"] == 2


def test_read_inventory_matches_the_mock_math_for_vms():
    inv = vmware.read_inventory(FakeServiceInstance())
    mock = vmware.mock_inventory()
    fields = ("moid", "name", "power_state", "cpu_pct", "mem_pct", "ips", "host", "committed_gb")
    assert [{k: v[k] for k in fields} for v in inv["vms"]] == \
           [{k: v[k] for k in fields} for v in mock["vms"]]
    assert [d["used_pct"] for d in inv["datastores"]] == [12.5, 67.2]


def test_read_inventory_detects_a_vcenter():
    si = FakeServiceInstance(about=fake_about("VirtualCenter"))
    assert vmware.read_inventory(si)["api_type"] == "VirtualCenter"
    assert vmware.is_vcenter(vmware.about_of(si)["api_type"])


# --- builds that do not publish every counter ----------------------------------------

def test_page_row_uses_the_real_dynamic_property_field():
    """vmodl.DynamicProperty spells its payload `val`; reading `value` throws away every row."""
    page = _Bag(obj=FakeRef("vm-9"), propSet=[_Bag(name="name", val="DC-01")])
    assert vmware._page_row(page, "VirtualMachine") == {"_moid": "vm-9", "_type": "VirtualMachine",
                                                        "name": "DC-01"}


COMPRESSED = "summary.quickStats.compressedMemory"


@pytest.fixture
def prunable_paths():
    """_UNSUPPORTED_PATHS is process-wide, so pruning must not leak into the next test."""
    vmware._UNSUPPORTED_PATHS.clear()
    yield vmware._UNSUPPORTED_PATHS
    vmware._UNSUPPORTED_PATHS.clear()


class _RejectingCollector(FakePropertyCollector):
    """vSphere faults the whole query on one path the build does not publish."""

    def __init__(self, rows, bad):
        super().__init__(rows)
        self.bad = set(bad)

    def reject(self, paths):
        rejected = set(paths) & self.bad
        if not rejected:
            return
        # Recorded before the raise, so a test sees the attempt that was refused too.
        # The class is qualified exactly as pyVmomi builds its faults.
        fault = type("vmodl.query.InvalidProperty", (Exception,), {})(
            f"{sorted(rejected)[0]} is not valid")
        fault.name = sorted(rejected)[0]
        raise fault


def _si_rejecting(bad):
    si = FakeServiceInstance()
    collector = _RejectingCollector(live_rows(), bad)
    si.RetrieveContent().propertyCollector = collector
    return si, collector


def test_an_unsupported_vm_counter_does_not_cost_the_inventory(prunable_paths):
    si, collector = _si_rejecting({COMPRESSED})
    inv = vmware.read_inventory(si)
    asked = [call["paths"] for call in collector.calls if call["type"] == "VirtualMachine"]
    assert COMPRESSED in asked[0]                     # the build had to say so first
    assert COMPRESSED not in asked[1]                 # retried without it
    assert prunable_paths == {COMPRESSED}
    assert inv["stats"]["vms"] == 4 and inv["hosts"], "the whole inventory survived"
    assert all(v["compressed_mb"] is None for v in inv["vms"])  # the counter stays unknown


def test_a_pruned_property_is_never_requested_again(prunable_paths):
    si, _ = _si_rejecting({COMPRESSED})
    vmware.read_inventory(si)
    plain = FakeServiceInstance()
    vmware.read_inventory(plain)
    poll = plain.RetrieveContent()
    assert all(COMPRESSED not in call["paths"] for call in poll.propertyCollector.calls)
    moid = vmware._MOCK_VM_SPECS[0][0]
    row = vmware.read_one(plain, moid, "vm")          # VM_POLL_PROPS carries it too
    assert poll.propertyCollector.calls[-1]["paths"] and \
        COMPRESSED not in poll.propertyCollector.calls[-1]["paths"]
    assert row["_moid"] == moid


def test_the_last_supported_property_is_never_dropped_for_an_empty_pathset(prunable_paths):
    si, collector = _si_rejecting({"name", "hardware.cpuInfo.numCpuCores"})
    with pytest.raises(Exception, match="is not valid"):
        vmware._rows_from_content(si.RetrieveContent(),
                                  [(vim.HostSystem, ["name", "hardware.cpuInfo.numCpuCores"])])
    asked = [call["paths"] for call in collector.calls]
    assert asked == [["name", "hardware.cpuInfo.numCpuCores"], ["name"]]  # an empty set means
    assert prunable_paths == {"hardware.cpuInfo.numCpuCores"}             # "give me everything"


def test_every_requested_property_path_resolves_in_the_vsphere_schema():
    """Paths are case-sensitive: `config.hardware.numCpu` looked right and every endpoint
    refused it. pyVmomi carries the schema, so it can spell-check what we ask for."""
    def resolves(obj_type, path):
        cur = obj_type
        for part in path.split("."):
            try:
                info = cur._GetPropertyInfo(part)
            except AttributeError:
                return False
            if info is None or not hasattr(info, "type"):
                return False
            cur = info.type
        return True

    for obj_type, paths in ((vim.HostSystem, vmware.HOST_PROPS + vmware.HOST_POLL_PROPS),
                            (vim.VirtualMachine, vmware.VM_PROPS + vmware.VM_POLL_PROPS),
                            (vim.Datastore, vmware.DATASTORE_PROPS)):
        for path in paths:
            assert resolves(obj_type, path), f"{obj_type.__name__}.{path} is not a vSphere path"


def test_a_new_login_rediscovers_which_paths_the_build_hides(monkeypatch):
    """Pruning belongs to one endpoint; a reconnect must not inherit another's decisions."""
    cert, fake = live_env(monkeypatch)
    vmware._UNSUPPORTED_PATHS.add(COMPRESSED)
    vmware.open_session({"host": "10.0.0.5", "port": 443, "user": "r", "password": SECRET,
                         "pin": cert["sha256"]})
    assert vmware._UNSUPPORTED_PATHS == set()
    assert len(fake.logins) == 1
    assert not vmware.is_vcenter("HostAgent")


def test_read_inventory_fault_becomes_a_diagnosis(monkeypatch):
    si = FakeServiceInstance()

    def boom(*args, **kwargs):
        raise RuntimeError("Cannot send on connection")
    monkeypatch.setattr(si, "RetrieveContent", boom)
    with pytest.raises(vmware.VMwareError) as excinfo:
        vmware.read_inventory(si, "10.0.0.5:443")
    assert excinfo.value.kind in ("client", "unreachable")
    assert "10.0.0.5" in excinfo.value.message


def test_read_one_returns_only_the_requested_paths():
    si = FakeServiceInstance()
    row = vmware.read_one(si, "vm-102", "vm", "10.0.0.5:443")
    assert row["_moid"] == "vm-102" and row["_type"] == "VirtualMachine"
    assert row["name"] == "FILE-01" and row["runtime.powerState"] == "poweredOn"
    assert "summary.config.guestFullName" not in row       # the poll path stays small
    host = vmware.read_one(si, "host-11", "host")
    assert host["_type"] == "HostSystem" and "vm" not in host


def test_read_one_of_a_deleted_object_is_gone():
    with pytest.raises(vmware.VMwareError) as excinfo:
        vmware.read_one(FakeServiceInstance(), "vm-9999", "vm")
    assert excinfo.value.kind == "gone"
    assert "no longer in the vSphere inventory" in excinfo.value.message


# --- stored connection + write-only secret -------------------------------------------

def test_save_connection_requires_credentials():
    with pytest.raises(ValueError, match="username"):
        vmware.save_connection({"host": "10.0.0.5", "password": "x"})
    with pytest.raises(ValueError, match="password"):
        vmware.save_connection({"host": "10.0.0.5", "user": "r"})


def test_blank_password_keeps_the_stored_one():
    vmware.save_connection({"host": "10.0.0.5", "user": "r", "password": SECRET})
    conn = vmware.save_connection({"host": "10.0.0.5", "user": "r", "password": ""})
    assert conn["password"] == SECRET
    assert vmware.get_connection()["password"] == ""
    assert vmware.get_connection()["password_set"] is True
    assert SECRET not in json.dumps(vmware.get_connection())


def test_clearing_the_pin_clears_the_approval():
    vmware.save_connection({"host": "10.0.0.5", "user": "r", "password": SECRET,
                            "pin": "ab" * 32})
    assert vmware.get_connection(redact=False)["pin_approved_at"]
    conn = vmware.save_connection({"host": "10.0.0.5", "pin": ""})
    assert "pin" not in conn and "pin_approved_at" not in conn
    assert conn["password"] == SECRET


def test_mock_mode_stores_the_same_row_shape():
    asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET, mock=True))
    conn = vmware.get_connection(redact=False)
    assert conn["mode"] == "mock" and conn["pin"] == vmware.MOCK_PIN
    assert conn["port"] == 443 and conn["host"] == "10.0.0.5"


def test_restore_connection_refuses_to_overwrite_a_new_one():
    vmware.save_connection({"host": "10.0.0.9", "user": "r", "password": SECRET})
    assert vmware.restore_connection({"host": "10.0.0.5", "user": "r",
                                      "password": SECRET}) == 0
    assert vmware.get_connection(redact=False)["host"] == "10.0.0.9"
    assert vmware.restore_connection({"host": ""}) == 0
    assert vmware.clear_connection()["host"] == "10.0.0.9"
    assert vmware.clear_connection() is None


# --- trust-on-first-use --------------------------------------------------------------

def test_no_login_without_an_approved_pin(monkeypatch):
    _, fake = live_env(monkeypatch)
    conn = {"host": "10.0.0.5", "port": 443, "user": "r", "password": SECRET, "pin": ""}
    with pytest.raises(vmware.VMwareError) as excinfo:
        vmware.open_session(conn)
    assert excinfo.value.kind == "unapproved"
    assert fake.logins == []                       # not one credential left this box


def test_a_changed_certificate_refuses_the_login(monkeypatch):
    cert, fake = live_env(monkeypatch, seed="cert-v2")
    conn = {"host": "10.0.0.5", "port": 443, "user": "r", "password": SECRET, "pin": "ab" * 32}
    with pytest.raises(vmware.VMwareError) as excinfo:
        vmware.open_session(conn)
    err = excinfo.value
    assert err.kind == "cert-changed"
    assert "no longer matches" in err.message
    assert "abababab" in err.hint and cert["sha256"][:8] in err.hint
    assert fake.logins == []


def test_open_session_hands_the_pin_to_the_sdk(monkeypatch):
    cert, fake = live_env(monkeypatch)
    conn = {"host": "10.0.0.5", "port": 443, "user": "r", "password": SECRET,
            "pin": cert["sha256"]}
    si = vmware.open_session(conn)
    assert si is fake.si
    assert len(fake.logins) == 1
    login = fake.logins[0]
    assert login["host"] == "10.0.0.5" and login["port"] == 443
    assert login["user"] == "r" and login["pwd"] == SECRET
    assert login["thumbprint"] == cert["sha256"]
    assert login["disableSslCertValidation"] is True   # the pin, not a CA bundle
    assert login["httpConnectionTimeout"] == vmware.SOAP_TIMEOUT
    assert isinstance(login["sslContext"], ssl.SSLContext)
    assert vmware._session["stamp"] == vmware._stamp(conn)


def test_open_session_maps_a_refused_login(monkeypatch):
    cert, fake = live_env(monkeypatch)
    fault = type("InvalidLogin", (Exception,), {})

    def refused(**kwargs):
        raise fault()
    fake.SmartConnect = refused
    conn = {"host": "10.0.0.5", "port": 443, "user": "r", "password": SECRET,
            "pin": cert["sha256"]}
    with pytest.raises(vmware.VMwareError) as excinfo:
        vmware.open_session(conn)
    assert excinfo.value.kind == "auth" and "10.0.0.5:443" in excinfo.value.message


def test_session_is_reused_until_the_login_changes(monkeypatch):
    cert, fake = live_env(monkeypatch)
    conn = {"host": "10.0.0.5", "port": 443, "user": "r", "password": SECRET,
            "pin": cert["sha256"], "mode": "live"}
    first = vmware.session_for(conn)
    assert len(fake.logins) == 1
    assert vmware.session_for(conn) is first and len(fake.logins) == 1
    vmware.session_for({**conn, "product": "VMware ESXi"})          # cosmetic change
    assert len(fake.logins) == 1
    vmware.session_for({**conn, "password": "rotated"})
    assert len(fake.logins) == 2
    assert vmware._stamp(conn) != vmware._stamp({**conn, "pin": "cd" * 32})


def test_drop_session_only_calls_logout_when_the_session_is_alive(monkeypatch):
    si = FakeServiceInstance()
    fake = FakeSDK(si)
    monkeypatch.setattr(vmware, "_sdk", fake.sdk)
    vmware._session.update(si=si, stamp="x")
    vmware.drop_session(logout=False)
    assert fake.disconnects == [] and vmware._session["si"] is None
    vmware._session.update(si=si, stamp="x")
    vmware.drop_session()
    assert fake.disconnects == [si]
    vmware.drop_session()                                        # nothing cached: no call


# --- connect: the approval dance -----------------------------------------------------

def test_first_contact_asks_for_approval_without_logging_in(monkeypatch):
    cert, fake = live_env(monkeypatch)
    result = asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET))
    assert result["status"] == "needs_approval"
    assert result["sha256"] == cert["sha256"] and result["algorithm"] == "SHA-256"
    assert result["fingerprint"] == cert["display"]
    assert result["certificate_pem"].startswith("-----BEGIN")
    assert vmware.get_connection() is None and fake.logins == []


def test_approving_the_exact_pin_connects_and_reads(monkeypatch):
    result, fake, cert = connect_live(monkeypatch)
    assert result["detected"] == "ESXi host"
    assert result["connection"]["password"] == "" and result["connection"]["password_set"]
    assert result["connection"]["pin"] == cert["sha256"]
    assert result["about"]["version"] == "8.0.3"
    assert result["inventory"]["stats"]["vms"] == 4
    assert len(fake.logins) == 1
    assert SECRET not in json.dumps(result, default=str)


def test_reapproving_a_different_fingerprint_is_refused(monkeypatch):
    cert, fake = live_env(monkeypatch)
    with pytest.raises(vmware.VMwareError) as excinfo:
        asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET, approve="ff" * 32))
    assert excinfo.value.kind == "cert-changed"
    assert fake.logins == [] and vmware.get_connection() is None


def test_a_second_connect_to_the_same_host_reuses_the_pin(monkeypatch):
    cert, fake = live_env(monkeypatch)
    asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET, approve=cert["sha256"]))
    again = asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET))
    assert again["status"] == "connected"                    # no second approval prompt
    assert len(fake.logins) == 2                             # one login per connect


def test_a_renewed_certificate_has_to_be_approved_again(monkeypatch):
    _, fake, _ = connect_live(monkeypatch)
    rotated = cert_for("esx-rebuilt-overnight")
    monkeypatch.setattr(vmware, "probe_certificate",
                        lambda host, port=vmware.DEFAULT_PORT, timeout=None: dict(rotated))
    logins = len(fake.logins)
    again = asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET))
    # The stored pin no longer matches what the host presents. Silently reusing it would
    # send the credential to a certificate nobody approved; dead-ending on the open_session
    # mismatch would leave the operator no way to re-approve.
    assert again["status"] == "needs_approval" and again["rotated"] is True
    assert again["fingerprint"] == rotated["display"]
    assert len(fake.logins) == logins and vmware.get_connection(redact=False)["pin"] != rotated["sha256"]
    ok = asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET,
                                    approve=rotated["sha256"]))
    assert ok["status"] == "connected"
    assert vmware.get_connection(redact=False)["pin"] == rotated["sha256"]


def test_connect_detects_a_vcenter_and_stores_it(monkeypatch):
    result, _, _ = connect_live(monkeypatch, api_type="VirtualCenter")
    assert result["detected"] == "vCenter"
    state = vmware.get_inventory()
    assert state["detected"] == "vCenter" and state["connected"] is True
    assert state["mode"] == "live" and state["configured"] is True
    assert state["connection"]["password"] == ""
    assert SECRET not in json.dumps(state, default=str)


def test_connect_can_register_the_hosts_it_manages(monkeypatch):
    connect_live(monkeypatch, monitor_hosts=True)
    target = db.get_target("ESXi esx01.corp.local")
    assert target["type"] == "vmware" and target["kind"] == "host"
    assert target["moid"] == "host-11" and target["address"] == "10.0.0.5"
    assert vmware.hypervisor_targets()


def test_connect_honours_a_typed_and_an_explicit_port(monkeypatch):
    cert, _ = live_env(monkeypatch)
    asyncio.run(vmware.connect("esx.corp.local:8443", user="r", password=SECRET,
                               approve=cert["sha256"]))
    assert vmware.get_connection(redact=False)["port"] == 8443
    asyncio.run(vmware.connect("10.0.0.6", 9443, user="r", password=SECRET,
                               approve=cert["sha256"]))
    assert vmware.get_connection(redact=False)["port"] == 9443
    with pytest.raises(ValueError):
        asyncio.run(vmware.connect("10.0.0.6", 70000, user="r", password=SECRET))


def test_connect_mock_mode_needs_no_handshake(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("mock mode must not probe a certificate")
    monkeypatch.setattr(vmware, "probe_certificate", boom)
    result = asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET, mock=True))
    assert result["status"] == "connected" and "simulated" in result["detected"]
    assert result["inventory"]["stats"] == vmware.mock_inventory()["stats"]
    assert vmware.stored_inventory() is not None


def test_connect_rejects_a_nonsense_address():
    with pytest.raises(ValueError):
        asyncio.run(vmware.connect("http://", user="r", password=SECRET))


# --- promoting VMs to targets --------------------------------------------------------

def test_validate_target_hypervisor_rules():
    t = validate_target({"name": "DC-01", "type": "vmware", "address": "10.0.0.5",
                         "kind": "vm", "moid": "vm-101", "instance_uuid": "564d" * 20,
                         "vm_name": "DC-01"})
    assert t["kind"] == "vm" and t["moid"] == "vm-101"
    assert len(t["instance_uuid"]) == 80                    # copied from vSphere, bounded
    assert validate_target({"name": "h", "type": "vmware", "address": "10.0.0.5",
                            "kind": "host", "moid": "host-9"})["moid"] == "host-9"
    # a standalone ESXi host numbers its VMs outright — refusing these made every virtual
    # machine on a real host unmonitorable, which is the setup the panel exists for
    assert validate_target({"name": "v", "type": "vmware", "address": "172.16.100.1",
                            "kind": "vm", "moid": "10"})["moid"] == "10"
    assert validate_target({"name": "h", "type": "vmware", "address": "172.16.100.1",
                            "kind": "host", "moid": "ha-host"})["moid"] == "ha-host"
    with pytest.raises(ValueError, match="kind"):
        validate_target({"name": "x", "type": "vmware", "address": "10.0.0.5",
                         "kind": "datastore", "moid": "ds-1"})
    for bad_moid in ("", "vm", "vm 101", "vm-101 x", "vm/../x", "vm-10\n1", "1" * 17):
        with pytest.raises(ValueError, match="managed-object"):
            validate_target({"name": "x", "type": "vmware", "address": "10.0.0.5",
                             "kind": "vm", "moid": bad_moid})


def test_connect_auto_enrolls_vms_and_manual_monitoring_is_idempotent(monkeypatch):
    connect_live(monkeypatch)
    out = vmware.monitor_vms(["vm-101", "vm-103"])
    assert out["created"] == [] and out["updated"] == ["DC-01", "MONITOR-01"]
    assert out["refused"] == [] and sorted(out["targets"]) == ["DC-01", "MONITOR-01"]
    dc = db.get_target("DC-01")
    assert dc["type"] == "vmware" and dc["moid"] == "vm-101" and dc["address"] == "10.0.0.5"
    assert dc["hypervisor"] == "esx01.corp.local" and dc["vm_name"] == "DC-01"
    assert dc["instance_uuid"].startswith("564d")
    again = vmware.monitor_vms(["vm-101", "vm-103"])
    assert again["created"] == [] and again["updated"] == ["DC-01", "MONITOR-01"]
    assert vmware.monitored_map() == {"vm-101": "DC-01", "vm-102": "FILE-01", "vm-103": "MONITOR-01"}


def test_live_vm_poll_names_the_datastore_the_inventory_already_shows(monkeypatch):
    """A single-object read reports the volume by id — on ESXi a UUID or an "ip:/path" —
    so the chart would name a datastore the VM list never uses."""
    connect_live(monkeypatch)
    vmware.monitor_vms(["vm-101"])
    extra = vmware.poll_target(db.get_target("DC-01"))["extra"]
    assert extra["datastore"] == "datastore-ssd"
    inventory = vmware.stored_inventory()
    inventory["datastores"][0]["moid"] = "61f8ffc6-32e5b9a0-7d95-1c98ec15e1c4"
    inventory["datastores"][0]["name"] = "data"
    db.write_json_key(vmware.INVENTORY_KEY, inventory)
    row = vmware._mock_vm_row(vmware._MOCK_VM_SPECS[0])
    row["datastore"] = [vmware._MockRef("61f8ffc6-32e5b9a0-7d95-1c98ec15e1c4")]
    assert vmware.vm_row(row, {}, vmware._datastore_names())["datastore"] == "data"


def test_a_standalone_esxi_numbers_its_vms_and_they_are_still_monitorable(monkeypatch):
    """A HostAgent hands out bare numbers (10, 11) where a vCenter would say vm-1234. The
    id check used to refuse that shape, which left every virtual machine on a real ESXi host
    with a Monitor button that could only ever answer "need the managed-object id"."""
    rows = live_rows()
    rows["VirtualMachine"][0]["_moid"] = "10"
    connect_live(monkeypatch, host="172.16.100.1", rows=rows)
    assert vmware.stored_inventory()["vms"][0]["moid"] == "10"
    out = vmware.monitor_vms(["10"])
    assert out["updated"] == ["DC-01"] and out["refused"] == []
    assert db.get_target("DC-01")["moid"] == "10"
    sample = vmware.poll_target(db.get_target("DC-01"))
    assert sample["up"] is True and sample["cpu"] == 6.4
    assert vmware.monitored_map()["10"] == "DC-01"


def test_monitor_vms_refuses_templates_and_unknown_objects(monkeypatch):
    connect_live(monkeypatch)
    out = vmware.monitor_vms(["vm-104", "vm-9999"])
    assert out["created"] == []
    assert any("template" in r for r in out["refused"])
    assert any("not in the current inventory" in r for r in out["refused"])


def test_monitor_vms_will_not_hijack_an_existing_target_name(monkeypatch):
    db.upsert_target({"name": "DC-01", "type": "ping", "address": "10.0.0.11"})
    connect_live(monkeypatch)
    out = vmware.monitor_vms(["vm-101"])
    assert out["created"] == []
    assert out["updated"] == ["DC-01 (vm-101)"] and out["refused"] == []
    assert db.get_target("DC-01")["type"] == "ping"


def test_monitor_vms_input_guards(monkeypatch):
    connect_live(monkeypatch)
    with pytest.raises(ValueError, match="at least one"):
        vmware.monitor_vms([])
    with pytest.raises(ValueError, match="at least one"):
        vmware.monitor_vms(["  ", ""])
    with pytest.raises(ValueError, match="capped"):
        vmware.monitor_vms([f"vm-{i}" for i in range(vmware.MAX_VMS + 1)])


def test_monitor_vms_needs_a_configured_endpoint():
    with pytest.raises(ValueError, match="hypervisor is configured"):
        vmware.monitor_vms(["vm-101"])


def test_monitor_vms_needs_an_inventory_first(monkeypatch):
    vmware.save_connection({"host": "10.0.0.5", "user": "r", "password": SECRET})
    with pytest.raises(ValueError, match="Read the hypervisor inventory"):
        vmware.monitor_vms(["vm-101"])


def test_register_hosts_skips_a_name_that_belongs_to_something_else():
    inventory = vmware.mock_inventory()
    conn = {"host": "10.0.0.5"}
    db.upsert_target({"name": "ESXi esx01.corp.local", "type": "snmp", "address": "10.0.0.5"})
    out = vmware.register_hosts(inventory, conn)
    assert out["created"] == [] and out["targets"] == []
    assert any("already covers something else" in r for r in out["refused"])
    db.delete_target("ESXi esx01.corp.local")
    assert vmware.register_hosts(inventory, conn)["created"] == ["ESXi esx01.corp.local"]
    again = vmware.register_hosts(inventory, conn)
    assert again["created"] == [] and again["existing"] == ["ESXi esx01.corp.local"]
    assert again["targets"] == ["ESXi esx01.corp.local"] and again["refused"] == []


def test_register_hosts_narrows_to_the_moids_it_is_given():
    inventory = vmware.mock_inventory()
    inventory["hosts"].append({**inventory["hosts"][0], "moid": "host-12",
                               "name": "esx02.corp.local"})
    out = vmware.register_hosts(inventory, {"host": "10.0.0.5"}, ["host-12"])
    assert out["created"] == ["ESXi esx02.corp.local"]
    assert db.get_target("ESXi esx01.corp.local") is None
    assert any("host-404" in r for r in
               vmware.register_hosts(inventory, {"host": "10.0.0.5"}, ["host-404"])["refused"])


def test_monitor_hosts_promotes_one_host_from_the_stored_inventory(monkeypatch):
    connect_live(monkeypatch)
    out = vmware.monitor_hosts(["host-11"])
    assert out["created"] == ["ESXi esx01.corp.local"]
    assert db.get_target("ESXi esx01.corp.local")["kind"] == "host"
    assert vmware.monitored_map()["host-11"] == "ESXi esx01.corp.local"


def test_monitor_hosts_input_guards(monkeypatch):
    with pytest.raises(ValueError, match="hypervisor is configured"):
        vmware.monitor_hosts(["host-11"])
    vmware.save_connection({"host": "10.0.0.5", "user": "r", "password": SECRET})
    with pytest.raises(ValueError, match="Read the hypervisor inventory"):
        vmware.monitor_hosts(["host-11"])
    connect_live(monkeypatch)
    with pytest.raises(ValueError, match="at least one host"):
        vmware.monitor_hosts(["", "   "])


def test_targets_by_moid_refuses_what_is_not_a_hypervisor_target(monkeypatch):
    connect_live(monkeypatch)
    db.upsert_target({"name": "core-sw", "type": "snmp", "address": "10.0.0.1", "moid": "host-11"})
    vmware.monitor_vms(["vm-101"])
    rows, refused = vmware.targets_by_moid(["vm-101", "host-11", "vm-9999"])
    assert [r["name"] for r in rows] == ["DC-01"]           # the switch keeps its row
    assert refused == ["host-11 is not monitored — nothing to stop.",
                       "vm-9999 is not monitored — nothing to stop."]
    with pytest.raises(ValueError, match="at least one"):
        vmware.targets_by_moid([])


# --- polling ---------------------------------------------------------------------------

def test_collect_target_dispatches_a_vm_in_mock_mode():
    asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET, mock=True))
    db.upsert_target(validate_target({"name": "DC-01", "type": "vmware", "address": "10.0.0.5",
                                      "kind": "vm", "moid": "vm-101", "vm_name": "DC-01"}))
    sample = collect_target(db.get_target("DC-01"))
    assert sample["up"] is True
    assert sample["cpu"] == 6.4 and sample["mem"] == 62.5
    extra = sample["extra"]
    assert extra["kind"] == "vm" and extra["mode"] == "mock" and extra["vm_name"] == "DC-01"
    assert extra["ip"] == "10.0.0.11" and extra["datastore"] == "datastore-ssd"
    assert extra["cpu_cores"] == 4 and extra["mem_mb"] == 8192.0


def test_mock_poll_of_a_powered_off_vm_is_down():
    asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET, mock=True))
    sample = vmware.poll_target({"type": "vmware", "name": "T", "kind": "vm", "moid": "vm-104"})
    assert sample["up"] is False and sample["extra"]["power_state"] == "poweredOff"
    assert sample["cpu"] == 0.0


def test_mock_poll_of_the_host_reports_capacity():
    asyncio.run(vmware.connect("10.0.0.5", user="r", password=SECRET, mock=True))
    sample = vmware.poll_target({"type": "vmware", "name": "h", "kind": "host", "moid": "host-11"})
    assert sample["up"] is True
    assert sample["cpu"] == 13.6 and sample["mem"] == 42.0
    extra = sample["extra"]
    assert extra["hypervisor"] == "esx01.corp.local" and extra["vm_count"] == 4
    assert extra["cpu_capacity_ghz"] == 38.4 and extra["mem_total_mb"] == 393216.0
    # the mock row must carry every key a live host poll carries, or the panel
    # looks healthy in simulation and loses fields against real vSphere
    assert extra["build"] == "24022510"
    assert {"ballooned_mb", "swapped_mb"} <= set(extra)


def test_hypervisor_target_without_a_connection_explains_itself():
    sample = vmware.poll_target({"type": "vmware", "name": "x", "kind": "vm", "moid": "vm-1"})
    assert sample["up"] is False
    assert sample["extra"]["error_kind"] == "no-connection"
    assert "delete the targets" in sample["extra"]["hint"]


def test_live_poll_reads_the_fake_hypervisor(monkeypatch):
    _, fake, _ = connect_live(monkeypatch)
    vmware.monitor_vms(["vm-101"])
    sample = vmware.poll_target(db.get_target("DC-01"))
    assert sample["up"] is True and sample["cpu"] == 6.4 and sample["mem"] == 62.5
    assert sample["extra"]["host"] == "esx01.corp.local"
    assert sample["extra"]["tools_running"] == "guestToolsRunning"
    assert "tools_warning" not in sample["extra"]
    assert sample["latency_ms"] is not None
    assert len(fake.logins) == 1                       # the stored session is reused
    call = fake.si.RetrieveContent().propertyCollector.calls[-1]
    assert call["type"] == "VirtualMachine" and call["moid"] == "vm-101"


def test_live_poll_rates_cpu_from_the_cached_host_speed(monkeypatch):
    _, fake, _ = connect_live(monkeypatch)
    vmware.monitor_vms(["vm-101"])
    collector = fake.si.RetrieveContent().propertyCollector
    before = len(collector.calls)
    sample = vmware.poll_target(db.get_target("DC-01"))
    assert sample["cpu"] == 6.4                      # 610 MHz against the host's 2400 MHz
    assert len(collector.calls) == before + 1        # one read: the speed came from the cache


def test_live_host_poll_reports_capacity_and_state(monkeypatch):
    connect_live(monkeypatch, monitor_hosts=True)
    db.drop_json_key(vmware.INVENTORY_KEY)              # nothing cached to borrow from
    sample = vmware.poll_target(db.get_target("ESXi esx01.corp.local"))
    assert sample["up"] is True and sample["cpu"] == 13.6 and sample["mem"] == 42.0
    assert sample["extra"]["vm_count"] is None          # unknown, not a false zero
    assert sample["extra"]["cpu_mhz"] == 2400.0


def test_live_host_poll_borrows_what_the_lean_read_cannot_see(monkeypatch):
    """The poll path omits the guest list and vSphere has no host-level balloon counter, so
    the card takes both from the inventory read that does carry them."""
    connect_live(monkeypatch, monitor_hosts=True)
    inventory = vmware.stored_inventory()
    inventory["hosts"][0].update(vm_count=21, ballooned_mb=1024.0, swapped_mb=256.0)
    db.write_json_key(vmware.INVENTORY_KEY, inventory)
    extra = vmware.poll_target(db.get_target("ESXi esx01.corp.local"))["extra"]
    assert extra["vm_count"] == 21
    assert extra["ballooned_mb"] == 1024.0 and extra["swapped_mb"] == 256.0


def test_live_poll_of_a_powered_off_vm_carries_the_reason(monkeypatch):
    rows = live_rows()
    row = vmware._mock_vm_row(vmware._MOCK_VM_SPECS[1])
    row["runtime.powerState"] = "poweredOff"
    row["summary.guest.toolsRunningStatus"] = "notRunning"
    rows["VirtualMachine"][1] = row
    connect_live(monkeypatch, rows=rows)
    sample = vmware.poll_target({"type": "vmware", "name": "FILE-01", "kind": "vm",
                                 "moid": "vm-102"})
    assert sample["up"] is False
    assert sample["extra"]["error_kind"] == "powered-off"
    assert "power it on" in sample["extra"]["hint"]


def test_live_poll_of_an_isolated_host(monkeypatch):
    rows = live_rows()
    host = dict(vmware._MOCK_HOST_ROW)
    host["summary.runtime.connectionState"] = "notResponding"
    host["summary.runtime.inMaintenanceMode"] = True
    rows["HostSystem"] = [host]
    connect_live(monkeypatch, rows=rows)
    sample = vmware.poll_target({"type": "vmware", "name": "h", "kind": "host",
                                 "moid": "host-11"})
    assert sample["up"] is False
    assert sample["extra"]["error_kind"] == "not-responsive"
    assert sample["extra"]["maintenance"] is True


def test_live_poll_warns_about_stale_tools(monkeypatch):
    rows = live_rows()
    vm = vmware._mock_vm_row(vmware._MOCK_VM_SPECS[0])
    vm["summary.guest.toolsRunningStatus"] = "guestNotRunning"
    rows["VirtualMachine"][0] = vm
    connect_live(monkeypatch, rows=rows)
    sample = vmware.poll_target({"type": "vmware", "name": "DC-01", "kind": "vm",
                                 "moid": "vm-101"})
    assert sample["up"] is True
    assert "stale" in sample["extra"]["tools_warning"]


def test_a_gone_object_is_recorded_as_down_without_killing_the_session(monkeypatch):
    _, fake, _ = connect_live(monkeypatch)
    vmware.drop_session(logout=False)                   # the next poll logs in again
    sample = vmware.poll_target({"type": "vmware", "name": "x", "kind": "vm", "moid": "vm-404"})
    assert sample["up"] is False
    assert sample["extra"]["error_kind"] == "gone"
    assert fake.disconnects == []                     # in-flight polls share the session


def test_a_deleted_vm_does_not_cost_a_new_login_every_poll(monkeypatch):
    _, fake, _ = connect_live(monkeypatch)
    poll = {"type": "vmware", "name": "DC-01", "kind": "vm", "moid": "vm-101"}
    gone = {"type": "vmware", "name": "GONE", "kind": "vm", "moid": "vm-404"}
    vmware.poll_target(poll)                          # establishes the shared session
    logins = len(fake.logins)
    for _ in range(3):
        assert vmware.poll_target(gone)["extra"]["error_kind"] == "gone"
    # Dropping the reference for a missing object is not a session problem: the next poll
    # would log in again, so every deleted VM burns a vSphere session every interval until
    # the endpoint refuses new ones and the healthy targets start failing too.
    assert len(fake.logins) == logins
    assert vmware._session["si"] is not None


def test_a_dead_session_is_still_rebuilt_by_the_next_poll(monkeypatch):
    connect_live(monkeypatch)
    poll = {"type": "vmware", "name": "DC-01", "kind": "vm", "moid": "vm-101"}
    vmware.poll_target(poll)
    assert vmware._session["si"] is not None

    def expire(si, moid, kind, endpoint="", api_type=""):
        raise vmware.VMwareError("session", "The vSphere session expired.")
    monkeypatch.setattr(vmware, "read_one", expire)
    assert vmware.poll_target(poll)["extra"]["error_kind"] == "session"
    assert vmware._session["si"] is None              # this one genuinely needs a new login


def test_host_speeds_falls_back_to_reading_the_host(monkeypatch):
    _, fake, _ = connect_live(monkeypatch)
    db.drop_json_key(vmware.INVENTORY_KEY)            # no cached core speed
    speeds = vmware.host_speeds(fake.si, ["host-11", "host-missing"], "10.0.0.5:443")
    assert speeds["host-11"] == {"name": "esx01.corp.local", "cpu_mhz": 2400.0}
    assert "host-missing" not in speeds


def test_host_speeds_prefers_the_cached_inventory(monkeypatch):
    _, fake, _ = connect_live(monkeypatch)
    collector = fake.si.RetrieveContent().propertyCollector
    before = len(collector.calls)
    assert vmware.host_speeds(fake.si, ["host-11"])["host-11"]["cpu_mhz"] == 2400.0
    assert len(collector.calls) == before


# --- background refresh -----------------------------------------------------------------

def test_refresh_needs_a_configured_endpoint():
    with pytest.raises(ValueError, match="No hypervisor"):
        asyncio.run(vmware.start_refresh())


def test_mock_refresh_writes_the_inventory_and_finishes():
    configured()

    async def go():
        snap = await vmware.start_refresh()
        assert snap["status"] == "running" and snap["mode"] == "mock"
        assert snap["phase"] in ("connecting", "reading inventory")
        with pytest.raises(RuntimeError, match="already running"):
            await vmware.start_refresh()
        await vmware._task
        return vmware.status()

    snap = asyncio.run(go())
    assert snap["status"] == "done" and snap["phase"] == "done"
    assert snap["hosts"] == 1 and snap["vms"] == 4 and snap["api_type"] == "HostAgent"
    assert snap["finished_at"] is not None and snap["error"] is None
    assert set(snap) == set(vmware._REFRESH_KEYS)
    assert vmware.stored_inventory()["stats"] == vmware.mock_inventory()["stats"]
    assert "monitored" in vmware.stored_inventory()
    assert "password" not in json.dumps(snap)


def test_live_refresh_reuses_the_session_and_detects_vcenter(monkeypatch):
    _, fake, _ = connect_live(monkeypatch, api_type="VirtualCenter")
    logins_before = len(fake.logins)

    async def go():
        await vmware.start_refresh()
        await vmware._task
        return vmware.status()

    snap = asyncio.run(go())
    assert snap["status"] == "done" and snap["api_type"] == "VirtualCenter"
    assert len(fake.logins) == logins_before          # one login, reused by the refresh
    state = vmware.get_inventory()
    assert state["detected"] == "vCenter" and state["inventory"]["stats"]["vms"] == 4
    assert state["refresh"]["status"] == "done"


def test_a_successful_read_stamps_the_endpoint_as_connected(monkeypatch):
    """The connected header — Read again, Change, Forget — hangs off this stamp, and a
    restart clears the in-process session that used to set it. A read that came back is a
    working login, so the panel must not ask the operator to reconnect the endpoint whose
    inventory it is showing two rows below the connect form."""
    connect_live(monkeypatch)
    conn = vmware.get_connection(redact=False)
    conn.pop("connected_at")
    db.write_json_key(vmware.CONNECTION_KEY, conn)
    assert vmware.get_inventory()["connected"] is False

    async def go():
        await vmware.start_refresh()
        await vmware._task

    asyncio.run(go())
    assert vmware.get_inventory()["connected"] is True


def test_live_refresh_never_brings_back_a_deleted_host(monkeypatch):
    """The bug this guard exists for: Manage deletes the ESXi target, the next refresh reads
    the same inventory and — because `monitor_hosts` is still on — registers it again, handing
    back a device the operator just removed. Registration belongs to connect and to the host
    card's Monitor button, never to a read."""
    connect_live(monkeypatch, monitor_hosts=True)

    async def go():
        await vmware.start_refresh()
        await vmware._task
        return vmware.status()

    assert asyncio.run(go())["status"] == "done"
    assert db.get_target("ESXi esx01.corp.local")["moid"] == "host-11"
    db.delete_target("ESXi esx01.corp.local")
    assert asyncio.run(go())["status"] == "done"
    assert db.get_target("ESXi esx01.corp.local") is None
    assert vmware.stored_inventory()["stats"]["hosts"] == 1   # the host is still listed
    assert vmware.monitor_hosts(["host-11"])["created"] == ["ESXi esx01.corp.local"]


def test_refresh_reports_an_auth_failure_and_forgets_the_session(monkeypatch):
    configured(mode="live")

    def boom(conn):
        raise vmware.VMwareError("auth", "refused", "check the password")
    monkeypatch.setattr(vmware, "session_for", boom)

    async def go():
        await vmware.start_refresh(mock=False)
        await vmware._task
        return vmware.status()

    snap = asyncio.run(go())
    assert snap["status"] == "error" and snap["phase"] == "failed"
    assert snap["error_kind"] == "auth" and snap["hint"] == "check the password"
    assert vmware._session["si"] is None


def test_refresh_reports_an_out_of_scope_read(monkeypatch):
    configured()

    def boom(*args, **kwargs):
        raise ValueError("too many virtual machines")
    monkeypatch.setattr(vmware, "mock_inventory", boom)

    async def go():
        await vmware.start_refresh()
        await vmware._task
        return vmware.status()

    snap = asyncio.run(go())
    assert snap["status"] == "error" and snap["error_kind"] == "inventory"
    assert "narrow it down" in snap["hint"]


def test_refresh_reports_an_unexpected_crash(monkeypatch):
    configured()

    def boom(*args, **kwargs):
        raise IndexError("sdk bug")
    monkeypatch.setattr(vmware, "mock_inventory", boom)

    async def go():
        await vmware.start_refresh()
        await vmware._task
        return vmware.status()

    snap = asyncio.run(go())
    assert snap["status"] == "error" and snap["error_kind"] == "client"
    assert "IndexError" in snap["error"]


def test_cancel_stops_a_refresh_before_it_stores_anything():
    configured()

    async def go():
        await vmware.start_refresh()
        await asyncio.sleep(0.05)
        snap = await vmware.cancel()
        assert snap["status"] == "cancelled"          # final state, not on the next poll
        try:
            await vmware._task
        except asyncio.CancelledError:
            pass
        return vmware.status()

    snap = asyncio.run(go())
    assert snap["status"] == "cancelled" and snap["finished_at"] is not None
    assert vmware.stored_inventory() is None          # a cancelled read stores nothing


def test_a_disconnect_during_a_read_is_not_overwritten():
    configured()

    async def go():
        await vmware.start_refresh()
        await asyncio.sleep(0.05)
        vmware.disconnect()
        await vmware._task
        return vmware.status()

    snap = asyncio.run(go())
    assert snap["status"] == "cancelled"
    assert vmware.get_connection() is None and vmware.stored_inventory() is None


def test_a_read_keeps_a_credential_rotated_while_it_ran():
    configured()

    async def go():
        await vmware.start_refresh()
        await asyncio.sleep(0.05)                      # mid-read: the snapshot is in flight
        vmware.save_connection({"host": "10.0.0.5", "user": "readonly@vsphere.local",
                                "password": "rotated-pw", "pin": "cd" * 32, "mock": True})
        await vmware._task
        return vmware.get_connection(redact=False)

    conn = asyncio.run(go())
    # start_refresh() captured the old row; finishing the read must write only what it
    # learned, or a password the operator changed (or a certificate they re-approved)
    # during those seconds silently reverts and every later poll fails on auth.
    assert conn["password"] == "rotated-pw" and conn["user"] == "readonly@vsphere.local"
    assert conn["pin"] == "cd" * 32 and conn["mode"] == "mock"
    assert conn["product"] and conn["version"]        # inventory facts did land


def test_a_read_of_a_forgotten_endpoint_stops_being_reported():
    configured()

    async def go():
        await vmware.start_refresh()
        await vmware._task
        return vmware.get_inventory()

    assert asyncio.run(go())["refresh"]["status"] == "done"
    vmware.disconnect()
    assert vmware.get_inventory()["refresh"] is None
    vmware.save_connection({"host": "10.0.0.9", "user": "r", "password": SECRET,
                            "pin": "ab" * 32, "mock": True})
    # A progress block belongs to the endpoint that produced it: describing an old login
    # under a new one, or after a Forget, leaves a banner the operator cannot clear.
    assert vmware.get_inventory()["refresh"] is None


def test_cancel_when_nothing_is_running_is_harmless():
    assert asyncio.run(vmware.cancel()) is None


def test_shutdown_drops_the_session_and_the_task():
    configured()

    async def go():
        await vmware.start_refresh()
        await vmware.shutdown()
        assert vmware._task is None and vmware._session["si"] is None
        started = await vmware.start_refresh()        # a fresh read is allowed again
        await vmware.shutdown()
        return started

    assert asyncio.run(go())["status"] == "running"


def test_cancel_immediately_after_start_does_not_stick_at_running():
    """The task can be cancelled before its coroutine ever runs. Nothing inside it
    would then set the state, and every later refresh would be refused forever."""
    configured()

    async def go():
        await vmware.start_refresh()
        snap = await vmware.cancel()               # no sleep first: the read never started
        started = await vmware.start_refresh()     # so a new read must be accepted
        await vmware.shutdown()
        return snap, started

    snap, started = asyncio.run(go())
    assert snap["status"] == "cancelled" and snap["phase"] == "cancelled"
    assert snap["finished_at"] is not None
    assert started["status"] == "running"


def test_status_is_idle_before_the_first_refresh():
    assert vmware.status() is None and vmware.get_inventory()["refresh"] is None


# --- disconnect and undo -----------------------------------------------------------------

def test_disconnect_removes_targets_and_keeps_a_server_side_tombstone(monkeypatch):
    connect_live(monkeypatch)
    vmware.monitor_vms(["vm-101", "vm-103"])
    result = vmware.disconnect()
    assert result["remove_targets"] is True
    assert {t["name"] for t in result["targets"]} == {"DC-01", "FILE-01", "MONITOR-01"}
    assert result["connection"]["password"] == "" and result["connection"]["password_set"]
    assert SECRET not in json.dumps(result, default=str)
    assert vmware.get_connection() is None and db.get_target("DC-01") is None
    assert vmware.stored_inventory() is None
    assert vmware.get_inventory()["configured"] is False


def test_restore_puts_back_the_connection_and_its_targets(monkeypatch):
    connect_live(monkeypatch)
    vmware.monitor_vms(["vm-101"])
    vmware.disconnect()
    assert vmware.restore() == {"restored": 1, "targets": 3}
    conn = vmware.get_connection(redact=False)
    assert conn["password"] == SECRET and conn["pin"]
    target = db.get_target("DC-01")
    assert target["moid"] == "vm-101" and target["type"] == "vmware"
    assert vmware.restore() == {"restored": 0, "targets": 0}   # the tombstone is used once


def test_disconnect_undo_restores_history_and_inventory(monkeypatch):
    connect_live(monkeypatch)
    vmware.monitor_vms(["vm-101"])
    inventory = vmware.stored_inventory()
    db.insert_sample("DC-01", True, latency_ms=12, cpu=44, mem=61)
    db.open_alert("DC-01", "down", "test outage")
    bucket = int(time.time()) // 3600 * 3600
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO uptime_rollup(target,bucket,samples,up_samples,down_seconds,outages,"
            "longest_outage_s,ends_down,open_run_s) VALUES(?,?,?,?,?,?,?,?,?)",
            ("DC-01", bucket, 2, 1, 30, 1, 30, 0, 0),
        )
    history = db.history("DC-01", 60)

    vmware.disconnect()
    assert db.history("DC-01", 60) == [] and db.active_alerts() == []
    assert vmware.stored_inventory() is None
    assert vmware.restore() == {"restored": 1, "targets": 3}

    assert db.history("DC-01", 60) == history
    assert db.active_alerts()[0]["message"] == "test outage"
    assert vmware.stored_inventory() == inventory
    with db.get_conn() as conn:
        rollup = conn.execute(
            "SELECT samples,up_samples,down_seconds,outages,longest_outage_s,ends_down,open_run_s "
            "FROM uptime_rollup WHERE target=? AND bucket=?", ("DC-01", bucket),
        ).fetchone()
    assert tuple(rollup) == (2, 1, 30, 1, 30, 0, 0)


def test_disconnect_undo_does_not_overwrite_a_newer_target(monkeypatch):
    connect_live(monkeypatch)
    vmware.monitor_vms(["vm-101"])
    db.insert_sample("DC-01", True, latency_ms=12)
    vmware.disconnect()
    db.upsert_target({"name": "DC-01", "type": "ping", "address": "127.0.0.9"})

    assert vmware.restore() == {"restored": 1, "targets": 2}
    assert db.get_target("DC-01")["type"] == "ping"
    assert db.get_target("DC-01")["address"] == "127.0.0.9"
    assert db.history("DC-01", 60) == []


def test_disconnect_can_leave_the_targets_alone(monkeypatch):
    connect_live(monkeypatch)
    vmware.monitor_vms(["vm-101"])
    result = vmware.disconnect(remove_targets=False)
    assert result["targets"] == [] and db.get_target("DC-01") is not None
    sample = vmware.poll_target(db.get_target("DC-01"))
    assert sample["up"] is False and sample["extra"]["error_kind"] == "no-connection"
    assert vmware.restore() == {"restored": 1, "targets": 0}
    assert vmware.poll_target(db.get_target("DC-01"))["up"] is True


def test_disconnect_without_a_connection_is_empty():
    assert vmware.disconnect() == {"connection": None, "targets": [], "remove_targets": True}
    assert vmware.restore() == {"restored": 0, "targets": 0}


# --- API surface ---------------------------------------------------------------------------

def make_client():
    from fastapi.testclient import TestClient
    from app.main import app
    return TestClient(app)          # no context manager: keep the collector stopped


def wait_for_refresh(client, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        refresh = client.get("/api/vmware").json().get("refresh") or {}
        if refresh.get("status") != "running":
            return refresh
        time.sleep(0.05)
    raise AssertionError("hypervisor refresh never finished")


def test_get_vmware_when_nothing_is_configured():
    body = make_client().get("/api/vmware").json()
    assert body["configured"] is False and body["connected"] is False
    assert body["connection"] is None and body["inventory"] is None
    assert body["mode"] == "" and body["detected"] == ""


def test_api_connect_mock_and_monitor_flow():
    c = make_client()
    first = c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                                "password": SECRET, "mock": True}).json()
    assert first["status"] == "connected" and first["inventory"]["stats"]["vms"] == 4
    assert SECRET not in c.get("/api/vmware").text

    picked = c.post("/api/vmware/vms/monitor", json={"moids": ["vm-101", "vm-104"]}).json()
    assert picked["updated"] == ["DC-01"]
    assert any("template" in r for r in picked["refused"])
    assert c.get("/api/vmware").json()["monitored"] == {
        "vm-101": "DC-01", "vm-102": "FILE-01", "vm-103": "MONITOR-01",
    }
    rows = {t["name"]: t for t in c.get("/api/targets").json()}
    assert rows["DC-01"]["type"] == "vmware" and rows["DC-01"]["moid"] == "vm-101"

    assert c.delete("/api/vmware").json()["targets"]
    assert c.post("/api/vmware/restore").json()["restored"] == 1
    assert c.get("/api/targets").json()


def test_removed_vms_stay_excluded_and_can_be_resumed():
    c = make_client()
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                       "password": SECRET, "mock": True})
    db.insert_sample("DC-01", True, cpu=10, mem=20)
    assert c.delete("/api/targets/DC-01").status_code == 204
    assert c.post("/api/vmware/unmonitor", json={"moids": ["vm-102"]}).json()["removed"] == ["FILE-01"]
    c.post("/api/vmware/refresh", json={"mock": True})
    wait_for_refresh(c)
    vmware.enroll_saved_inventory()
    assert vmware.monitored_map() == {"vm-103": "MONITOR-01"}
    assert c.post("/api/targets/DC-01/restore").json()["history"] == 1
    assert c.post("/api/vmware/vms/monitor", json={"moids": ["vm-102"]}).json()["created"] == ["FILE-01"]
    assert len(vmware.monitored_map()) == 3
    conn = vmware.get_connection(redact=False)
    assert db.vmware_exclusions(vmware.endpoint_key(conn)) == set()


def test_existing_esxi_inventory_and_new_vms_are_enrolled_without_reconnect(monkeypatch):
    configured()
    vmware.save_connection({"mock": True, "connected": time.time()})
    cached = vmware.mock_inventory(collected_at=time.time() - 301)
    db.write_json_key(vmware.INVENTORY_KEY, cached)
    vmware.enroll_saved_inventory()
    # Existing installs may cache a VM inventory before there are any VM targets.
    assert len(vmware.monitored_map()) == 3
    next_vm = {**cached["vms"][0], "moid": "vm-777", "name": "New guest", "template": False}
    monkeypatch.setattr(vmware, "mock_inventory", lambda: {**cached, "vms": [*cached["vms"], next_vm]})

    async def refresh():
        await vmware.refresh_if_due()
        await vmware._task

    asyncio.run(refresh())
    assert vmware.monitored_map()["vm-777"] == "New guest"


def test_vm_scheduler_batches_reads_and_records_separate_history(monkeypatch):
    rows = live_rows()
    rows["VirtualMachine"][1]["runtime.powerState"] = "poweredOff"
    connect_live(monkeypatch, rows=rows)
    read = vmware._rows_from_content
    requests = []

    def count_reads(content, types):
        requests.append([kind for kind, _ in types])
        return read(content, types)

    monkeypatch.setattr(vmware, "_rows_from_content", count_reads)
    asyncio.run(scheduler.run_once(vmware.hypervisor_targets()))
    assert requests == [[vim.VirtualMachine]]
    dc = db.history("DC-01", 15)[0]
    monitor = db.history("MONITOR-01", 15)[0]
    dc_vm = json.loads(dc["extra"])
    assert dc_vm["moid"] == "vm-101" and dc_vm["host_moid"] == "host-11"
    assert json.loads(monitor["extra"])["moid"] == "vm-103"
    assert dc["cpu"] != monitor["cpu"] and dc["mem"] != monitor["mem"]
    file_server = json.loads(db.history("FILE-01", 15)[0]["extra"])
    assert file_server["power_state"] == "poweredOff"


def test_api_connect_needs_approval_then_approves(monkeypatch):
    cert, fake = live_env(monkeypatch)
    c = make_client()
    body = {"host": "10.0.0.5", "user": "r", "password": SECRET}
    asking = c.post("/api/vmware/connect", json=body).json()
    assert asking["status"] == "needs_approval"
    assert asking["fingerprint"] == cert["display"] and "certificate_pem" in asking
    assert fake.logins == []
    ok = c.post("/api/vmware/connect", json={**body, "approve": cert["sha256"]}).json()
    assert ok["status"] == "connected" and ok["detected"] == "ESXi host"
    assert SECRET not in json.dumps(ok, default=str)


def test_api_connect_returns_a_diagnosis_not_a_500(monkeypatch):
    cert, fake = live_env(monkeypatch)                 # the handshake is never attempted
    body = make_client().post("/api/vmware/connect",
                              json={"host": "10.0.0.5", "user": "r", "password": SECRET,
                                    "approve": "ff" * 32}).json()
    assert body["status"] == "failed" and body["error_kind"] == "cert-changed"
    assert body["hint"] and fake.logins == []


def test_api_connect_validates_the_address():
    r = make_client().post("/api/vmware/connect",
                           json={"host": "not a host!", "user": "r", "password": SECRET})
    assert r.status_code == 422 and "neither an IP" in r.json()["detail"]


def test_api_refresh_without_a_connection_is_422():
    assert make_client().post("/api/vmware/refresh", json={"mock": True}).status_code == 422


def test_api_refresh_maps_busy_and_missing_to_the_right_status(monkeypatch):
    """A TestClient request owns its own event loop, so a background read never
    survives to the next one: the route's status mapping is what is testable here.
    The guard itself is covered by test_mock_refresh_writes_the_inventory_and_finishes."""
    assert make_client().post("/api/vmware/refresh", json={"mock": True}).status_code == 422

    async def busy(*, mock=None):
        raise RuntimeError("A hypervisor read is already running — cancel it first.")
    monkeypatch.setattr(vmware, "start_refresh", busy)
    r = make_client().post("/api/vmware/refresh", json={"mock": True})
    assert r.status_code == 409 and "already running" in r.json()["detail"]

    async def empty(*, mock=None):
        raise ValueError("No hypervisor is configured yet.")
    monkeypatch.setattr(vmware, "start_refresh", empty)
    r = make_client().post("/api/vmware/refresh", json={"mock": True})
    assert r.status_code == 422 and "No hypervisor" in r.json()["detail"]


def test_api_cancel_reports_the_state_of_the_last_read():
    c = make_client()
    assert c.post("/api/vmware/refresh/cancel").json() is None   # nothing ever read yet
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                       "password": SECRET, "mock": True})
    c.post("/api/vmware/refresh", json={"mock": True})
    snap = c.post("/api/vmware/refresh/cancel").json()
    assert snap["status"] in ("cancelled", "done")
    assert snap["finished_at"] is not None
    assert c.post("/api/vmware/refresh/cancel").json()["status"] == snap["status"]


def test_api_monitor_validation_and_disconnect_restore():
    c = make_client()
    assert c.post("/api/vmware/vms/monitor", json={"moids": ["vm-1"]}).status_code == 422
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                       "password": SECRET, "mock": True})
    assert c.post("/api/vmware/vms/monitor", json={"moids": ["vm-404"]}).json()["refused"]
    assert c.delete("/api/vmware").status_code == 200
    assert c.get("/api/vmware").json()["configured"] is False
    assert c.post("/api/vmware/restore").json()["restored"] == 1
    assert SECRET not in c.get("/api/vmware").text


def test_api_never_echoes_the_password():
    c = make_client()
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                       "password": SECRET, "mock": True})
    c.post("/api/vmware/refresh", json={"mock": True})
    wait_for_refresh(c)
    c.post("/api/vmware/vms/monitor", json={"moids": ["vm-101"]})
    bodies = [
        c.get("/api/vmware").text,
        json.dumps(c.get("/api/targets").json()),
        json.dumps(c.delete("/api/vmware").json()),
        json.dumps(c.post("/api/vmware/restore").json()),
    ]
    assert all(SECRET not in body for body in bodies)


def test_renaming_a_hypervisor_target_keeps_its_vsphere_identity():
    """The generic edit endpoint must not orphan a promoted VM from the object it polls."""
    c = make_client()
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                       "password": SECRET, "mock": True})
    c.post("/api/vmware/refresh", json={"mock": True})
    wait_for_refresh(c)
    name = c.get("/api/vmware").json()["monitored"]["vm-101"]
    before = db.get_target(name)

    renamed = f"{name} core"
    res = c.put(f"/api/targets/{name}", json={"name": renamed, "type": "vmware",
                                             "address": "10.0.0.5"})
    assert res.status_code == 200
    after = db.get_target(renamed)
    assert after["moid"] == before["moid"] == "vm-101"
    assert after["kind"] == before["kind"]
    assert after["vm_name"] == before["vm_name"]
    assert after["hypervisor"] == before["hypervisor"]
    vmware.enroll_saved_inventory()
    assert db.get_target(name) is None
    assert vmware.monitored_map()["vm-101"] == renamed


def test_a_hypervisor_target_cannot_be_forged_without_an_object_id():
    """The object id is mandatory, and a poll only ever reads the pinned endpoint."""
    c = make_client()
    res = c.post("/api/targets", json={"name": "Handmade", "type": "vmware",
                                      "address": "10.0.0.5", "kind": "vm"})
    assert res.status_code == 422
    assert "managed-object id" in res.json()["detail"]
    res = c.post("/api/targets", json={"name": "Handmade", "type": "vmware",
                                      "address": "10.0.0.5", "kind": "vm", "moid": "nope"})
    assert res.status_code == 422
    assert "managed-object id" in res.json()["detail"]


def test_api_host_monitor_and_unmonitor_round_trip():
    """The host card's own controls: promote one ESXi host, then stop it with Undo intact."""
    c = make_client()
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                       "password": SECRET, "mock": True})
    out = c.post("/api/vmware/hosts/monitor", json={"moids": ["host-11"]}).json()
    assert out["created"] == ["ESXi esx01.corp.local"] and out["refused"] == []
    assert c.get("/api/vmware").json()["monitored"]["host-11"] == "ESXi esx01.corp.local"

    stopped = c.post("/api/vmware/unmonitor", json={"moids": ["host-11"]})
    assert stopped.json() == {"removed": ["ESXi esx01.corp.local"], "refused": [],
                              "targets": ["ESXi esx01.corp.local"]}
    assert db.get_target("ESXi esx01.corp.local") is None
    assert "host-11" not in c.get("/api/vmware").json()["monitored"]
    # the card falls back to "Monitor host", not a badge for a target that is gone
    assert c.post("/api/vmware/hosts/monitor", json={"moids": ["host-11"]}).json()["created"]
    assert c.post("/api/vmware/hosts/monitor", json={"moids": ["host-999"]}).json()["refused"]
    assert c.post("/api/vmware/hosts/monitor", json={"moids": ["  "]}).status_code == 422


def test_api_unmonitor_only_touches_hypervisor_targets():
    c = make_client()
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                       "password": SECRET, "mock": True})
    c.post("/api/vmware/vms/monitor", json={"moids": ["vm-101"]})
    # a switch that happens to carry the same object id is not this VM
    db.upsert_target({"name": "core-sw", "type": "snmp", "address": "10.0.0.1", "moid": "vm-101"})
    out = c.post("/api/vmware/unmonitor", json={"moids": ["vm-101"]}).json()
    assert out["removed"] == ["DC-01"] and out["refused"] == []
    assert db.get_target("core-sw")["type"] == "snmp"
    assert c.post("/api/vmware/unmonitor", json={"moids": ["vm-101"]}).json()["refused"]
    assert c.post("/api/vmware/unmonitor", json={"moids": []}).status_code == 422


def test_api_unmonitor_undo_restores_the_row_and_its_record():
    c = make_client()
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r",
                                       "password": SECRET, "mock": True})
    c.post("/api/vmware/hosts/monitor", json={"moids": ["host-11"]})
    name = "ESXi esx01.corp.local"
    for up in (True, False, True):
        db.insert_sample(name, up, latency_ms=4)
    db.open_alert(name, "down", "host unreachable")
    c.post("/api/vmware/unmonitor", json={"moids": ["host-11"]})
    assert db.history(name, 60) == [] and db.active_alerts() == []

    assert c.post(f"/api/targets/{name}/restore").json()["name"] == name
    assert len(db.history(name, 60)) == 3
    assert [a["target"] for a in db.active_alerts()] == [name]
    assert SECRET not in json.dumps(c.get("/api/targets").json())


def test_api_refresh_leaves_a_deleted_host_deleted():
    c = make_client()
    c.post("/api/vmware/connect", json={"host": "10.0.0.5", "user": "r", "password": SECRET,
                                       "mock": True, "monitor_hosts": True})
    name = "ESXi esx01.corp.local"
    assert db.get_target(name)["moid"] == "host-11"      # connect honoured the opt-in
    c.delete(f"/api/targets/{name}")
    c.post("/api/vmware/refresh", json={"mock": True})
    wait_for_refresh(c)
    assert db.get_target(name) is None
    hosts = c.get("/api/vmware").json()["inventory"]["hosts"]
    assert hosts[0]["moid"] == "host-11"                 # still inventoried, just not polled


def test_api_history_clear_keeps_the_device_and_undoes():
    c = make_client()
    db.upsert_target({"name": "DC-01", "type": "vmware", "address": "10.0.0.5", "kind": "vm",
                      "moid": "vm-101", "vm_name": "DC-01"})
    for up in (True, True, False):
        db.insert_sample("DC-01", up, latency_ms=3)
    db.open_alert("DC-01", "down", "vm unreachable")

    cleared = c.post("/api/targets/DC-01/history/clear").json()
    assert cleared == {"target": "DC-01", "samples": 3, "alerts": 1, "rollups": 0}
    assert db.get_target("DC-01") is not None            # the device stays monitored
    assert db.history("DC-01", 60) == [] and db.active_alerts() == []

    back = c.post("/api/targets/DC-01/history/restore").json()
    assert back == {"target": "DC-01", "restored": 4}
    assert len(db.history("DC-01", 60)) == 3
    assert [a["target"] for a in db.active_alerts()] == ["DC-01"]
    assert c.post("/api/targets/DC-01/history/restore").status_code == 404
    assert c.post("/api/targets/ghost/history/clear").status_code == 404


def test_api_deleting_a_target_carries_its_history_into_undo():
    c = make_client()
    db.upsert_target({"name": "DC-01", "type": "vmware", "address": "10.0.0.5", "kind": "vm",
                      "moid": "vm-101", "vm_name": "DC-01"})
    db.insert_sample("DC-01", True, latency_ms=3)
    c.delete("/api/targets/DC-01")
    assert db.get_target("DC-01") is None and db.history("DC-01", 60) == []
    c.post("/api/targets/DC-01/restore")
    assert len(db.history("DC-01", 60)) == 1
