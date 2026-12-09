"""VMware ESXi / vCenter (vSphere) inventory — read-only SOAP with cert pinning.

What this does
--------------
The operator types the management address of one hypervisor (an ESXi host) or of a
vCenter that fronts a whole cluster, plus a vSphere login. The app connects over
443 to the vSphere SOAP API and reads, in a few PropertyCollector round-trips:

  * every ESXi host — model, build, uptime, physical packages/cores/threads, core
    speed, CPU and memory in use, ballooned/swapped/compressed memory, VM count;
  * every virtual machine — power state, guest OS, IP, VMware Tools status,
    configured vs used vCPU/MRAM, committed disk, datastore;
  * every datastore — type, capacity, free space.

Standalone ESXi reports `AboutInfo.apiType == "HostAgent"` and vCenter reports
`"VirtualCenter"`, so one form serves both and vCenter fans out to every host it
owns — the query is rooted at the inventory folder either way.

Safety by design (AGENTS.md §10)
--------------------------------
  * **Read-only.** Only `RetrieveContent`, `RetrieveContents`, `CreateContainerView`
    and `Logout` are ever called. There is no power, reconfigure, clone, delete or
    reboot code path in this module to reach, so a read-only vSphere role works and
    the app cannot change a running VM by accident.
  * **Trust-on-first-use TLS.** vSphere ships a self-signed certificate, so the
    first contact performs a bare TLS handshake (no credentials cross the wire),
    shows the SHA-256 fingerprint and will not log in until the operator approves
    that exact pin. Every later connect hands the pin to pyVmomi, which aborts if
    the peer presents a different certificate — a man-in-the-middle gets a refusal,
    not a login.
  * **Credentials are write-only.** The password is stored in the database, never
    returned by the API, never written into the inventory snapshot or a log line,
    and a blank password on re-save keeps the stored one (same rule as SNMP
    communities and notification secrets).
  * **Mock mode** simulates a host with its VMs and datastores so the panel is
    demonstrable and testable without hardware, like the SNMP and nmap features.
"""
import asyncio
import hashlib
import ipaddress
import logging
import re
import socket
import ssl
from threading import RLock
import time

from . import database as db
from .targets import validate_target

log = logging.getLogger("vmware")

CONNECTION_KEY = "vmware_connection"
INVENTORY_KEY = "vmware_inventory"
SECRETS = ("password",)

DEFAULT_PORT = 443
HANDSHAKE_TIMEOUT = 10   # certificate probe: a reachable box answers in milliseconds
SOAP_TIMEOUT = 20        # login + inventory read + every per-target poll

# A session is logged in once and reused, because spamming vSphere with a new
# login every 15s is how you get an account locked or the service console slow.
# One timeout therefore covers both the big inventory read and a poll: 20s is
# generous for a PropertyCollector call and bounded enough that one hung
# management interface cannot stall a whole collection cycle indefinitely.

# One PropertyCollector response carries every VM's properties. Past ~1024 VMs the
# payload (and the stored snapshot) stops being something you can refresh every few
# seconds, so the read is refused rather than silently trimmed — same rule as
# MAX_HOSTS in discovery.py.
MAX_VMS = 1024
MAX_HOSTS = 64

# Deterministic pin for mock mode: nothing talks TLS in a simulation, but the
# stored row keeps the same shape as a live one so the UI has no special cases.
MOCK_PIN = "0" * 64

_MB = 1024 * 1024
_GB = 1024 * 1024 * 1024


class VMwareError(Exception):
    """A connect or read failed, with a reason an operator can act on."""

    def __init__(self, kind: str, message: str, hint: str = ""):
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.hint = hint

    def as_dict(self) -> dict:
        return {"error": self.message, "error_kind": self.kind, "hint": self.hint}


# --- SDK access (lazy, so mock mode and the test suite need no vmware package) ---

def _sdk():
    from pyVim.connect import Disconnect, SmartConnect
    from pyVmomi import vim, vmodl
    return vim, vmodl, SmartConnect, Disconnect


# --- Address handling ---

def normalize_host(raw) -> tuple[str, int | None]:
    """Accept `https://10.0.0.5/ui/` or `esx.corp.local:8443` -> (host, port or None).

    Raises ValueError: a hypervisor address is the one thing this feature cannot
    guess at, and silently polling the wrong box is worse than asking again.
    """
    text = str(raw or "").strip()
    if not text:
        raise ValueError("Enter the ESXi or vCenter management IP or hostname.")
    scheme = re.match(r"^[a-zA-Z][\w+.-]*://(.*)$", text)
    if scheme:
        text = scheme.group(1)
    text = text.split("/", 1)[0].strip()
    port = None
    if text.startswith("["):  # bracketed IPv6, optionally [::1]:443
        bracket, _, rest = text.partition("]")
        host, rest = bracket[1:], rest.lstrip(":")
    elif text.count(":") == 1:
        host, _, rest = text.partition(":")
    else:
        host, rest = text, ""
    host = host.strip().strip("[]").lower()
    if rest.strip():
        port = _port(rest)
    if not host:
        raise ValueError("Enter the ESXi or vCenter management IP or hostname.")
    if not _is_address(host):
        raise ValueError(f"'{host}' is neither an IP address nor a valid hostname.")
    return host, port


def _port(raw) -> int:
    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError("Port must be a number between 1 and 65535.") from None
    if not 1 <= port <= 65535:
        raise ValueError("Port must be a number between 1 and 65535.")
    return port


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(re.fullmatch(
        r"(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*", host))


# --- TLS trust-on-first-use ---

def client_context() -> ssl.SSLContext:
    """Handshake context for self-signed vSphere certificates.

    Verification is deliberately off because this module does a stronger check
    itself: the SHA-256 pin the operator approved, compared before any credential
    is sent. There is no CA to trust on these boxes — ESXi generates its own
    certificate at install. Older ESXi (6.x and some 7.0 builds) still negotiate
    TLS 1.0/1.1 with legacy renegotiation, hence the floor and the SECLEVEL hint.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, AttributeError):
        pass
    legacy = getattr(ssl, "OP_LEGACY_SERVER_CONNECT", None)
    if legacy is not None:
        ctx.options |= legacy
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def fingerprint_der(der: bytes) -> dict:
    """SHA-256 thumbprint of a DER certificate, in the form vSphere prints it. Pure."""
    digest = hashlib.sha256(der).hexdigest().lower()
    return {
        "sha256": digest,
        "display": ":".join(digest[i:i + 2] for i in range(0, 64, 2)),
        "algorithm": "SHA-256",
        "bytes": len(der),
        "pem": ssl.DER_cert_to_PEM_cert(der),
    }


def probe_certificate(host: str, port: int = DEFAULT_PORT,
                      timeout: int = HANDSHAKE_TIMEOUT) -> dict:
    """TLS handshake only — proves the endpoint looks like vSphere and pins its cert.

    No credential is sent by this call, which is why an unapproved first contact
    is safe to attempt.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with client_context().wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                version = tls.version() or ""  # a method on SSLSocket, not an attribute
    except ssl.SSLError as exc:
        raise VMwareError(
            "tls", f"TLS handshake with {host}:{port} failed — {exc}.",
            "This box may require TLS 1.0/1.1, or 443 is answering with something "
            "that is not a vSphere web server.") from exc
    except OSError as exc:
        raise VMwareError(
            "unreachable", f"Could not reach {host}:{port} — {exc.strerror or exc}.",
            "Check the management address, that the host is up, and that TCP 443 is "
            "open from this machine to it.") from exc
    if not der:
        raise VMwareError("not-vsphere",
                          f"{host}:{port} completed a TLS handshake but presented no "
                          "certificate.",
                          "A vSphere management interface always serves one.")
    info = fingerprint_der(der)
    info["tls_version"] = version
    return info


# --- Stored connection (password is write-only) ---

def _redact(conn: dict) -> dict:
    out = dict(conn)
    for field in SECRETS:
        if field in out:
            out[f"{field}_set"] = bool(out[field])
            out[field] = ""
    return out


def get_connection(redact: bool = True) -> dict | None:
    row = db.read_json_key(CONNECTION_KEY)
    if not isinstance(row, dict):
        return None
    return _redact(row) if redact else row


def clean_pin(raw) -> str:
    """Accept `AA:BB:…` or bare hex; stored lowercase without separators."""
    pin = re.sub(r"[^0-9a-fA-F]", "", str(raw or "")).lower()
    if not pin:
        return ""
    if len(pin) != 64:
        raise ValueError("A SHA-256 fingerprint is 64 hex digits (32 colon pairs).")
    return pin


def save_connection(payload: dict, *, current: dict | None = None) -> dict:
    """Merge a form payload into the stored connection row and write it back.

    A blank password keeps the stored one — the same rule SNMP communities and
    notification secrets follow, so the UI can redisplay a connection without
    ever holding the secret.
    """
    current = get_connection(redact=False) if current is None else current
    conn = dict(current or {})
    host, port = normalize_host(payload.get("host") or conn.get("host") or "")
    conn["host"] = host
    conn["port"] = port or int(payload.get("port") or conn.get("port") or DEFAULT_PORT)
    user = str(payload.get("user") or "").strip() or str(conn.get("user") or "").strip()
    if user:
        conn["user"] = user
    if "password" in payload:
        incoming = str(payload.get("password") or "")
        if incoming:
            conn["password"] = incoming
        else:
            conn.setdefault("password", "")
    if not conn.get("user"):
        raise ValueError("Enter a vSphere username — a read-only role is enough.")
    if not conn.get("password"):
        raise ValueError("Enter the password for that vSphere user.")
    if "pin" in payload:
        pin = clean_pin(payload.get("pin"))
        if pin:
            conn["pin"] = pin
            conn["pin_approved_at"] = time.time()
        else:
            conn.pop("pin", None)
            conn.pop("pin_approved_at", None)
    if "monitor_hosts" in payload:
        conn["monitor_hosts"] = bool(payload["monitor_hosts"])
    conn["mode"] = "mock" if payload.get("mock") else "live"
    for field in ("api_type", "product", "version", "build"):
        if field in payload:
            conn[field] = str(payload[field] or "")
    if payload.get("connected"):
        conn["connected_at"] = float(payload["connected"])
    db.write_json_key(CONNECTION_KEY, conn)
    return conn


def clear_connection() -> dict | None:
    """Forget the connection, handing the whole row back so the UI can undo it."""
    snapshot = get_connection(redact=False)
    if snapshot is None:
        return None
    db.drop_json_key(CONNECTION_KEY)
    return snapshot


def restore_connection(snapshot: dict) -> int:
    """Put a forgotten connection back, unless one has since been configured."""
    if not isinstance(snapshot, dict) or not snapshot.get("host"):
        return 0
    if get_connection(redact=False) is not None:
        return 0
    db.write_json_key(CONNECTION_KEY, snapshot)
    return 1


# --- Sessions ---

_session: dict = {"si": None, "stamp": ""}

# Share the lock across automatic enrollment, explicit removal and Undo.
target_changes = RLock()
INVENTORY_REFRESH_SECONDS = 300


def _stamp(conn: dict) -> str:
    """Identity of a usable login: change any of these and the session is rebuilt."""
    secret = hashlib.sha256(str(conn.get("password") or "").encode()).hexdigest()[:12]
    return "|".join(str(conn.get(k) or "") for k in ("mode", "host", "port", "user", "pin")) + "|" + secret


def _fault_name(exc: Exception) -> str:
    """Unqualified fault class name. pyVmomi builds its fault classes under the schema
    name, so `type(exc).__name__` is 'vmodl.fault.InvalidLogin' — matching the tail is
    the only way any of the named branches below can fire against a real endpoint."""
    return type(exc).__name__.rsplit(".", 1)[-1]


def classify(exc: Exception, endpoint: str = "", api_type: str = "") -> VMwareError:
    """Turn a pyVmomi/socket fault into a diagnosis, not just 'down'."""
    label = endpoint or "the vSphere endpoint"
    name = _fault_name(exc)
    text = f"{type(exc).__name__}: {exc}"
    low = text.lower()
    if name in ("InvalidLogin", "InvalidAccount", "UnknownCredentialType"):
        return VMwareError("auth", f"{label} refused those credentials.",
                           "Check the username and password. A read-only vSphere role "
                           "is enough — this feature never writes. Locked-out or "
                           "expired accounts fail the same way.")
    if name in ("NoPermission", "NotAuthenticated", "InvalidSession"):
        kind = "permission" if name == "NoPermission" else "session"
        if kind == "session":
            hint = "The vSphere session expired; the next read logs in again."
        elif api_type and not is_vcenter(api_type):
            hint = ("The login works but cannot read the inventory. On a standalone ESXi "
                    "host, assign the role on the host object itself (Host and Clusters → "
                    "the ESXi host → Permissions → Add Role) and tick 'Propagate to this "
                    "object and its children' — without propagation the virtual machines "
                    "under the host stay invisible even though the host name resolves.")
        else:
            hint = ("The login works but cannot view the inventory. Give the vSphere user "
                    "read-only access to the datacenter objects, not just the root.")
        return VMwareError(kind, f"{label} answered with {name}.", hint)
    if name in ("InvalidProperty", "InvalidPath"):
        bad = str(getattr(exc, "name", "") or "") or "a property this build does not expose"
        return VMwareError("property", f"{label} rejected the vSphere property {bad}.",
                           "ESXi and vCenter releases differ in which counters they "
                           "publish. Unsupported paths are dropped and the read retried, "
                           "so refresh again; if it persists, this endpoint refuses the "
                           "inventory properties rather than a single performance counter.")
    if "thumbprint" in low or "certificate" in low and "mismatch" in low:
        return VMwareError("cert-changed",
                           f"{label} presented a certificate that does not match the "
                           "approved fingerprint.",
                           "If the host was rebuilt or regenerated its certificate, "
                           "re-approve the fingerprint; until then treat this as a "
                           "possible man-in-the-middle and investigate.")
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in low:
        return VMwareError("unreachable", f"{label} did not answer within {SOAP_TIMEOUT}s.",
                           "The management interface is busy or unreachable from this machine.")
    if isinstance(exc, ssl.SSLError):
        return VMwareError("tls", f"TLS handshake with {label} failed — {exc}.",
                           "This box may require a TLS version Python refuses.")
    if isinstance(exc, OSError):
        return VMwareError("unreachable", f"Could not reach {label} — {exc}.",
                           "Check the management address and that TCP 443 is open.")
    if "methodnotfound" in low or "invalidrequest" in low or "404" in low:
        return VMwareError("not-vsphere", f"{label} answered, but not as a vSphere "
                                        "SOAP endpoint.",
                           "Is this the ESXi/vCenter management address rather than an "
                           "application running on the same host?")
    return VMwareError("client", f"{label}: {text}",
                       "The vSphere SDK could not complete the call.")


def open_session(conn: dict) -> object:
    """Log in, enforcing the stored pin before any credential crosses the wire."""
    host, port = conn["host"], int(conn.get("port") or DEFAULT_PORT)
    pin = clean_pin(conn.get("pin"))
    if not pin:
        # Refuse rather than make the trust call for the operator: with no approved
        # fingerprint there is nothing to check the peer against.
        raise VMwareError("unapproved", f"No approved certificate fingerprint for {host}.",
                          "Connect once and approve the SHA-256 fingerprint it shows.")
    seen = probe_certificate(host, port)
    if seen["sha256"] != pin:
        raise VMwareError(
            "cert-changed",
            f"The certificate on {host} no longer matches the approved fingerprint.",
            f"Approved {pin[:8]}…{pin[-8:]} but the host now presents "
            f"{seen['sha256'][:8]}…{seen['sha256'][-8:]}. If the box was rebuilt or "
            "regenerated its certificate, re-approve the fingerprint; otherwise treat "
            "this as a man-in-the-middle and investigate before connecting.")
    _, _, SmartConnect, _ = _sdk()
    # Which paths a build hides is a property of that endpoint, so a fresh login starts
    # discovery again instead of inheriting the pruning decisions of a different host.
    _UNSUPPORTED_PATHS.clear()
    try:
        si = SmartConnect(host=host, port=port, user=conn.get("user"),
                          pwd=conn.get("password"), sslContext=client_context(),
                          thumbprint=pin, disableSslCertValidation=True,
                          httpConnectionTimeout=SOAP_TIMEOUT)
    except Exception as exc:
        raise classify(exc, f"{host}:{port}") from exc
    _session.update(si=si, stamp=_stamp(conn))
    return si


def session_for(conn: dict) -> object:
    """Reuse one login across polls until the credentials or pin change."""
    si = _session.get("si")
    if si is not None and _session.get("stamp") == _stamp(conn):
        return si
    return open_session(conn)


def drop_session(*, logout: bool = True) -> None:
    """Forget the cached login. `logout=False` after a session error: the session is
    already dead and calling Logout would also kill in-flight polls sharing it."""
    si = _session.get("si")
    _session.update(si=None, stamp="")
    if si is None or not logout:
        return
    try:
        _, _, _, Disconnect = _sdk()
        Disconnect(si)
    except Exception:
        pass


# --- Property paths ---

HOST_PROPS = [
    "name",
    "summary.runtime.connectionState",
    "summary.runtime.inMaintenanceMode",
    "summary.config.product",
    "summary.hardware.model",
    "summary.hardware.vendor",
    "summary.hardware.numCpuPkgs",
    "summary.hardware.numCpuCores",
    "summary.hardware.numCpuThreads",
    "summary.hardware.cpuMhz",
    "summary.hardware.memorySize",
    "summary.quickStats.overallCpuUsage",
    "summary.quickStats.overallMemoryUsage",
    "summary.quickStats.uptime",
    "vm",
]

VM_PROPS = [
    "name",
    "runtime.powerState",
    "runtime.connectionState",
    "runtime.host",
    "summary.config.uuid",
    "summary.config.instanceUuid",
    "summary.config.guestFullName",
    "summary.config.template",
    "config.hardware.numCPU",
    "config.hardware.memoryMB",
    "summary.quickStats.overallCpuUsage",
    "summary.quickStats.guestMemoryUsage",
    "summary.quickStats.hostMemoryUsage",
    "summary.quickStats.balloonedMemory",
    "summary.quickStats.swappedMemory",
    "summary.quickStats.compressedMemory",
    "summary.quickStats.uptimeSeconds",
    "summary.guest.toolsStatus",
    "summary.guest.toolsRunningStatus",
    "summary.guest.ipAddress",
    "summary.guest.hostName",
    "summary.storage.committed",
    "datastore",
]

DATASTORE_PROPS = [
    "name",
    "summary.type",
    "summary.capacity",
    "summary.freeSpace",
    "summary.accessible",
]

# Per-poll reads stay to the fields a sample needs.
VM_POLL_PROPS = ["name", "runtime.powerState", "runtime.host",
                 "config.hardware.numCPU", "config.hardware.memoryMB",
                 "summary.guest.toolsStatus", "summary.guest.toolsRunningStatus",
                 "summary.guest.ipAddress",
                 "summary.guest.hostName",
                 "summary.quickStats.overallCpuUsage",
                 "summary.quickStats.guestMemoryUsage",
                 "summary.quickStats.hostMemoryUsage",
                 "summary.quickStats.balloonedMemory", "summary.quickStats.swappedMemory",
                 "summary.quickStats.compressedMemory",
                 "summary.quickStats.uptimeSeconds", "datastore"]
HOST_POLL_PROPS = [p for p in HOST_PROPS if p != "vm"]


# --- Pure row math ---

def _num(value, scale: float = 1.0) -> float | None:
    """vSphere returns unsigned counters as decimal strings — coerce, never invent a 0."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number < 0:
        return None
    return round(number * scale, 2)


def _text(value) -> str:
    return "" if value is None else str(value)


def _pct(part, whole) -> float | None:
    try:
        part_f, whole_f = float(part), float(whole)
    except (TypeError, ValueError):
        return None
    if whole_f <= 0:
        return None
    # A VM can transiently report more MHz than its share of the host; 1000% is
    # the point where the number is a measurement artefact, so it is clipped.
    return round(max(0.0, min(part_f / whole_f * 100, 1000.0)), 1)


def _attr(value, name: str):
    return getattr(value, name, None)


def _ref_ids(value) -> list[str]:
    out = []
    for item in value or []:
        moid = getattr(item, "_moId", None)
        out.append(str(moid) if moid else str(item))
    return out


def _guest_ips(primary) -> list[str]:
    """The Tools-reported address.

    `VirtualMachine.summary.guest` is a GuestSummary, which carries one `ipAddress` and no
    per-NIC `net` list at all — asking for it faults the whole property query, so the panel
    reads the single address it can have and a multi-homed VM shows its primary.
    """
    ip = _text(primary)
    return [ip] if ip else []


def host_row(row: dict) -> dict:
    """One HostSystem property page -> the panel's host card. Pure."""
    product = row.get("summary.config.product")
    cores = _num(row.get("summary.hardware.numCpuCores"))
    threads = _num(row.get("summary.hardware.numCpuThreads"))
    mhz = _num(row.get("summary.hardware.cpuMhz"))
    usage_mhz = _num(row.get("summary.quickStats.overallCpuUsage"))
    # vSphere prints host CPU capacity as cores x core speed, and CPU usage as MHz,
    # so the percentage below agrees with what the ESXi console shows.
    basis = cores if cores else threads
    total_mb = _num(row.get("summary.hardware.memorySize"), 1 / _MB)
    used_mb = _num(row.get("summary.quickStats.overallMemoryUsage"))
    vm_moids = _ref_ids(row.get("vm"))
    return {
        "moid": _text(row.get("_moid")),
        "name": _text(row.get("name")),
        "connection_state": _text(row.get("summary.runtime.connectionState")),
        "maintenance": bool(row.get("summary.runtime.inMaintenanceMode")),
        "product": _text(_attr(product, "name")),
        "api_type": _text(_attr(product, "apiType")),
        "version": _text(_attr(product, "version")),
        "build": _text(_attr(product, "build")),
        "model": _text(row.get("summary.hardware.model")),
        "vendor": _text(row.get("summary.hardware.vendor")),
        "cpu_packages": _num(row.get("summary.hardware.numCpuPkgs")),
        "cpu_cores": cores,
        "cpu_threads": threads,
        "cpu_mhz": mhz,
        "cpu_capacity_ghz": round(basis * mhz / 1000, 2) if basis and mhz else None,
        "cpu_usage_mhz": usage_mhz,
        "cpu_usage_ghz": round(usage_mhz / 1000, 2) if usage_mhz is not None else None,
        "cpu_pct": _pct(usage_mhz, (basis or 0) * (mhz or 0)),
        "mem_total_mb": total_mb,
        "mem_usage_mb": used_mb,
        "mem_pct": _pct(used_mb, total_mb),
        # Ballooning and swapping are per-VM counters that build_inventory sums onto the
        # host card; compression has no host-level figure at all, so it stays unknown.
        "ballooned_mb": None,
        "swapped_mb": None,
        "compressed_mb": None,
        "uptime_seconds": _num(row.get("summary.quickStats.uptime")),
        "vm_moids": vm_moids,
        "vm_count": len(vm_moids),
    }


def vm_row(row: dict, hosts: dict, datastore_names: dict | None = None) -> dict:
    """One VirtualMachine property page -> the panel's VM row. Pure.

    `hosts` maps host moid -> host row (or at least {"name", "cpu_mhz"}); the host's
    core speed is what turns a VM's MHz reading into a percentage.
    """
    host_moid = _text(_attr(row.get("runtime.host"), "_moId")) or _text(row.get("runtime.host"))
    host = hosts.get(host_moid) or {}
    cores = _num(row.get("config.hardware.numCPU"))
    mem_mb = _num(row.get("config.hardware.memoryMB"))
    cpu_mhz = _num(row.get("summary.quickStats.overallCpuUsage"))
    host_mhz = _num(host.get("cpu_mhz"))
    used_mb = _num(row.get("summary.quickStats.guestMemoryUsage"))
    if used_mb is None:
        # guestMemoryUsage needs VMware Tools; hostMemoryUsage is what the VM costs the
        # host (allocation plus overhead), so a VM without tools still shows a number.
        used_mb = _num(row.get("summary.quickStats.hostMemoryUsage"))
    # GuestSummary has no guestState property (only the full GuestInfo object does, and
    # reading it per VM costs a call each), so the guest's own state is derived: power
    # decides "notRunning", running tools decide "running", and neither means unknown.
    power = _text(row.get("runtime.powerState"))
    if power != "poweredOn":
        guest_state = "notRunning"
    elif row.get("summary.guest.toolsRunningStatus") == "guestToolsRunning":
        guest_state = "running"
    else:
        guest_state = ""
    datastores = [(datastore_names or {}).get(moid, moid) for moid in _ref_ids(row.get("datastore"))]
    return {
        "moid": _text(row.get("_moid")),
        "instance_uuid": (_text(row.get("summary.config.instanceUuid"))
                          or _text(row.get("summary.config.uuid"))),
        "name": _text(row.get("name")),
        "host": _text(host.get("name")),
        "host_moid": host_moid,
        "power_state": power,
        "connection_state": _text(row.get("runtime.connectionState")),
        "template": bool(row.get("summary.config.template")),
        "guest_os": _text(row.get("summary.config.guestFullName")),
        "guest_state": guest_state,
        "guest_hostname": _text(row.get("summary.guest.hostName")),
        "ips": _guest_ips(row.get("summary.guest.ipAddress")),
        "tools_status": _text(row.get("summary.guest.toolsStatus")),
        "tools_running": _text(row.get("summary.guest.toolsRunningStatus")),
        "cpu_cores": cores,
        "cpu_usage_mhz": cpu_mhz,
        "cpu_pct": _pct(cpu_mhz, (cores or 0) * (host_mhz or 0)),
        "mem_mb": mem_mb,
        "mem_usage_mb": used_mb,
        "mem_pct": _pct(used_mb, mem_mb),
        "ballooned_mb": _num(row.get("summary.quickStats.balloonedMemory")),
        "swapped_mb": _num(row.get("summary.quickStats.swappedMemory")),
        "compressed_mb": _num(row.get("summary.quickStats.compressedMemory")),
        "uptime_seconds": _num(row.get("summary.quickStats.uptimeSeconds")),
        "committed_gb": _num(row.get("summary.storage.committed"), 1 / _GB),
        "datastores": datastores,
        "datastore": datastores[0] if datastores else "",
    }


def datastore_row(row: dict) -> dict:
    capacity = _num(row.get("summary.capacity"), 1 / _GB)
    free = _num(row.get("summary.freeSpace"), 1 / _GB)
    used = None if capacity is None or free is None else round(max(0.0, capacity - free), 2)
    return {
        "moid": _text(row.get("_moid")),
        "name": _text(row.get("name")),
        "type": _text(row.get("summary.type")),
        "capacity_gb": capacity,
        "free_gb": free,
        "used_gb": used,
        "used_pct": _pct(used, capacity),
        "accessible": bool(row.get("summary.accessible")),
    }


def build_inventory(rows: list[dict], *, about: dict | None = None,
                    collected_at: float | None = None) -> dict:
    """PropertyCollector pages -> the snapshot the panel and the API read. Pure.

    `rows` is a list of plain dicts carrying `_type` (HostSystem / VirtualMachine /
    Datastore) and `_moid` beside the requested property paths.
    """
    about = dict(about or {})
    hosts: dict[str, dict] = {}
    datastores: dict[str, dict] = {}
    vms: list[dict] = []
    for row in rows:
        kind = row.get("_type")
        if kind == "HostSystem":
            host = host_row(row)
            hosts[host["moid"]] = host
        elif kind == "Datastore":
            ds = datastore_row(row)
            datastores[ds["moid"]] = ds
        elif kind == "VirtualMachine":
            vms.append(row)

    host_list = sorted(hosts.values(), key=lambda h: h["name"].lower())
    vm_list = sorted((vm_row(row, hosts, {m: d["name"] for m, d in datastores.items()})
                      for row in vms), key=lambda v: (v["host"].lower(), v["name"].lower()))
    if len(vm_list) > MAX_VMS:
        raise ValueError(
            f"This inventory holds {len(vm_list)} virtual machines and one read is "
            f"capped at {MAX_VMS} so refreshing stays fast. Connect to a single ESXi "
            "host, or to a vCenter folder that small.")
    if len(host_list) > MAX_HOSTS:
        raise ValueError(
            f"This endpoint manages {len(host_list)} ESXi hosts, above the "
            f"{MAX_HOSTS}-host read cap. Connect to the individual hosts you need.")

    # vSphere has no host-level ballooning or swapping counter, so a host card carries the
    # sum of its virtual machines — the figure the ESXi console reports as memory pressure.
    for host in host_list:
        mine = [v for v in vm_list if v["host_moid"] == host["moid"]]
        for field in ("ballooned_mb", "swapped_mb"):
            known = [v[field] for v in mine if v[field] is not None]
            host[field] = round(sum(known), 1) if known else None

    powered_on = sum(1 for v in vm_list if v["power_state"] == "poweredOn")
    templates = sum(1 for v in vm_list if v["template"])
    api_type = about.get("api_type") or next((h["api_type"] for h in host_list if h["api_type"]), "")
    return {
        "collected_at": collected_at if collected_at is not None else time.time(),
        "api_type": api_type,
        "about": about,
        "hosts": host_list,
        "vms": vm_list,
        "datastores": sorted(datastores.values(), key=lambda d: d["name"].lower()),
        "stats": {
            "hosts": len(host_list),
            "vms": len(vm_list),
            "powered_on": powered_on,
            "powered_off": len(vm_list) - powered_on - templates,
            "templates": templates,
            "datastores": len(datastores),
            "storage_used_gb": round(sum(v["committed_gb"] or 0 for v in vm_list), 1),
            "cpu_cores": sum(h["cpu_cores"] or 0 for h in host_list),
            "cpu_threads": sum(h["cpu_threads"] or 0 for h in host_list),
            "mem_total_mb": round(sum(h["mem_total_mb"] or 0 for h in host_list), 1),
            "mem_usage_mb": round(sum(h["mem_usage_mb"] or 0 for h in host_list), 1),
        },
    }


# --- Live reads ---

def _type_name(obj_type) -> str:
    """Short vSphere type name. pyVmomi qualifies `__name__` as 'vim.HostSystem',
    and build_inventory matches on the plain name the property pages carry."""
    return str(getattr(obj_type, "__name__", "")).rsplit(".", 1)[-1]


_UNSUPPORTED_PATHS: set[str] = set()


def _path_set(paths) -> list[str]:
    return [p for p in paths if p not in _UNSUPPORTED_PATHS]


def _unsupported_path(exc: Exception, paths: list[str]) -> str:
    """The property this build refuses, when the fault names one of our own paths.

    Which counters a release publishes varies between ESXi builds and vCenter —
    `VirtualMachine.summary.quickStats.guestMemoryUsage` needs VMware Tools, and a VM-only
    counter asked of a host faults outright — and the collector rejects the *entire* query
    for one unknown path, which would otherwise throw away every host and VM on the
    endpoint. Remembering the path keeps the next read from re-faulting on it.
    """
    if _fault_name(exc) not in ("InvalidProperty", "InvalidPath"):
        return ""
    name = str(getattr(exc, "name", "") or "")
    return name if name in paths else ""


def _rows_from_content(content, requests) -> list[dict]:
    """One PropertyCollector round-trip per managed type, rooted at the inventory."""
    vim, vmodl, _, _ = _sdk()
    pc = vmodl.query.PropertyCollector
    out: list[dict] = []
    for obj_type, paths in requests:
        container = content.viewManager.CreateContainerView(content.rootFolder, [obj_type], True)
        paths = _path_set(paths)
        try:
            while True:
                try:
                    spec = pc.FilterSpec(
                        objectSet=[pc.ObjectSpec(obj=container, skip=True, selectSet=[
                            pc.TraversalSpec(name="traverse", type=vim.ContainerView,
                                             path="view", skip=False)])],
                        propSet=[pc.PropertySpec(type=obj_type, pathSet=list(paths), all=False)])
                    pages = content.propertyCollector.RetrieveContents([spec])
                    break
                except Exception as exc:
                    # One path left means an empty pathSet, which asks for *every*
                    # property — never send that, so the last rejection is fatal.
                    bad = _unsupported_path(exc, paths)
                    if not bad or len(paths) <= 1:
                        raise
                    _UNSUPPORTED_PATHS.add(bad)
                    paths = [p for p in paths if p != bad]
        finally:
            try:
                container.Destroy()
            except Exception:
                pass
        out.extend(_page_row(page, _type_name(obj_type)) for page in pages)
    return out


def _page_row(page, type_name: str) -> dict:
    row = {"_moid": _text(getattr(page.obj, "_moId", "") or page.obj), "_type": type_name}
    for prop in page.propSet:
        row[prop.name] = prop.val  # vmodl.DynamicProperty carries the value as `val`
    return row


def about_of(si) -> dict:
    try:
        about = si.RetrieveContent().about
    except Exception as exc:
        raise classify(exc) from exc
    return {
        "api_type": _text(about.apiType),
        "name": _text(about.name),
        "full_name": _text(about.fullName),
        "vendor": _text(about.vendor),
        "version": _text(about.version),
        "build": _text(about.build),
        "instance_uuid": _text(about.instanceUuid),
    }


def read_inventory(si, endpoint: str = "") -> dict:
    vim, _, _, _ = _sdk()
    api_type = ""
    try:
        content = si.RetrieveContent()
        about = about_of(si)
        api_type = about.get("api_type", "")
        rows = _rows_from_content(content, [
            (vim.HostSystem, HOST_PROPS),
            (vim.VirtualMachine, VM_PROPS),
            (vim.Datastore, DATASTORE_PROPS),
        ])
    except VMwareError:
        raise
    except Exception as exc:
        raise classify(exc, endpoint, api_type=api_type) from exc
    return build_inventory(rows, about=about)


def read_one(si, moid: str, kind: str, endpoint: str = "", api_type: str = "", properties=None) -> dict:
    """Read one managed object — the per-target poll path (a single small call)."""
    vim, vmodl, _, _ = _sdk()
    obj_type = vim.HostSystem if kind == "host" else vim.VirtualMachine
    paths = _path_set(properties or (HOST_POLL_PROPS if kind == "host" else VM_POLL_PROPS))
    try:
        mo = obj_type(str(moid), si._stub)
        while True:
            try:
                spec = vmodl.query.PropertyCollector.FilterSpec(
                    objectSet=[vmodl.query.PropertyCollector.ObjectSpec(obj=mo, skip=False)],
                    propSet=[vmodl.query.PropertyCollector.PropertySpec(
                        type=obj_type, pathSet=list(paths), all=False)])
                pages = si.RetrieveContent().propertyCollector.RetrieveContents([spec])
                break
            except Exception as exc:
                bad = _unsupported_path(exc, paths)
                if not bad or len(paths) <= 1:
                    raise
                _UNSUPPORTED_PATHS.add(bad)
                paths = [p for p in paths if p != bad]
    except VMwareError:
        raise
    except Exception as exc:
        raise classify(exc, endpoint, api_type=api_type) from exc
    if not pages:
        raise VMwareError("gone", f"{moid} is no longer in the vSphere inventory.",
                          "The object was deleted, or moved behind an endpoint this "
                          "login cannot see.")
    return _page_row(pages[0], _type_name(obj_type))


def host_events(target: dict) -> list[dict]:
    conn = get_connection(redact=False)
    if not conn or conn["host"] != target["address"]:
        raise VMwareError("config", "Reconnect the monitored vSphere endpoint.")
    if conn.get("mode") == "mock":
        return [{"time": "2025-01-01T10:01:00Z", "source": "Mock ESXi", "message": "Storage path redundancy lost"}]
    row = read_one(session_for(conn), target["moid"], "host", properties=["configIssue"])
    return [{"time": str(event.createdTime or ""), "source": "ESXi configuration event",
             "message": str(event.fullFormattedMessage or type(event).__name__)[:2000]}
            for event in (row.get("configIssue") or [])[-64:]]


def host_speeds(si, moids: list[str], endpoint: str = "") -> dict[str, dict]:
    """Fetch just enough of each host (name + core speed) to rate a VM's CPU.

    Cached in the inventory snapshot: the physical specs of an ESXi host change only
    when someone rebuilds it, so the poll path should not re-read them every 15s.
    """
    out: dict[str, dict] = {}
    missing = []
    cached = db.read_json_key(INVENTORY_KEY) or {}
    known = {h.get("moid"): h for h in cached.get("hosts", []) if isinstance(h, dict)}
    for moid in moids:
        host = known.get(moid)
        if host and host.get("cpu_mhz"):
            out[moid] = {"name": host.get("name", ""), "cpu_mhz": host["cpu_mhz"]}
        else:
            missing.append(moid)
    for moid in missing:
        try:
            row = read_one(si, moid, "host", endpoint)
        except VMwareError:
            continue
        host = host_row(row)
        out[moid] = {"name": host["name"], "cpu_mhz": host["cpu_mhz"]}
    return out


def is_vcenter(api_type) -> bool:
    return str(api_type or "").lower() == "virtualcenter"


# --- Mock inventory (demo + tests, no hardware) ---

class _MockRef:
    """Stand-in for a ManagedObject reference: only `_moId` is ever read."""

    def __init__(self, moid: str):
        self._moId = moid

    def __str__(self) -> str:
        return self._moId


class _MockAbout:
    name = "VMware ESXi"
    apiType = "HostAgent"
    version = "8.0.3"
    build = "24022510"


_MOCK_VM_SPECS = [
    # moid, name, power, guest OS, ip, hostname, vCPU, RAM MB, used MHz, used MB,
    # committed GB, datastore moid, uptime seconds, template
    ("vm-101", "DC-01", "poweredOn", "Microsoft Windows Server 2022 (64-bit)", "10.0.0.11",
     "dc-01.corp.local", 4, 8192, 610, 5120, 120.4, "ds-21", 864000, False),
    ("vm-102", "FILE-01", "poweredOn", "Ubuntu Linux (64-bit)", "10.0.0.21",
     "file-01.corp.local", 2, 4096, 95, 1480, 240.0, "ds-22", 432000, False),
    ("vm-103", "MONITOR-01", "poweredOn", "Debian GNU/Linux 12 (64-bit)", "10.0.0.31",
     "monitor-01.corp.local", 2, 4096, 40, 900, 40.0, "ds-21", 95000, False),
    ("vm-104", "TEMPLATE-win2022", "poweredOff", "Microsoft Windows Server 2022 (64-bit)", "",
     "", 2, 4096, 0, 0, 60.0, "ds-22", 0, True),
]


def _mock_vm_row(spec) -> dict:
    """One entry of _MOCK_VM_SPECS as a PropertyCollector page (same shape as live)."""
    (moid, name, power, guest_os, ip, hostname, cores, mem_mb, cpu_mhz, mem_used,
     committed, datastore, uptime, template) = spec
    on = power == "poweredOn"
    return {
        "_moid": moid, "_type": "VirtualMachine", "name": name,
        "runtime.powerState": power, "runtime.connectionState": "connected",
        "runtime.host": _MockRef("host-11"),
        "summary.config.instanceUuid": f"564d0000-0000-4000-8000-{moid.partition('-')[2].zfill(12)}",
        "summary.config.guestFullName": guest_os,
        "summary.config.template": template,
        "config.hardware.numCPU": cores, "config.hardware.memoryMB": mem_mb,
        "summary.quickStats.overallCpuUsage": cpu_mhz,
        "summary.quickStats.guestMemoryUsage": mem_used,
        "summary.quickStats.hostMemoryUsage": (mem_used + 96) if on else 0,
        "summary.quickStats.balloonedMemory": 0, "summary.quickStats.swappedMemory": 0,
        "summary.quickStats.compressedMemory": 512 if on else 0,
        "summary.quickStats.uptimeSeconds": uptime,
        "summary.guest.toolsStatus": "toolsOk" if on else "toolsNotRunning",
        "summary.guest.toolsRunningStatus": "guestToolsRunning" if on else "guestToolsNotRunning",
        "summary.guest.ipAddress": ip or None, "summary.guest.hostName": hostname or None,
        "summary.storage.committed": int(committed * _GB),
        "datastore": [_MockRef(datastore)],
    }


_MOCK_HOST_ROW = {
    "_moid": "host-11", "_type": "HostSystem", "name": "esx01.corp.local",
    "summary.runtime.connectionState": "connected", "summary.runtime.inMaintenanceMode": False,
    "summary.config.product": _MockAbout(),
    "summary.hardware.model": "PowerEdge R650", "summary.hardware.vendor": "Dell Inc.",
    "summary.hardware.numCpuPkgs": 2, "summary.hardware.numCpuCores": 16,
    "summary.hardware.numCpuThreads": 32, "summary.hardware.cpuMhz": 2400,
    "summary.hardware.memorySize": 384 * _GB,
    "summary.quickStats.overallCpuUsage": 5210, "summary.quickStats.overallMemoryUsage": 165000,
    "summary.quickStats.uptime": 1209600,
    "vm": [_MockRef(spec[0]) for spec in _MOCK_VM_SPECS],
}

_MOCK_DATASTORE_ROWS = [
    {"_moid": "ds-21", "_type": "Datastore", "name": "datastore-ssd", "summary.type": "VMFS",
     "summary.capacity": 3600 * _GB, "summary.freeSpace": 1180 * _GB, "summary.accessible": True},
    {"_moid": "ds-22", "_type": "Datastore", "name": "datastore-hdd", "summary.type": "VMFS",
     "summary.capacity": 7200 * _GB, "summary.freeSpace": 6300 * _GB, "summary.accessible": True},
]


def mock_inventory(*, collected_at: float | None = None) -> dict:
    """A believable ESXi box: one host, four VMs (one template), two datastores.

    Built as fake PropertyCollector pages and run through `build_inventory`, so the
    simulated numbers come from exactly the same math as a real hypervisor's.
    """
    rows = [dict(_MOCK_HOST_ROW)] + [_mock_vm_row(spec) for spec in _MOCK_VM_SPECS] \
        + [dict(row) for row in _MOCK_DATASTORE_ROWS]
    return build_inventory(
        rows,
        about={"api_type": "HostAgent", "name": "VMware ESXi",
               "full_name": "VMware ESXi 8.0.3", "vendor": "VMware, Inc.",
               "version": "8.0.3", "build": "24022510", "instance_uuid": "500-mock"},
        collected_at=time.time() if collected_at is None else collected_at)


# --- Background refresh ---

_state: dict | None = None
_task: asyncio.Task | None = None
_cancel: asyncio.Event | None = None

_REFRESH_KEYS = ("id", "host", "status", "phase", "mode", "hosts", "vms", "api_type",
                 "started_at", "finished_at", "error", "error_kind", "hint")


def _snapshot() -> dict | None:
    if _state is None:
        return None
    return {k: _state.get(k) for k in _REFRESH_KEYS}


def status() -> dict | None:
    """Live state of the background inventory read."""
    return _snapshot()


async def start_refresh(*, mock: bool | None = None) -> dict:
    """Re-read the hypervisor in the background so the UI can poll progress."""
    global _state, _task, _cancel
    if _state and _state["status"] == "running":
        raise RuntimeError("A hypervisor read is already running — cancel it first.")
    conn = get_connection(redact=False)
    if not conn:
        raise ValueError("No hypervisor is configured yet.")
    use_mock = (conn.get("mode") == "mock") if mock is None else bool(mock)
    _cancel = asyncio.Event()
    _state = {
        "id": int(time.time() * 1000), "host": conn["host"], "status": "running",
        "phase": "connecting", "mode": "mock" if use_mock else "live", "hosts": 0, "vms": 0,
        "api_type": conn.get("api_type") or "", "started_at": time.time(),
        "finished_at": None, "error": None, "error_kind": "", "hint": "",
    }
    _task = asyncio.create_task(_run(conn, use_mock))
    return _snapshot()


async def refresh_if_due() -> None:
    conn = get_connection(redact=False)
    if not conn or not conn.get("connected_at") or (_state and _state["status"] == "running"):
        return
    snapshot = stored_inventory() or {}
    last_read = float(snapshot.get("collected_at") or 0)
    last_attempt = float((_state or {}).get("started_at") or 0)
    if time.time() - max(last_read, last_attempt) >= INVENTORY_REFRESH_SECONDS:
        await start_refresh()


async def _run(conn: dict, use_mock: bool) -> None:
    global _state
    endpoint = f"{conn['host']}:{conn.get('port') or DEFAULT_PORT}"
    try:
        if use_mock:
            _state["phase"] = "reading inventory"
            await asyncio.sleep(0.3)
            if _cancel.is_set():
                _state["status"] = "cancelled"
                return
            inventory = mock_inventory()
        else:
            si = await asyncio.to_thread(session_for, conn)
            _state["phase"] = "reading inventory"
            inventory = await asyncio.to_thread(read_inventory, si, endpoint)
        if _cancel.is_set():
            _state["status"] = "cancelled"
            return
        current = get_connection(redact=False)
        if current is None or endpoint_key(current) != endpoint_key(conn):
            # The endpoint was forgotten while this read was in flight. Storing the
            # snapshot and re-saving the row would resurrect a connection the
            # operator has just deleted, along with its password.
            _state["status"] = "cancelled"
            return
        about = inventory.get("about") or {}
        # A read can outlive an edit: the operator may have rotated the password or
        # re-approved a renewed certificate while it ran. Refresh from the row as it is
        # now and write back only what this read learned, so a stale snapshot cannot
        # clobber a credential with the one captured at start_refresh().
        conn = save_connection({
            "host": current["host"], "port": current.get("port"),
            "mock": current.get("mode") == "mock",
            "api_type": inventory.get("api_type") or about.get("api_type", ""),
            "product": about.get("name", ""), "version": about.get("version", ""),
            "build": about.get("build", ""),
            # A read that came back IS a working login. Without the stamp the panel drops
            # its connected header after a restart — Read again, Change and Forget vanish
            # and the connect form returns, telling the operator to reconnect an endpoint
            # whose inventory it is still showing underneath.
            "connected": time.time(),
        }, current=current)
        store_inventory(inventory, conn, enroll=use_mock == (conn.get("mode") == "mock"))
        # Host targets are registered when the operator opts in, never on every read: a
        # host removed in Manage is a decision, and a refresh that re-created it would
        # put a device back the operator just deleted — history and all. The host card
        # offers Monitor for any host that is not a target right now.
        _state.update(hosts=inventory["stats"]["hosts"], vms=inventory["stats"]["vms"],
                      api_type=inventory.get("api_type") or _state["api_type"],
                      phase="done", status="done")
    except asyncio.CancelledError:
        _state["status"] = "cancelled"
    except ValueError as exc:
        _state.update(status="error", phase="failed", error=str(exc), error_kind="inventory",
                      hint="The read succeeded but the result was out of scope — narrow it down.")
    except VMwareError as exc:
        _state.update(status="error", phase="failed", **exc.as_dict())
        drop_session(logout=exc.kind == "session")
    except Exception as exc:
        _state.update(status="error", phase="failed", error=f"{type(exc).__name__}: {exc}",
                      error_kind="client",
                      hint="The vSphere SDK could not complete the read.")
        log.exception("Hypervisor inventory failed")
    finally:
        _state["finished_at"] = time.time()


async def cancel() -> dict | None:
    if _state and _state["status"] == "running":
        if _cancel is not None:
            _cancel.set()
        if _task is not None:
            _task.cancel()
            try:
                await _task
            except asyncio.CancelledError:
                pass
        _mark_cancelled()
    return _snapshot()


def _mark_cancelled() -> None:
    """Close out a read that was cancelled before its coroutine ever ran.

    A task cancelled in the same loop iteration it was created never executes, so
    nothing would set the state: the panel would then poll a "running" progress bar
    that no cancel or refresh can ever clear.
    """
    if _state and _state["status"] == "running":
        _state.update(status="cancelled", phase="cancelled", finished_at=time.time())


async def shutdown() -> None:
    global _task
    if _cancel is not None:
        _cancel.set()
    if _task is not None:
        _task.cancel()
        try:
            await _task
        except (asyncio.CancelledError, Exception):
            pass
        _mark_cancelled()
    _task = None
    drop_session()


# --- Targets: the VMs the operator promotes into monitoring ---

def target_name_for(kind: str, name: str) -> str:
    """Deterministic label, so promoting the same VM twice updates instead of piling up.

    A hypervisor host is prefixed because a bare `esx01` target would look like any
    other device while polling completely differently.
    """
    return f"ESXi {name}" if kind == "host" else name


def endpoint_key(conn: dict) -> str:
    return f"{conn.get('mode', 'live')}:{conn['host']}:{conn.get('port') or DEFAULT_PORT}"


def vm_exclusion(target: dict) -> tuple[str, str] | None:
    if target.get("type") != "vmware" or target.get("kind") != "vm" or not target.get("moid"):
        return None
    conn = get_connection(redact=False)
    if conn and target["address"] == conn["host"]:
        return endpoint_key(conn), str(target["moid"])
    return None


def monitored_map() -> dict[str, str]:
    """moid -> target name, for every hypervisor target already in the database."""
    out: dict[str, str] = {}
    for target in db.list_targets():
        if target.get("type") == "vmware" and target.get("moid"):
            out[str(target["moid"])] = target["name"]
    return out


def _vm_by_moid(inventory: dict) -> dict[str, dict]:
    return {v["moid"]: v for v in inventory.get("vms", []) if isinstance(v, dict)}


def stored_inventory() -> dict | None:
    row = db.read_json_key(INVENTORY_KEY)
    return row if isinstance(row, dict) and row.get("vms") is not None else None


def _inventory_host_row(moid: str) -> dict:
    """The inventory's own row for this host — {} when it has never been read."""
    for host in (stored_inventory() or {}).get("hosts") or []:
        if isinstance(host, dict) and host.get("moid") == moid:
            return host
    return {}


def _datastore_names() -> dict[str, str]:
    """moid -> the name the operator gave the volume.

    A single-object VM read reports its datastores by id, and on ESXi those ids are a
    UUID or an "ip:/path" string. The inventory is the only place that pairs them with
    names, so without this the VM's own row says "data" and its chart says
    "61f8ffc6-32e5b9a0-7d95-1c98ec15e1c4".
    """
    inv = stored_inventory() or {}
    return {str(ds["moid"]): str(ds.get("name") or "")
            for ds in inv.get("datastores") or [] if isinstance(ds, dict) and ds.get("moid")}


def _vm_target(vm: dict, conn: dict, name: str) -> dict:
    return validate_target({
        "name": name, "type": "vmware", "address": conn["host"], "kind": "vm",
        "moid": vm["moid"], "instance_uuid": vm.get("instance_uuid") or "",
        "hypervisor": vm.get("host") or conn["host"], "vm_name": vm["name"],
    })


def _register_vms(conn: dict, inventory: dict, wanted: list[str], *, auto: bool) -> dict:
    by_moid = _vm_by_moid(inventory)
    existing = {t["name"]: t for t in db.list_targets()}
    tracked = {str(t["moid"]): t["name"] for t in existing.values()
               if t.get("type") == "vmware" and t.get("kind") == "vm" and t.get("moid")
               and t["address"] == conn["host"]}
    endpoint = endpoint_key(conn)
    excluded = db.vmware_exclusions(endpoint) if auto else set()
    candidates, updated, refused = [], [], []
    for moid in dict.fromkeys(wanted):
        if moid in excluded:
            continue
        vm = by_moid.get(moid)
        if vm is None or not moid or not vm.get("name"):
            refused.append(f"{moid} is not in the current inventory — read it again.")
            continue
        if vm.get("template"):
            if not auto:
                refused.append(f"{vm['name']} is a template, so it has no running state to monitor.")
            continue
        if moid in tracked:
            if not auto:
                db.resume_vm(endpoint, moid)
                updated.append(tracked[moid])
            continue
        name = target_name_for("vm", vm["name"])
        if name in existing:
            base = f"{name} ({moid})"
            name, suffix = base, 2
            while name in existing:
                name = f"{base} {suffix}"
                suffix += 1
        target = _vm_target(vm, conn, name)
        candidates.append(target)
        existing[name] = target
    created = db.insert_targets_if_absent(candidates) if candidates else []
    created_names = set(created)
    for target in candidates:
        if target["name"] not in created_names:
            refused.append(f"A target named {target['name']} was just added. Read the inventory again.")
        elif not auto:
            db.resume_vm(endpoint, target["moid"])
    return {"created": created, "updated": updated, "refused": refused, "targets": created + updated}


def store_inventory(inventory: dict, conn: dict, *, enroll: bool = True) -> None:
    with target_changes:
        inventory["source"] = endpoint_key(conn)
        from .capacity import record
        if enroll:
            record(inventory)
        inventory["simulated"] = not enroll
        if enroll:
            _register_vms(conn, inventory, list(_vm_by_moid(inventory)), auto=True)
        inventory["monitored"] = monitored_map()
        db.write_json_key(INVENTORY_KEY, inventory)


def enroll_saved_inventory() -> None:
    with target_changes:
        conn = get_connection(redact=False)
        inventory = stored_inventory()
        if (conn and conn.get("connected_at") and inventory and not inventory.get("simulated")
                and inventory.get("source", endpoint_key(conn)) == endpoint_key(conn)):
            _register_vms(conn, inventory, list(_vm_by_moid(inventory)), auto=True)


def monitor_vms(moids: list[str]) -> dict:
    """Promote virtual machines to real targets so alerts, uptime, history and the
    topology map apply to them exactly as they do to a switch."""
    wanted = [str(m).strip() for m in moids if str(m).strip()]
    with target_changes:
        conn = get_connection(redact=False)
        if not conn:
            raise ValueError("No hypervisor is configured yet.")
        inventory = stored_inventory()
        if (inventory is None or inventory.get("simulated")
                or inventory.get("source", endpoint_key(conn)) != endpoint_key(conn)):
            raise ValueError("Read the hypervisor inventory before monitoring VMs.")
        if not wanted:
            raise ValueError("Pick at least one virtual machine.")
        if len(wanted) > MAX_VMS:
            raise ValueError(f"A batch is capped at {MAX_VMS} virtual machines.")
        return _register_vms(conn, inventory, wanted, auto=False)


def register_hosts(inventory: dict, conn: dict, moids: list[str] | None = None) -> dict:
    """Add ESXi hosts as targets so a host going dark alerts like any device.

    `moids` narrows the work to what the panel just asked for; a connect passes nothing.
    """
    wanted = {str(m).strip() for m in (moids or [])} or None
    created: list[str] = []
    existing: list[str] = []
    refused: list[str] = []
    seen: set[str] = set()
    for host in inventory.get("hosts", []):
        seen.add(str(host["moid"]))
        if wanted is not None and str(host["moid"]) not in wanted:
            continue
        name = target_name_for("host", host["name"])
        current = db.get_target(name)
        if current is not None and (current.get("type") != "vmware"
                                    or str(current.get("moid") or "") != host["moid"]):
            refused.append(f"A target named {name} already covers something else — "
                           "rename it or the host first.")
            continue
        target = validate_target({
            "name": name, "type": "vmware", "address": conn["host"], "kind": "host",
            "moid": host["moid"], "hypervisor": conn["host"], "vm_name": "",
        })
        db.upsert_target(target)
        (existing if current is not None else created).append(name)
    if wanted is not None:
        for moid in sorted(wanted - seen):
            refused.append(f"{moid} is not an ESXi host in the current inventory — read it again.")
    return {"created": created, "existing": existing, "refused": refused,
            "targets": created + existing}


def monitor_hosts(moids: list[str]) -> dict:
    """Monitor the picked hosts, one click per host card."""
    conn = get_connection(redact=False)
    if not conn:
        raise ValueError("No hypervisor is configured yet.")
    inventory = stored_inventory()
    if inventory is None:
        raise ValueError("Read the hypervisor inventory before monitoring hosts.")
    if not [m for m in moids if str(m).strip()]:
        raise ValueError("Pick at least one host.")
    return register_hosts(inventory, conn, moids)


def targets_by_moid(moids: list[str]) -> tuple[list[dict], list[str]]:
    """The hypervisor targets behind these managed objects, and why any has none.

    Only a `vmware` row qualifies: a switch that happens to carry a moid is not this
    virtual machine, and stopping monitoring must never delete it.
    """
    by_moid = {str(t.get("moid")): t for t in db.list_targets()
               if t.get("type") == "vmware" and t.get("moid")}
    rows: list[dict] = []
    refused: list[str] = []
    for moid in dict.fromkeys(str(m).strip() for m in moids if str(m).strip()):
        target = by_moid.get(moid)
        if target is None:
            refused.append(f"{moid} is not monitored — nothing to stop.")
            continue
        rows.append(target)
    if not rows and not refused:
        raise ValueError("Pick at least one virtual machine or host.")
    return rows, refused


def hypervisor_targets() -> list[dict]:
    return [t for t in db.list_targets() if t.get("type") == "vmware"]


# --- Collector entry point ---

def poll_target(target: dict) -> dict:
    """One reading of a VM or host, normalized into the sample fields.

    `latency_ms` is the SOAP round-trip, which is the useful number here: a loaded
    vCenter answers slowly long before anything running on it is actually down.
    """
    kind = target.get("kind") if target.get("kind") in ("vm", "host") else "vm"
    out = {"up": False, "latency_ms": None, "status_code": None, "cpu": None,
           "mem": None, "extra": None}
    conn = get_connection(redact=False)
    if not conn:
        out["extra"] = VMwareError(
            "no-connection", "No hypervisor is configured, so this target cannot be read.",
            "Reconnect the ESXi/vCenter endpoint, or delete the targets it created."
            " — otherwise they stay down for good.").as_dict()
        return out
    if conn.get("mode") == "mock":
        return mock_poll(target, kind)

    endpoint = f"{conn['host']}:{conn.get('port') or DEFAULT_PORT}"
    api_type = str(conn.get("api_type") or "")
    start = time.perf_counter()
    row = None
    try:
        si = session_for(conn)
        row = read_one(si, target["moid"], kind, endpoint, api_type=api_type)
    except VMwareError as exc:
        out["extra"] = exc.as_dict()
        if exc.kind != "gone":
            # A dead or refused session is rebuilt on the next poll; dropping the
            # reference without Logout avoids killing calls other threads are mid-way
            # through with the same session. A VM that left the inventory is not a
            # session problem — logging in again every 15s would burn a vSphere
            # session per deleted object until the endpoint refuses new ones.
            drop_session(logout=False)
    except Exception as exc:
        out["extra"] = classify(exc, endpoint, api_type=api_type).as_dict()
        drop_session(logout=False)
    out["latency_ms"] = round((time.perf_counter() - start) * 1000, 1)
    if row is None:
        return out
    if kind == "host":
        return _host_sample(row, out)
    return _vm_sample(si, row, out, endpoint)


def _host_sample(row: dict, out: dict) -> dict:
    host = host_row(row)
    out["up"] = host["connection_state"] == "connected"
    out["cpu"] = host["cpu_pct"]
    out["mem"] = host["mem_pct"]
    # HOST_POLL_PROPS leaves "vm" out to keep the poll small, and vSphere has no host-level
    # ballooning or swapping counter at all — build_inventory derives all three from the
    # virtual machines. The last inventory read already carries them, so the card borrows
    # those figures instead of presenting a monitored host as empty and pressure-free.
    stored = _inventory_host_row(host["moid"])
    if "vm" not in row:
        host["vm_count"] = stored.get("vm_count")   # unknown, not the false zero host_row gives
    for field in ("ballooned_mb", "swapped_mb"):
        if host[field] is None:
            host[field] = stored.get(field)
    out["extra"] = {
        "kind": "host", "moid": host["moid"], "hypervisor": host["name"],
        "connection_state": host["connection_state"], "maintenance": host["maintenance"],
        "cpu_pct": host["cpu_pct"], "cpu_usage_ghz": host["cpu_usage_ghz"],
        "cpu_cores": host["cpu_cores"], "cpu_mhz": host["cpu_mhz"],
        "cpu_capacity_ghz": host["cpu_capacity_ghz"],
        "mem_pct": host["mem_pct"], "mem_usage_mb": host["mem_usage_mb"],
        "mem_total_mb": host["mem_total_mb"], "ballooned_mb": host["ballooned_mb"],
        "swapped_mb": host["swapped_mb"], "vm_count": host["vm_count"],
        "uptime_seconds": host["uptime_seconds"], "version": host["version"],
        "build": host["build"], "model": host["model"],
    }
    if host["connection_state"] != "connected":
        out["extra"].update(VMwareError(
            "not-responsive",
            f"ESXi reports connection state '{host['connection_state']}'.",
            "Isolated or not-responding means the host stopped answering the "
            "management API — check the console and the management network.").as_dict())
    return out


def _vm_sample(si, row: dict, out: dict, endpoint: str) -> dict:
    host_moid = _text(_attr(row.get("runtime.host"), "_moId")) or _text(row.get("runtime.host"))
    hosts = host_speeds(si, [host_moid], endpoint) if host_moid else {}
    vm = vm_row(row, hosts, _datastore_names())
    return _apply_vm_sample(vm, out)


def _apply_vm_sample(vm: dict, out: dict) -> dict:
    power = vm["power_state"]
    out["up"] = power == "poweredOn"
    out["cpu"] = vm["cpu_pct"]
    out["mem"] = vm["mem_pct"]
    out["extra"] = {
        "kind": "vm", "moid": vm["moid"], "vm_name": vm["name"], "host": vm["host"],
        "host_moid": vm.get("host_moid", ""),
        "power_state": power, "guest_state": vm["guest_state"],
        "tools_status": vm["tools_status"], "tools_running": vm["tools_running"],
        "ip": vm["ips"][0] if vm["ips"] else "", "ips": vm["ips"],
        "guest_hostname": vm["guest_hostname"], "guest_os": vm["guest_os"],
        "cpu_pct": vm["cpu_pct"], "cpu_cores": vm["cpu_cores"],
        "cpu_usage_mhz": vm["cpu_usage_mhz"], "mem_pct": vm["mem_pct"],
        "mem_usage_mb": vm["mem_usage_mb"], "mem_mb": vm["mem_mb"],
        "ballooned_mb": vm["ballooned_mb"], "swapped_mb": vm["swapped_mb"],
        "compressed_mb": vm["compressed_mb"],
        "uptime_seconds": vm["uptime_seconds"], "datastore": vm["datastore"],
    }
    if power != "poweredOn":
        out["extra"].update(VMwareError(
            "powered-off", f"The virtual machine reports power state '{power}'.",
            "A powered-off VM is unreachable by definition; power it on or stop "
            "monitoring it.").as_dict())
    elif vm["tools_running"] not in ("", "guestToolsRunning"):
        out["extra"]["tools_warning"] = (
            f"VMware Tools is {vm['tools_running']}, so the guest CPU and memory "
            "figures may be stale.")
    return out


def poll_vms(targets: list[dict]) -> list[dict]:
    """Read VM properties in one batch and keep each target's sample independent."""
    if not targets:
        return []
    conn = get_connection(redact=False)
    rows: dict = {}
    error = None
    if not conn:
        error = VMwareError("no-connection", "No hypervisor is configured.", "Reconnect the endpoint.")
    elif conn.get("mode") == "mock":
        rows = _vm_by_moid(stored_inventory() or mock_inventory())
    else:
        endpoint = f"{conn['host']}:{conn.get('port') or DEFAULT_PORT}"
        try:
            vim, _, _, _ = _sdk()
            si = session_for(conn)
            raw = _rows_from_content(si.RetrieveContent(), [(vim.VirtualMachine, VM_PROPS)])
            if len(raw) > MAX_VMS:
                raise VMwareError("inventory", f"The inventory exceeds {MAX_VMS} virtual machines.",
                                  "Use a login limited to the inventory you need.")
            host_ids = sorted({moid for row in raw
                               if (moid := _text(_attr(row.get("runtime.host"), "_moId")))})
            if len(host_ids) > MAX_HOSTS:
                raise VMwareError("inventory", f"The inventory exceeds {MAX_HOSTS} ESXi hosts.",
                                  "Use a login limited to the inventory you need.")
            hosts = host_speeds(si, host_ids, endpoint)
            datastores = _datastore_names()
            rows = {row["_moid"]: vm_row(row, hosts, datastores) for row in raw}
        except Exception as exc:
            error = exc if isinstance(exc, VMwareError) else classify(exc, endpoint, api_type=conn.get("api_type", ""))
            if error.kind != "inventory":
                drop_session(logout=False)
    result = []
    for target in targets:
        sample = {"target": target["name"], "up": False, "latency_ms": None,
                  "status_code": None, "cpu": None, "mem": None}
        vm = rows.get(str(target.get("moid")))
        expected = target.get("instance_uuid")
        if conn and conn["host"] != target["address"]:
            problem = VMwareError("endpoint-changed", "This VM belongs to a different hypervisor endpoint.",
                                  "Reconnect its hypervisor or remove this monitoring target.")
        elif error:
            problem = error
        elif vm and not vm["template"] and (not expected or not vm["instance_uuid"] or expected == vm["instance_uuid"]):
            result.append(_apply_vm_sample(vm, sample))
            continue
        else:
            problem = VMwareError("gone", "This VM is missing or its inventory identity changed.",
                                  "Check the hypervisor inventory and monitoring target.")
        sample["extra"] = {"kind": "vm", "moid": target.get("moid"), **problem.as_dict()}
        result.append(sample)
    return result


def mock_poll(target: dict, kind: str) -> dict:
    """Mock reads come from the stored snapshot so a card and a chart agree."""
    inventory = stored_inventory() or mock_inventory()
    base = {"up": True, "latency_ms": round(2.0 + (time.time() % 4), 1),
            "status_code": None, "cpu": None, "mem": None, "extra": None}
    if kind == "host":
        host = (inventory.get("hosts") or [host_row({})])[0]
        base.update(cpu=host.get("cpu_pct"), mem=host.get("mem_pct"))
        base["extra"] = {
            "kind": "host", "mode": "mock", "moid": host.get("moid", ""),
            "hypervisor": host.get("name", ""),
            "connection_state": host.get("connection_state", "connected"),
            "maintenance": host.get("maintenance", False),
            "cpu_pct": host.get("cpu_pct"), "cpu_usage_ghz": host.get("cpu_usage_ghz"),
            "cpu_cores": host.get("cpu_cores"), "cpu_mhz": host.get("cpu_mhz"),
            "cpu_capacity_ghz": host.get("cpu_capacity_ghz"),
            "mem_pct": host.get("mem_pct"), "mem_usage_mb": host.get("mem_usage_mb"),
            "mem_total_mb": host.get("mem_total_mb"), "vm_count": host.get("vm_count"),
            "uptime_seconds": host.get("uptime_seconds"), "version": host.get("version"),
            "build": host.get("build"), "model": host.get("model"),
            "ballooned_mb": host.get("ballooned_mb"), "swapped_mb": host.get("swapped_mb"),
        }
        return base
    vm = _vm_by_moid(inventory).get(str(target.get("moid"))) or {}
    power = vm.get("power_state", "poweredOn")
    base.update(cpu=vm.get("cpu_pct"), mem=vm.get("mem_pct"))
    base["extra"] = {
        "kind": "vm", "mode": "mock", "moid": target.get("moid", ""),
        "vm_name": vm.get("name", ""), "host": vm.get("host", ""),
        "host_moid": vm.get("host_moid", ""),
        "power_state": power, "guest_state": vm.get("guest_state", ""),
        "tools_status": vm.get("tools_status", ""), "tools_running": vm.get("tools_running", ""),
        "ip": (vm.get("ips") or [""])[0], "ips": vm.get("ips", []),
        "guest_hostname": vm.get("guest_hostname", ""), "guest_os": vm.get("guest_os", ""),
        "cpu_pct": vm.get("cpu_pct"), "cpu_cores": vm.get("cpu_cores"),
        "cpu_usage_mhz": vm.get("cpu_usage_mhz"), "mem_pct": vm.get("mem_pct"),
        "mem_usage_mb": vm.get("mem_usage_mb"), "mem_mb": vm.get("mem_mb"),
        "uptime_seconds": vm.get("uptime_seconds"), "datastore": vm.get("datastore", ""),
    }
    if vm.get("template") or power != "poweredOn":
        base["up"] = False
    return base


# --- First connect: the approval dance ---

async def connect(host, port=None, user: str = "", password: str = "", *,
                  approve=None, mock: bool = False,
                  monitor_hosts: bool = False) -> dict:
    """Add or re-check a hypervisor endpoint.

    Returns `{"status": "needs_approval", ...}` without sending a credential when
    the certificate is not yet pinned, else
    `{"status": "connected", "detected": ..., "connection": ..., "inventory": ...}`.
    Raises VMwareError for anything the operator has to fix first.
    """
    resolved_host, typed_port = normalize_host(host)
    use_port = _port(port) if port not in (None, "") else (typed_port or DEFAULT_PORT)
    if mock:
        conn = save_connection({
            "host": resolved_host, "port": use_port, "user": user or "readonly@vsphere.local",
            "password": password or "mock", "pin": clean_pin(approve) or MOCK_PIN,
            "monitor_hosts": monitor_hosts, "mock": True, "connected": time.time()})
        inventory = mock_inventory()
        store_inventory(inventory, conn)
        if monitor_hosts:
            register_hosts(inventory, conn)
        return {"status": "connected", "detected": "ESXi host (simulated)",
                "connection": _redact(conn), "inventory": inventory,
                "about": inventory.get("about") or {}}

    # The handshake runs off the event loop: an unreachable box must not freeze the
    # API for the length of a TCP timeout.
    def flow():
        probe = probe_certificate(resolved_host, use_port)
        stored = get_connection(redact=False)
        same_endpoint = bool(stored and stored.get("host") == resolved_host
                              and int(stored.get("port") or DEFAULT_PORT) == use_port)
        pin = clean_pin(stored.get("pin")) if same_endpoint else ""
        requested = clean_pin(approve)
        rotated = bool(pin and pin != probe["sha256"])
        if rotated:
            # The endpoint regenerated its certificate after the operator approved the
            # old one. Re-approval is the only safe path: discard the stale pin so the
            # new fingerprint is shown for approval, and keep sending no credential
            # until it is echoed back.
            pin = ""
        if requested:
            if requested != probe["sha256"]:
                raise VMwareError(
                    "cert-changed", "The fingerprint approved is not the one this host "
                                    "presented.",
                    f"{resolved_host} presents {probe['display']}. Reload the approval "
                    "prompt and approve that value.")
            pin = requested
        if not pin:
            return {"needs_approval": True, "host": resolved_host, "port": use_port,
                    "fingerprint": probe["display"], "sha256": probe["sha256"],
                    "algorithm": probe["algorithm"], "tls_version": probe["tls_version"],
                    "rotated": rotated, "certificate_pem": probe["pem"]}
        merged = save_connection({"host": resolved_host, "port": use_port, "user": user,
                                  "password": password, "pin": pin,
                                  "monitor_hosts": monitor_hosts})
        si = open_session(merged)
        about = about_of(si)
        inventory = read_inventory(si, f"{resolved_host}:{use_port}")
        merged = save_connection({
            "host": resolved_host, "port": use_port, "user": user, "password": password,
            "pin": pin, "monitor_hosts": monitor_hosts, "api_type": about["api_type"],
            "product": about["name"], "version": about["version"], "build": about["build"],
            "connected": time.time(),
        }, current=merged)
        store_inventory(inventory, merged)
        if monitor_hosts:
            register_hosts(inventory, merged)
        return {"connected": True, "about": about, "inventory": inventory, "connection": merged}

    result = await asyncio.to_thread(flow)
    if result.get("needs_approval"):
        return {"status": "needs_approval",
                **{k: v for k, v in result.items() if k != "needs_approval"}}
    conn = result["connection"]
    return {"status": "connected",
            "detected": "vCenter" if is_vcenter(conn.get("api_type")) else "ESXi host",
            "connection": _redact(conn), "about": result["about"],
            "inventory": result["inventory"]}


# Undo of a disconnect lives server-side, exactly like the target tombstone in
# api.py: the deleted row holds a vSphere password, and a snapshot that travels
# through the browser to an Undo button would put that secret on the wire.
_forgotten: dict | None = None


def disconnect(*, remove_targets: bool = True) -> dict:
    """Forget the endpoint, keeping enough server-side for an exact Undo.

    The hypervisor targets go with it by default: without a login they cannot be
    read, and leaving them behind would keep reporting an outage that is really
    just a missing credential.
    """
    global _forgotten
    snapshot = clear_connection()
    drop_session()
    inventory = db.read_json_key(INVENTORY_KEY)
    removed: list[dict] = []
    histories: dict[str, dict] = {}
    if remove_targets:
        for target in hypervisor_targets():
            histories[target["name"]] = db.clear_target_history(target["name"])
            db.delete_target(target["name"])
            removed.append(target)
    _forgotten = None if snapshot is None else {
        "connection": snapshot, "targets": removed,
        "histories": histories, "inventory": inventory,
    }
    db.drop_json_key(INVENTORY_KEY)
    return {"connection": _redact(snapshot) if snapshot else None,
            "targets": removed, "remove_targets": remove_targets}


def restore() -> dict:
    """Undo a disconnect from the tombstone, including the removed monitoring data."""
    global _forgotten
    tombstone = _forgotten or {}
    count = restore_connection(tombstone.get("connection") or {})
    targets = 0
    if count:
        _forgotten = None
        histories = tombstone.get("histories") or {}
        for row in tombstone.get("targets") or []:
            if isinstance(row, dict) and row.get("name") and db.get_target(row["name"]) is None:
                db.upsert_target(row)
                db.restore_target_history(row["name"], histories.get(row["name"]) or {})
                targets += 1
        inventory = tombstone.get("inventory")
        if inventory is not None and db.read_json_key(INVENTORY_KEY) is None:
            db.write_json_key(INVENTORY_KEY, inventory)
    return {"restored": count, "targets": targets}


def get_inventory() -> dict:
    """Everything the panel needs in one poll: endpoint, last read, live refresh."""
    conn = get_connection()
    inventory = stored_inventory()
    if inventory is not None:
        inventory = {**inventory, "monitored": monitored_map()}
    refresh = _snapshot()
    # A progress block belongs to the endpoint that produced it. After a Forget, or a
    # reconnect to another host, the old read would keep describing a login that no
    # longer exists — leaving a "Read failed" banner the operator cannot clear.
    if refresh is not None and (conn is None or refresh.get("host") != conn.get("host")):
        refresh = None
    return {
        "configured": bool(conn),
        "connected": bool(conn and conn.get("connected_at")),
        "detected": ("vCenter" if conn and is_vcenter(conn.get("api_type"))
                     else "ESXi host" if conn else ""),
        "mode": (conn or {}).get("mode") or "",
        "connection": conn,
        "refresh": refresh,
        "inventory": inventory,
        "monitored": (inventory or {}).get("monitored") or {},
    }
