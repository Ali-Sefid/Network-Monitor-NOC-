"""LLDP neighbor discovery — read the device's LLDP remote table over SNMP.

Learning notes
--------------
LLDP (Link Layer Discovery Protocol, IEEE 802.1AB) is the *vendor-neutral*
counterpart to Cisco's proprietary CDP. Like CDP it is a *Layer-2* protocol:
each device multicasts a small "here I am" frame (dest MAC 01:80:C2:00:00:0E)
out every interface every ~30s, and neighbors keep what they hear in a remote
table. Because it is L2 there is no IP port to scan — you read the cache over
SNMP, exactly like CDP, but from the standard **LLDP-MIB** (1.0.8802.1.1.2)
instead of a Cisco enterprise MIB. That is why LLDP works across vendors
(Cisco, Juniper, Arista, HP, Linux `lldpd`, ...).

Three tables matter:
  * ``lldpRemTable``      (1.0.8802.1.1.2.1.4.1) — one row per heard neighbor,
    indexed by (timeMark, localPortNum, remIndex): chassis id, port id/desc,
    system name/desc, and a capabilities bitmask.
  * ``lldpLocPortTable``  (1.0.8802.1.1.2.1.3.7) — maps localPortNum to a
    human-readable local port description. (CDP indexes by ifIndex directly;
    LLDP has its own local-port table, so we join through it instead.)
  * ``lldpRemManAddrTable`` (1.0.8802.1.1.2.1.4.2) — the neighbor's management
    address. The address octets live in the OID *index*, so we correlate by the
    first three index components and decode the returned value.

Safety by design (same contract as CDP):
  * Read-only SNMP (GET/walk only). Never writes to the device.
  * Opt-in and authorization-gated in the UI; a single IP, a CIDR or a start-end
    range is accepted, capped at MAX_DEVICES and refused for public space unless
    the operator explicitly opts in.
  * Mock-first: a simulated multi-vendor neighbor table for hardware-free demos.
"""
import asyncio
import logging
import socket
import time

from . import database as db
from .config import settings
from .discovery import parse_network, spec_is_private, spec_label

log = logging.getLogger("lldp")

# ~10 SNMP columns per device, so the device budget stays well below a sweep's.
MAX_DEVICES = 64
CONCURRENCY = 4
# Mock mode answers instantly; pace it so progress and Cancel behave like a real run.
MOCK_DELAY = 0.4

# --- LLDP-MIB lldpRemTable columns (index = timeMark.localPortNum.remIndex) ---
OID_LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"
OID_REM_CHASSIS_SUBTYPE = OID_LLDP_REM + ".4"
OID_REM_CHASSIS_ID = OID_LLDP_REM + ".5"
OID_REM_PORT_SUBTYPE = OID_LLDP_REM + ".6"
OID_REM_PORT_ID = OID_LLDP_REM + ".7"
OID_REM_PORT_DESC = OID_LLDP_REM + ".8"
OID_REM_SYS_NAME = OID_LLDP_REM + ".9"
OID_REM_SYS_DESC = OID_LLDP_REM + ".10"
OID_REM_CAP_ENABLED = OID_LLDP_REM + ".12"
# lldpLocPortTable.lldpLocPortDesc (index = localPortNum)
OID_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
# lldpRemManAddrTable.lldpRemManAddr (index = timeMark.localPortNum.remIndex.subtype.len.addr)
OID_REM_MAN_ADDR = "1.0.8802.1.1.2.1.4.2.1.2"

# LLDP system capabilities bitmask (LLDP-MIB LldpSystemCapabilitiesMap).
CAP_BITS = [
    (0, "Other"), (1, "Repeater"), (2, "Bridge"), (3, "WLAN AP"), (4, "Router"),
    (5, "Telephone"), (6, "DOCSIS"), (7, "Station"), (8, "CVLAN"), (9, "SVLAN"),
    (10, "TPMR"),
]

DEFAULT_TIMEOUT = 30

_state: dict | None = None
_task: asyncio.Task | None = None
_cancel: asyncio.Event | None = None


def _as_bytes(raw) -> bytes | None:
    """Coerce an SNMP OctetString / bytes / hex string into raw bytes."""
    if raw is None:
        return None
    if hasattr(raw, "asOctets"):
        try:
            return bytes(raw.asOctets())
        except Exception:
            return None
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        hexs = s[2:] if s.lower().startswith("0x") else s
        hexs = hexs.replace(":", "").replace(" ", "").replace("-", "")
        try:
            return bytes.fromhex(hexs)
        except ValueError:
            return None
    return None


def _text(raw) -> str:
    return "" if raw is None else str(raw).strip()


def decode_lldp_id(raw, subtype=None, kind: str = "chassis") -> str:
    """Decode a chassis/port id octet string using its subtype.

    Chassis subtypes: macAddress=4, networkAddress=5, interfaceName=6.
    Port subtypes:    macAddress=3, networkAddress=4, interfaceName=5.
    Falls back to printable text, then a MAC, then hex.
    """
    b = _as_bytes(raw)
    if b is None:
        return _text(raw)
    st = int(subtype) if subtype is not None else None
    mac_st = 4 if kind == "chassis" else 3
    net_st = 5 if kind == "chassis" else 4
    if st == net_st and len(b) >= 2:
        fam, addr = b[0], b[1:]
        try:
            if fam == 1 and len(addr) == 4:
                return socket.inet_ntoa(addr)
            if fam == 2 and len(addr) == 16:
                return socket.inet_ntop(socket.AF_INET6, addr)
        except (OSError, ValueError):
            return ""
        return ""
    try:
        t = b.decode("utf-8")
        if t.strip() and t.isprintable():
            return t.strip()
    except UnicodeDecodeError:
        pass
    if st == mac_st or len(b) == 6:
        return ":".join(f"{x:02x}" for x in b)
    return b.hex()


def decode_management_address(raw) -> str | None:
    """Decode a lldpRemManAddr value (raw IPv4/IPv6 octets) into a printable IP."""
    b = _as_bytes(raw)
    if b is None:
        return _text(raw) or None
    try:
        if len(b) == 4:
            return socket.inet_ntoa(b)
        if len(b) == 16:
            return socket.inet_ntop(socket.AF_INET6, b)
    except (OSError, ValueError):
        return None
    return None


def decode_capabilities(raw) -> list[str]:
    """Decode the lldpRemSysCapEnabled bitmask into friendly labels."""
    b = _as_bytes(raw)
    if b is not None:
        mask = int.from_bytes(b, "big")
    elif isinstance(raw, int):
        mask = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        mask = int(raw.strip())
    else:
        return []
    return [label for bit, label in CAP_BITS if mask & (1 << bit)]


def _man_addr_map(man_walk: dict) -> dict:
    """Correlate management addresses to (localPortNum, remIndex).

    The address octets are part of the OID index, so the suffix after the column
    is timeMark.localPortNum.remIndex.subtype.len.<octets>; the first three
    components identify the neighbor row.
    """
    out: dict = {}
    for oid, val in man_walk.items():
        parts = oid[len(OID_REM_MAN_ADDR) + 1:].split(".")
        if len(parts) < 3:
            continue
        try:
            key = (int(parts[1]), int(parts[2]))
        except ValueError:
            continue
        ip = decode_management_address(val)
        if ip and key not in out:
            out[key] = ip
    return out


def _neighbor_rows(walks: dict, man_walk: dict) -> list[str]:
    """Every `timeMark.localPortNum.remIndex` seen in any lldpRemTable column.

    Keying the join on lldpRemSysName alone lost the neighbors that answer without a
    system name — some APs, phones and older firmware — so they never appeared on the
    map even though the rest of their row did.
    """
    keys: dict[str, None] = {}
    columns = dict(walks)
    columns[OID_REM_MAN_ADDR] = man_walk
    for column, entries in columns.items():
        for oid in entries:
            parts = oid[len(column) + 1:].split(".")
            # the management-address index continues past the row with subtype, length
            # and the address octets; the first three parts still name the neighbor row
            if len(parts) < 3 or not parts[1].isdigit() or not parts[2].isdigit():
                continue
            keys.setdefault(".".join(parts[:3]))
    return list(keys)


def parse_lldp_walk(walks: dict, loc_port_desc: dict, man_walk: dict) -> list[dict]:
    """Join per-column SNMP walks into neighbor rows. Pure function."""
    man = _man_addr_map(man_walk)
    out: list[dict] = []
    for suffix in _neighbor_rows(walks, man_walk):
        parts = suffix.split(".")
        local_num, rem_index = int(parts[1]), int(parts[2])

        def col(c):
            return walks.get(c, {}).get(f"{c}.{suffix}")

        chassis = decode_lldp_id(col(OID_REM_CHASSIS_ID), col(OID_REM_CHASSIS_SUBTYPE), "chassis")
        neighbor = _text(col(OID_REM_SYS_NAME)) or chassis
        if not neighbor:
            # no name and no chassis id: the management address is all there is to label it
            neighbor = man.get((local_num, rem_index))
        if not neighbor:
            continue
        local_port = _text(loc_port_desc.get(f"{OID_LOC_PORT_DESC}.{local_num}")) or f"Port {local_num}"
        neighbor_port = _text(col(OID_REM_PORT_DESC)) or decode_lldp_id(
            col(OID_REM_PORT_ID), col(OID_REM_PORT_SUBTYPE), "port")
        out.append({
            "local_port": local_port,
            "neighbor_device": neighbor,
            "neighbor_port": neighbor_port,
            "neighbor_ip": man.get((local_num, rem_index)),
            "chassis_id": chassis,
            "sys_desc": _text(col(OID_REM_SYS_DESC)),
            "capabilities": decode_capabilities(col(OID_REM_CAP_ENABLED)),
        })
    out.sort(key=lambda n: (n["local_port"], n["neighbor_device"]))
    return out


# A plausible multi-vendor neighbor table for the mock demo (deterministic).
_MOCK_NEIGHBORS = [
    {"local_port": "GigabitEthernet0/1", "neighbor_device": "core-sw-01",
     "neighbor_port": "GigabitEthernet1/0/48", "neighbor_ip": "10.0.0.2",
     "chassis_id": "00:1a:2b:3c:4d:01", "sys_desc": "Arista DCS-7050SX",
     "capabilities": ["Bridge"]},
    {"local_port": "GigabitEthernet0/2", "neighbor_device": "dist-sw-02",
     "neighbor_port": "ge-0/0/1", "neighbor_ip": "10.0.0.3",
     "chassis_id": "00:1a:2b:3c:4d:02", "sys_desc": "Juniper EX4300",
     "capabilities": ["Bridge"]},
    {"local_port": "GigabitEthernet0/3", "neighbor_device": "edge-rtr-01",
     "neighbor_port": "GigabitEthernet0/0", "neighbor_ip": "10.0.0.1",
     "chassis_id": "00:1a:2b:3c:4d:03", "sys_desc": "Cisco ISR4451",
     "capabilities": ["Router"]},
    {"local_port": "GigabitEthernet0/4", "neighbor_device": "ap-01",
     "neighbor_port": "eth0", "neighbor_ip": "10.0.0.60",
     "chassis_id": "00:1a:2b:3c:4d:04", "sys_desc": "Ubiquiti UniFi AP",
     "capabilities": ["WLAN AP"]},
    {"local_port": "GigabitEthernet0/5", "neighbor_device": "phone-01",
     "neighbor_port": "Port 1", "neighbor_ip": "10.0.0.50",
     "chassis_id": "00:1a:2b:3c:4d:05", "sys_desc": "Poly VVX 450",
     "capabilities": ["Telephone"]},
    {"local_port": "GigabitEthernet0/6", "neighbor_device": "server-01",
     "neighbor_port": "eth0", "neighbor_ip": "10.0.0.10",
     "chassis_id": "00:1a:2b:3c:4d:06", "sys_desc": "Linux lldpd 1.0.16",
     "capabilities": ["Station"]},
]


def mock_neighbors(device: str) -> list[dict]:
    """Simulated LLDP remote table for demo/testing without hardware."""
    return [dict(n) for n in _MOCK_NEIGHBORS]


class PysnmpLLDPClient:
    """Read a real device's lldpRemTable over SNMPv2c (read-only walk)."""

    def __init__(self, device: str, community: str | None = None,
                 port: int | None = None, timeout: int = DEFAULT_TIMEOUT,
                 should_cancel=None):
        self.device = device
        self.community = community or settings.snmp_community
        self.port = int(port or settings.snmp_port)
        self.timeout = timeout
        self._should_cancel = should_cancel or (lambda: False)

    def neighbors(self) -> list[dict]:
        return asyncio.run(self.neighbors_async())

    async def neighbors_async(self) -> list[dict]:
        from pysnmp.hlapi.v3arch.asyncio import (
            CommunityData, ContextData, ObjectIdentity, ObjectType, SnmpEngine,
            UdpTransportTarget, walk_cmd,
        )

        if self._should_cancel():
            return []
        engine = SnmpEngine()
        transport = await UdpTransportTarget.create(
            (self.device, self.port), timeout=self.timeout, retries=1)
        auth = CommunityData(self.community, mpModel=1)  # SNMPv2c, read-only
        context = ContextData()

        async def walk(oid: str) -> dict:
            res: dict = {}
            async for ei, es, _, var_binds in walk_cmd(
                engine, auth, transport, context, ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False, lookupMib=False,
            ):
                # Checked per response so Cancel lands mid-walk, not after it.
                if self._should_cancel():
                    break
                if ei or es:
                    raise RuntimeError(f"SNMP read failed: {ei or es}")
                for var in var_binds:
                    res[str(var[0])] = var[1]
            return res

        walks = {}
        try:
            for c in (OID_REM_SYS_NAME, OID_REM_SYS_DESC, OID_REM_CHASSIS_ID,
                      OID_REM_CHASSIS_SUBTYPE, OID_REM_PORT_ID, OID_REM_PORT_SUBTYPE,
                      OID_REM_PORT_DESC, OID_REM_CAP_ENABLED):
                if self._should_cancel():
                    break
                walks[c] = await walk(c)
            loc_port_desc = {} if self._should_cancel() else await walk(OID_LOC_PORT_DESC)
            man_walk = {} if self._should_cancel() else await walk(OID_REM_MAN_ADDR)
        finally:
            engine.close_dispatcher()
        return parse_lldp_walk(walks, loc_port_desc, man_walk)


def _snapshot() -> dict | None:
    if _state is None:
        return None
    keys = ("id", "device", "status", "found", "total", "scanned",
            "started_at", "finished_at", "error", "mode", "port")
    return {k: _state[k] for k in keys}


async def start_lldp_scan(device: str, *, community: str | None = None,
                          port: int | None = None, mock: bool = False,
                          timeout: int = DEFAULT_TIMEOUT,
                          allow_public: bool = False) -> dict:
    """Query the LLDP remote table of one device, a CIDR or a start-end range.

    Must be called from the running event loop.
    """
    global _state, _task, _cancel
    if _state and _state["status"] == "running":
        raise RuntimeError("An LLDP query is already running — cancel it first.")
    spec = (device or "").strip()
    hosts = parse_network(spec)
    label = spec_label(spec)
    if len(hosts) > MAX_DEVICES:
        raise ValueError(
            f"{label} covers {len(hosts)} devices. LLDP queries cap at {MAX_DEVICES} devices "
            "per run — narrow the range or query it in batches.")
    if not allow_public and not spec_is_private(spec):
        raise ValueError(
            f"{label} is not a private range. Only query devices you manage — tick "
            "'allow public range' if you are authorized to query it.")
    timeout = max(5, min(int(timeout), 120))
    _cancel = asyncio.Event()
    _state = {
        "id": int(time.time() * 1000), "device": label, "status": "running",
        "found": 0, "total": len(hosts), "scanned": 0,
        "started_at": time.time(), "finished_at": None, "error": None,
        "mode": "mock" if mock else "snmp", "port": int(port or settings.snmp_port),
    }
    _task = asyncio.create_task(_run(hosts, community, port, mock, timeout))
    return _snapshot()


async def _run(hosts: list[str], community: str | None, port: int | None,
               mock: bool, timeout: int) -> None:
    global _state
    sem = asyncio.Semaphore(CONCURRENCY)
    failures: list[str] = []

    async def one(ip: str) -> None:
        async with sem:
            if _cancel.is_set():
                return
            try:
                if mock:
                    await asyncio.sleep(MOCK_DELAY)
                    rows = mock_neighbors(ip)
                else:
                    client = PysnmpLLDPClient(ip, community, port, timeout, _cancel.is_set)
                    rows = await client.neighbors_async()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                failures.append(f"{ip} — {type(exc).__name__}: {exc}")
                return
            if _cancel.is_set():
                return
            # Each device lands as it finishes, so a cancel keeps what was read.
            # Written inline (a few rows, WAL) so the counters cannot drift from
            # the stored rows when a cancel arrives mid-write.
            db.replace_lldp_neighbors(ip, rows)
            _state["found"] += len(rows)
            _state["scanned"] += 1

    try:
        await asyncio.gather(*(one(ip) for ip in hosts))
        if _cancel.is_set():
            _state["status"] = "cancelled"
        elif failures:
            _state["error"] = "; ".join(failures[:3])
            if len(failures) > 3:
                _state["error"] += f" (+{len(failures) - 3} more)"
            _state["status"] = "error" if _state["scanned"] == 0 else "done"
        else:
            _state["status"] = "done"
    except asyncio.CancelledError:
        _state["status"] = "cancelled"
    except Exception as exc:  # surface unexpected failures to the UI
        _state["status"] = "error"
        _state["error"] = f"{type(exc).__name__}: {exc}"
        log.exception("LLDP query failed")
    finally:
        _state["finished_at"] = time.time()


async def cancel() -> dict | None:
    if _state and _state["status"] == "running" and _cancel is not None:
        _cancel.set()
        # A single SNMP request can block for the whole timeout, so abort the task
        # as well — waiting for the walk to notice the flag made Cancel look dead.
        if _task is not None:
            _task.cancel()
            # _run turns the cancellation into a final state; awaiting it here means
            # the caller sees "cancelled" now instead of on the next status poll.
            try:
                await _task
            except asyncio.CancelledError:
                _state["status"] = "cancelled"
                _state["finished_at"] = time.time()
    return _snapshot()


def status() -> dict | None:
    return _snapshot()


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
    _task = None