"""Cisco CDP neighbor discovery — read the device's CDP cache over SNMP.

Learning notes
--------------
CDP (Cisco Discovery Protocol) is a *Layer-2* protocol: a Cisco device multicasts
a small "here I am" frame (dest MAC 01:00:0C:CC:CC:CC) out every interface every
~60s, describing itself to directly-connected neighbors. Because it is L2, there
is no IP port to scan — you cannot ping-sweep or nmap for CDP.

Two ways to read it:
  * Capture the frames on a local interface (raw sockets + same L2 segment).
  * Ask the device over SNMP: it keeps a cache of what it has heard in the
    CISCO-CDP-MIB ``cdpCacheTable`` (1.3.6.1.4.1.9.9.23.1.2.1). This is how real
    NMS tools build CDP/LLDP maps, and it is read-only — we only GET, never SET.

Each cdpCacheEntry is indexed by (local ifIndex, neighbor deviceIndex) and tells
us: the neighbor's name, its port, its management IP, its platform/IOS version,
and a capabilities bitmask (router / switch / phone / ...). Joining the local
ifIndex against ifDescr gives the human-readable local port (GigabitEthernet0/1).

Safety by design:
  * Read-only SNMP (community string, GET/walk only). Never writes to the device.
  * Opt-in and authorization-gated in the UI; you point it at devices you manage.
    A single IP, a CIDR or a start-end range is accepted, capped at MAX_DEVICES
    and refused for public space unless the operator explicitly opts in.
  * Mock-first: a simulated neighbor table lets the UI be demonstrated with no
    hardware, exactly like the SNMP and nmap features.
"""
import asyncio
import logging
import socket
import time

from . import database as db
from .config import settings
from .discovery import parse_network, spec_is_private, spec_label

log = logging.getLogger("cdp")

# A neighbor query walks ~8 SNMP columns per device, so the device budget is much
# smaller than a ping sweep's: 64 devices is already several minutes of walking.
MAX_DEVICES = 64
CONCURRENCY = 4
# Mock mode answers instantly; pace it so progress and Cancel behave like a real run.
MOCK_DELAY = 0.4

# --- CISCO-CDP-MIB cdpCacheTable columns (index = ifIndex.deviceIndex) ---
OID_CDP_CACHE = "1.3.6.1.4.1.9.9.23.1.2.1.1"
OID_CDP_IF_INDEX = OID_CDP_CACHE + ".1"
OID_CDP_DEV_INDEX = OID_CDP_CACHE + ".2"
OID_CDP_ADDR_TYPE = OID_CDP_CACHE + ".3"
OID_CDP_ADDR = OID_CDP_CACHE + ".4"
OID_CDP_VERSION = OID_CDP_CACHE + ".5"
OID_CDP_DEVICE_ID = OID_CDP_CACHE + ".6"
OID_CDP_DEVICE_PORT = OID_CDP_CACHE + ".7"
OID_CDP_PLATFORM = OID_CDP_CACHE + ".8"
OID_CDP_CAPABILITIES = OID_CDP_CACHE + ".9"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"

# CDP capabilities bitmask (CISCO-CDP-MIB cdpCacheCapabilities).
CAP_BITS = [
    (0, "Router"), (1, "Bridge"), (2, "SR Bridge"), (3, "Switch"), (4, "Host"),
    (5, "IGMP"), (6, "Repeater"), (7, "Phone"), (8, "Remote"), (9, "CVTA"),
    (10, "Mac Relay"),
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


def decode_cdp_address(raw, addr_type=None) -> str | None:
    """Turn a cdpCacheAddress octet string into a printable IP.

    addressType 1 = IPv4 (4 bytes), 2 = IPv6 (16 bytes). Falls back to returning
    the value as-is when it is already a dotted string.
    """
    b = _as_bytes(raw)
    if b is None:
        return _text(raw) or None
    t = int(addr_type) if addr_type is not None else 1
    try:
        if t == 2 and len(b) == 16:
            return socket.inet_ntop(socket.AF_INET6, b)
        if len(b) == 4:
            return socket.inet_ntoa(b)
        if len(b) == 16:
            return socket.inet_ntop(socket.AF_INET6, b)
    except (OSError, ValueError):
        return None
    return None


def decode_capabilities(raw) -> list[str]:
    """Decode the cdpCacheCapabilities bitmask into friendly labels."""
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


def parse_cdp_walk(walks: dict, if_descr: dict) -> list[dict]:
    """Join per-column SNMP walks into neighbor rows. Pure function.

    `walks` maps each cdpCache column OID -> {full_oid: value}; `if_descr` maps
    ifDescr OID -> interface name. The OID suffix after the column is
    "ifIndex.deviceIndex", which is how rows are correlated across columns.
    """
    out: list[dict] = []
    for oid, dev in walks.get(OID_CDP_DEVICE_ID, {}).items():
        suffix = oid[len(OID_CDP_DEVICE_ID) + 1:]
        parts = suffix.split(".")
        if len(parts) != 2:
            continue
        try:
            if_index = int(parts[0])
        except ValueError:
            continue
        neighbor = _text(dev)
        if not neighbor:
            continue

        def col(c):
            return walks.get(c, {}).get(f"{c}.{suffix}")

        local_port = _text(if_descr.get(f"{OID_IF_DESCR}.{if_index}")) or f"if{if_index}"
        out.append({
            "local_port": local_port,
            "neighbor_device": neighbor,
            "neighbor_port": _text(col(OID_CDP_DEVICE_PORT)),
            "neighbor_ip": decode_cdp_address(col(OID_CDP_ADDR), col(OID_CDP_ADDR_TYPE)),
            "platform": _text(col(OID_CDP_PLATFORM)),
            "version": _text(col(OID_CDP_VERSION)),
            "capabilities": decode_capabilities(col(OID_CDP_CAPABILITIES)),
        })
    out.sort(key=lambda n: (n["local_port"], n["neighbor_device"]))
    return out


# A plausible core-switch neighbor table for the mock demo (deterministic).
_MOCK_NEIGHBORS = [
    {"local_port": "GigabitEthernet0/1", "neighbor_device": "Edge-RTR-01",
     "neighbor_port": "GigabitEthernet0/0", "neighbor_ip": "10.0.0.1",
     "platform": "Cisco ISR4451", "version": "IOS-XE 17.3.4", "capabilities": ["Router"]},
    {"local_port": "GigabitEthernet0/2", "neighbor_device": "Access-SW-02",
     "neighbor_port": "GigabitEthernet1/0/24", "neighbor_ip": "10.0.0.2",
     "platform": "Cisco C9300", "version": "IOS-XE 17.6.3", "capabilities": ["Switch"]},
    {"local_port": "GigabitEthernet0/3", "neighbor_device": "Access-SW-03",
     "neighbor_port": "GigabitEthernet1/0/24", "neighbor_ip": "10.0.0.3",
     "platform": "Cisco C9200", "version": "IOS-XE 17.6.3", "capabilities": ["Switch"]},
    {"local_port": "GigabitEthernet0/4", "neighbor_device": "IP-Phone-01",
     "neighbor_port": "Port 1", "neighbor_ip": "10.0.0.50",
     "platform": "Cisco IP Phone 8845", "version": "12.7.1", "capabilities": ["Phone", "Host"]},
    {"local_port": "GigabitEthernet0/5", "neighbor_device": "AP-01",
     "neighbor_port": "GigabitEthernet0", "neighbor_ip": "10.0.0.60",
     "platform": "Cisco Aironet 2802", "version": "8.10.185", "capabilities": ["Host"]},
]


def mock_neighbors(device: str) -> list[dict]:
    """Simulated CDP cache for demo/testing without hardware. Pure + stable."""
    return [dict(n) for n in _MOCK_NEIGHBORS]


class PysnmpCDPClient:
    """Read a real device's cdpCacheTable over SNMPv2c (read-only walk)."""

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
            for c in (OID_CDP_DEVICE_ID, OID_CDP_DEVICE_PORT, OID_CDP_ADDR,
                      OID_CDP_ADDR_TYPE, OID_CDP_PLATFORM, OID_CDP_VERSION,
                      OID_CDP_CAPABILITIES):
                if self._should_cancel():
                    break
                walks[c] = await walk(c)
            if_descr = {} if self._should_cancel() else await walk(OID_IF_DESCR)
        finally:
            engine.close_dispatcher()
        return parse_cdp_walk(walks, if_descr)


def _snapshot() -> dict | None:
    if _state is None:
        return None
    keys = ("id", "device", "status", "found", "total", "scanned",
            "started_at", "finished_at", "error", "mode", "port")
    return {k: _state[k] for k in keys}


async def start_cdp_scan(device: str, *, community: str | None = None,
                         port: int | None = None, mock: bool = False,
                         timeout: int = DEFAULT_TIMEOUT,
                         allow_public: bool = False) -> dict:
    """Query the CDP cache of one device, a CIDR or a start-end range.

    Must be called from the running event loop.
    """
    global _state, _task, _cancel
    if _state and _state["status"] == "running":
        raise RuntimeError("A CDP query is already running — cancel it first.")
    spec = (device or "").strip()
    hosts = parse_network(spec)
    label = spec_label(spec)
    if len(hosts) > MAX_DEVICES:
        raise ValueError(
            f"{label} covers {len(hosts)} devices. CDP queries cap at {MAX_DEVICES} devices "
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
                    client = PysnmpCDPClient(ip, community, port, timeout, _cancel.is_set)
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
            db.replace_cdp_neighbors(ip, rows)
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
        log.exception("CDP query failed")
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