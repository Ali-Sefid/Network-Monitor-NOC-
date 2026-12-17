"""Subnet discovery — a gentle ICMP ping-sweep that finds live hosts on a range.

Learning notes
--------------
A "ping sweep" walks every address in a subnet and sends one ICMP echo to each.
Hosts that reply are alive. This is the classic first step of network inventory:
you point it at an authorized range (e.g. 192.168.1.0/24) and it reports which IPs
respond, their round-trip latency, and — best effort — their reverse-DNS name.

Design choices that keep it safe and responsive:
  * Bounded concurrency (a semaphore) so we never flood the network or spawn a
    thousand subprocesses at once. Default 24 in flight, 1s timeout per host.
  * A hard cap of MAX_HOSTS addresses; bigger ranges are rejected, not scanned.
  * The sweep runs as a background asyncio task. Blocking work (the ping
    subprocess, reverse DNS) is pushed to threads via asyncio.to_thread, so the
    API stays responsive and the UI can poll live progress.
  * One sweep at a time; it can be cancelled, and results persist in the DB so
    they survive a restart and can be promoted into monitored targets.

Only sweep networks you are authorized to scan.
"""
import asyncio
import ipaddress
import logging
import socket
import time

from . import database as db
from .collector import ping_host

log = logging.getLogger("discovery")

MAX_HOSTS = 1024
DEFAULT_CONCURRENCY = 24
DEFAULT_TIMEOUT = 1

_state: dict | None = None
_task: asyncio.Task | None = None
_cancel: asyncio.Event | None = None


def _range_bounds(cidr: str) -> tuple[int, int] | None:
    """(start, end) as ints for a ``start-end`` spec, or None when it is not a range.

    Accepts a full end address (192.168.200.1-192.168.200.10) or a last-octet
    shorthand (192.168.200.1-10). Raises ValueError for a malformed range so a
    typo never silently becomes a CIDR.
    """
    if "-" not in cidr:
        return None
    left, _, right = cidr.partition("-")
    left, right = left.strip(), right.strip()
    try:
        start = ipaddress.ip_address(left)
    except ValueError as exc:
        raise ValueError(f"Invalid range start '{left}': {exc}") from exc
    if start.version != 4:
        raise ValueError("Only IPv4 ranges are supported for discovery.")
    if "." in right:
        try:
            end = ipaddress.ip_address(right)
        except ValueError as exc:
            raise ValueError(f"Invalid range end '{right}': {exc}") from exc
        if end.version != 4:
            raise ValueError("Only IPv4 ranges are supported for discovery.")
    else:
        if not right.isdigit() or int(right) > 255:
            raise ValueError(
                f"Invalid range end '{right}': use a full IPv4 address or a last octet 0-255."
            )
        end = ipaddress.ip_address((int(start) & 0xFFFFFF00) | int(right))
    a, b = int(start), int(end)
    if a > b:
        raise ValueError(f"Range start {start} is after its end {end}.")
    return a, b


def parse_network(cidr: str) -> list[str]:
    """Validate a CIDR or start-end range and return the host addresses to probe.

    Rejects non-IPv4 and ranges larger than MAX_HOSTS so a typo like /8 can never
    launch a huge sweep. strict=False accepts 192.168.1.5/24 (host bits set).
    A range is inclusive of both endpoints.
    """
    cidr = (cidr or "").strip()
    if not cidr:
        raise ValueError("Enter a CIDR or range, e.g. 192.168.1.0/24 or 192.168.200.1-10")
    bounds = _range_bounds(cidr)
    if bounds is not None:
        a, b = bounds
        count = b - a + 1
        if count > MAX_HOSTS:
            raise ValueError(
                f"Range too large ({count} addresses). Max {MAX_HOSTS} hosts."
            )
        return [str(ipaddress.ip_address(i)) for i in range(a, b + 1)]
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR '{cidr}': {exc}") from exc
    if net.version != 4:
        raise ValueError("Only IPv4 ranges are supported for discovery.")
    if net.num_addresses > MAX_HOSTS:
        raise ValueError(
            f"Range too large ({net.num_addresses} addresses). "
            f"Use a /22 or smaller (max {MAX_HOSTS} hosts)."
        )
    hosts = [str(ip) for ip in net.hosts()]
    return hosts or [str(net.network_address)]


def spec_label(cidr: str) -> str:
    """Canonical display/storage form: a CIDR network, or 'start-end' for a range."""
    cidr = (cidr or "").strip()
    bounds = _range_bounds(cidr)
    if bounds is not None:
        a, b = bounds
        return f"{ipaddress.ip_address(a)}-{ipaddress.ip_address(b)}"
    return str(ipaddress.ip_network(cidr, strict=False))


def spec_is_private(cidr: str) -> bool:
    """Whether every address in the spec sits in private space."""
    cidr = (cidr or "").strip()
    bounds = _range_bounds(cidr)
    if bounds is not None:
        a, b = bounds
        return all(ipaddress.ip_address(i).is_private for i in range(a, b + 1))
    return ipaddress.ip_network(cidr, strict=False).is_private


def parse_neighbor_devices(
    spec: str, *, protocol: str, limit: int, allow_public: bool,
) -> tuple[list[str], str]:
    """Resolve neighbor-query targets without expanding a list into a range."""
    spec = spec.strip()
    if "," in spec:
        addresses = spec.split(",")
        if len(addresses) > limit:
            raise ValueError(f"{protocol} queries cap at {limit} devices per run.")
        try:
            ips = [ipaddress.IPv4Address(address.strip()) for address in addresses]
        except ValueError as exc:
            raise ValueError("Use full IPv4 addresses in a comma-separated device list.") from exc
        hosts = list(dict.fromkeys(str(ip) for ip in ips))
        label = ", ".join(hosts) if len(hosts) <= 3 else f"{len(hosts)} selected devices"
        private = allow_public or all(ip.is_private for ip in ips)
    else:
        hosts = parse_network(spec)
        label = spec_label(spec)
        if len(hosts) > limit:
            raise ValueError(
                f"{label} covers {len(hosts)} devices. {protocol} queries cap at {limit} devices "
                "per run — narrow the range or query it in batches."
            )
        private = allow_public or spec_is_private(spec)
    if not private:
        raise ValueError(
            f"{label} is not a private range. Only query devices you manage — tick "
            "'allow public range' if you are authorized to query it."
        )
    return hosts, label


def spec_contains(cidr: str, ip: str) -> bool:
    """Whether an address falls inside the CIDR or range."""
    cidr = (cidr or "").strip()
    addr = ipaddress.ip_address(ip)
    bounds = _range_bounds(cidr)
    if bounds is not None:
        a, b = bounds
        return a <= int(addr) <= b
    return addr in ipaddress.ip_network(cidr, strict=False)


def ensure_authorized_range(cidr: str, allow_public: bool = False) -> None:
    """Refuse to sweep public address space unless the operator explicitly opts in.

    A typo'd CIDR would otherwise send probes to internet addresses the operator
    has no authority over.
    """
    if allow_public:
        return
    if not spec_is_private(cidr):
        raise ValueError(
            f"{spec_label(cidr)} is not a private range. Discovery is meant for your own LAN — "
            "enable 'allow public range' only if you are authorized to scan it."
        )


def _reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None


def _snapshot() -> dict | None:
    if _state is None:
        return None
    keys = ("id", "cidr", "status", "total", "scanned", "found",
            "started_at", "finished_at", "error", "concurrency", "timeout")
    return {k: _state[k] for k in keys}


async def start_scan(cidr: str, concurrency: int = DEFAULT_CONCURRENCY,
                     timeout: int = DEFAULT_TIMEOUT, allow_public: bool = False) -> dict:
    """Begin a sweep. Must be called from the running event loop (async endpoint)."""
    global _state, _task, _cancel
    if _state and _state["status"] == "running":
        raise RuntimeError("A sweep is already running — cancel it first.")
    hosts = parse_network(cidr)
    ensure_authorized_range(cidr, allow_public)
    concurrency = max(1, min(int(concurrency), 128))
    timeout = max(1, min(int(timeout), 5))
    network = spec_label(cidr)
    scan_id = db.create_scan(network, len(hosts), concurrency, timeout)
    _cancel = asyncio.Event()
    _state = {
        "id": scan_id, "cidr": network, "status": "running", "total": len(hosts),
        "scanned": 0, "found": 0, "started_at": time.time(), "finished_at": None,
        "error": None, "concurrency": concurrency, "timeout": timeout,
    }
    _task = asyncio.create_task(_run(hosts, concurrency, timeout))
    return _snapshot()


async def _run(hosts: list[str], concurrency: int, timeout: int) -> None:
    global _state
    sem = asyncio.Semaphore(concurrency)
    # Bind the id up front: reading _state["id"] per probe would let a straggler
    # from this sweep write hosts into a later sweep.
    scan_id = _state["id"]
    # The archive keeps its own copy: the live results table is overwritten by
    # the next sweep, but history must still show what this one saw.
    seen: list[dict] = []

    async def probe(ip: str) -> None:
        if _cancel.is_set():
            return
        async with sem:
            if _cancel.is_set():
                return
            up, latency = await asyncio.to_thread(ping_host, ip, timeout)
            _state["scanned"] += 1
            if up:
                hostname = await asyncio.to_thread(_reverse_dns, ip)
                # One commit per live address, so this write belongs off the event loop
                # like the ping and the DNS lookup do: waiting on it (or on a lock held
                # by a concurrent clear) would freeze every API request and the collector.
                await asyncio.to_thread(db.upsert_discovered_host, ip, hostname, latency, scan_id)
                seen.append({"ip": ip, "hostname": hostname, "latency_ms": latency})
                _state["found"] += 1

    try:
        # return_exceptions keeps every probe awaited: without it the first
        # failure abandons the rest as orphans that mutate the next sweep.
        results = await asyncio.gather(*(probe(ip) for ip in hosts), return_exceptions=True)
        failures = [r for r in results if isinstance(r, BaseException)]
        if _cancel.is_set():
            _state["status"] = "cancelled"
        elif failures:
            _state["status"] = "error"
            _state["error"] = f"{len(failures)} probe(s) failed: {failures[0]}"
            log.error("Discovery sweep had %d failing probes", len(failures), exc_info=failures[0])
        else:
            _state["status"] = "done"
    except asyncio.CancelledError:
        _state["status"] = "cancelled"
        raise
    except Exception as exc:  # surface unexpected failures to the UI
        _state["status"] = "error"
        _state["error"] = f"{type(exc).__name__}: {exc}"
        log.exception("Discovery sweep failed")
    finally:
        _state["finished_at"] = time.time()
        seen.sort(key=lambda h: tuple(int(o) for o in h["ip"].split(".")))
        db.finish_scan(scan_id, _state["status"], _state["scanned"], _state["found"],
                       hosts=seen, error=_state["error"])


def cancel() -> dict | None:
    if _state and _state["status"] == "running" and _cancel is not None:
        _cancel.set()
    return _snapshot()


def status() -> dict:
    """Live progress (in memory) + persisted discovered hosts, flagged if monitored."""
    from . import cdp  # lazy import: cdp imports database only, but keep parity with nmap
    from . import lldp  # lazy import: same contract as cdp
    from . import nmap_scan  # lazy import: nmap_scan imports parse_network from here
    scan = _snapshot() or db.latest_scan()
    hosts = db.list_discovered_hosts()
    monitored = {t["address"] for t in db.list_targets()}
    for h in hosts:
        h["monitored"] = h["ip"] in monitored
    return {"scan": scan, "hosts": hosts, "deep_scan": nmap_scan.status(),
            "nmap_available": nmap_scan.nmap_available(),
            "cdp": cdp.status(), "cdp_neighbors": db.list_cdp_neighbors(),
            "lldp": lldp.status(), "lldp_neighbors": db.list_lldp_neighbors()}


def clear_hosts() -> list[dict]:
    return db.clear_discovered_hosts()


def restore_hosts(hosts: list[dict]) -> int:
    return db.restore_discovered_hosts(hosts)


def history(limit: int = 50) -> dict:
    return {"scans": db.list_scans(limit), "total": db.count_scans()}


def scan_detail(scan_id: int) -> dict | None:
    return db.get_scan(scan_id)


def compare_sweeps(earlier: dict, later: dict) -> dict:
    for run in (earlier, later):
        if run["status"] != "done" or run["scanned"] != run["total"] or len(run["hosts"]) != run["found"]:
            raise ValueError("Choose two complete sweeps with archived host results.")
    if (earlier["started_at"], earlier["id"]) >= (later["started_at"], later["id"]):
        raise ValueError("Choose an earlier sweep and a later sweep.")
    if parse_network(earlier["cidr"]) != parse_network(later["cidr"]):
        raise ValueError("Compare sweeps that probed the same addresses.")
    before = {host["ip"] for host in earlier["hosts"]}
    after = {host["ip"] for host in later["hosts"]}
    return {
        "new": [host for host in later["hosts"] if host["ip"] not in before],
        "seen_again": [host for host in later["hosts"] if host["ip"] in before],
        "not_seen": [host for host in earlier["hosts"] if host["ip"] not in after],
    }


def delete_scan(scan_id: int) -> dict | None:
    """Remove one archived sweep. The live sweep is not archived yet."""
    if _state and _state["status"] == "running" and _state["id"] == scan_id:
        raise RuntimeError("That sweep is still running — cancel it before deleting it.")
    return db.delete_scan(scan_id)


def clear_history() -> list[dict]:
    return db.clear_scans()


def restore_history(scans: list[dict]) -> int:
    return db.restore_scans(scans)


def delete_host(ip: str) -> dict | None:
    return db.delete_discovered_host(ip)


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
