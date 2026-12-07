"""Collectors: the part that actually measures the network.

Check types, all runnable without special hardware or admin rights:
  * ping  -> ICMP reachability + round-trip latency (via the OS ping command)
  * http  -> HTTP(S) status code + response latency
  * host  -> local machine CPU / memory via psutil
  * snmp  -> device health (name/uptime/CPU/interfaces) via SNMP; mock-first (see snmp.py)
  * service -> TCP port reachability + connect latency (SSH/HTTPS/DB/... any open port)
  * vmware -> an ESXi host or a virtual machine, read over the vSphere API (see vmware.py)
  * ilo -> HPE iLO health and inventory over read-only Redfish (see ilo.py)
"""
import platform
import re
import socket
import subprocess
import time

import httpx
import psutil

from .ilo import poll_target as poll_ilo
from .snmp import poll_snmp
from .vmware import poll_target as poll_vmware

_SYSTEM = platform.system()
# Matches "time=12.3 ms", "time<1ms", "time=12ms" across Windows/Linux/macOS.
_TIME_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)
_WINDOWS_TTL_RE = re.compile(r"\bTTL\s*=\s*\d+\s*$", re.IGNORECASE | re.MULTILINE)


def ping_host(address: str, timeout: int = 2) -> tuple[bool, float | None]:
    """Return (is_up, latency_ms). Uses the system ping so no raw-socket/admin needed."""
    count_flag = "-n" if _SYSTEM == "Windows" else "-c"
    timeout_flag = "-w" if _SYSTEM == "Windows" else "-W"
    timeout_val = str(timeout * 1000) if _SYSTEM in {"Windows", "Darwin"} else str(timeout)
    cmd = ["ping", count_flag, "1", timeout_flag, timeout_val, address]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
    except (subprocess.TimeoutExpired, OSError):
        return False, None
    if proc.returncode != 0:
        return False, None
    match = _TIME_RE.search(proc.stdout)
    # Windows can exit successfully after receiving an ICMP error from an
    # intermediate host. Require echo-reply fields, not the exit code alone.
    # IPv6 replies report a time but no TTL, and localized IPv4 output may
    # use a different word for time while retaining the TTL field.
    if _SYSTEM == "Windows" and not (match or _WINDOWS_TTL_RE.search(proc.stdout)):
        return False, None
    latency = float(match.group(1)) if match else None
    return True, latency


def http_check(address: str, timeout: int = 5) -> tuple[bool, float | None, int | None]:
    """Return (is_up, latency_ms, status_code).

    trust_env=False so a machine's ambient proxy settings don't interfere with
    a direct reachability check (and a malformed proxy env var can't break it).
    """
    start = time.perf_counter()
    try:
        resp = httpx.get(address, timeout=timeout, follow_redirects=True, trust_env=False)
        latency = (time.perf_counter() - start) * 1000
        return resp.status_code < 500, latency, resp.status_code
    except (httpx.HTTPError, httpx.InvalidURL):
        return False, None, None


def tcp_check(address: str, port: int, timeout: int = 3) -> tuple[bool, float | None]:
    """Return (is_up, connect_latency_ms) for a TCP service port.

    A plain TCP connect needs no credentials and no admin rights, so it works for
    any listening service (SSH, HTTPS, Postgres, ...) on authorized hosts.
    """
    start = time.perf_counter()
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True, (time.perf_counter() - start) * 1000
    except OSError:
        return False, None


def host_metrics() -> tuple[float, float]:
    """Return (cpu_percent, memory_percent) for the local machine."""
    cpu = psutil.cpu_percent(interval=0.2)
    mem = psutil.virtual_memory().percent
    return cpu, mem


def collect_target(target: dict) -> dict:
    """Run one check for a target and return a normalized sample dict."""
    kind = target["type"]
    address = target["address"]
    sample = {"target": target["name"], "up": False, "latency_ms": None,
              "status_code": None, "cpu": None, "mem": None, "extra": None}

    if kind == "ping":
        up, latency = ping_host(address)
        sample.update(up=up, latency_ms=latency)
    elif kind == "http":
        up, latency, code = http_check(address)
        sample.update(up=up, latency_ms=latency, status_code=code)
    elif kind == "host":
        cpu, mem = host_metrics()
        sample.update(up=True, cpu=cpu, mem=mem)
    elif kind == "snmp":
        sample.update(poll_snmp(target))
    elif kind == "vmware":
        sample.update(poll_vmware(target))
    elif kind == "ilo":
        sample.update(poll_ilo(target))
    elif kind == "service":
        port = int(target.get("port", 443))
        up, latency = tcp_check(address, port)
        sample.update(up=up, latency_ms=latency, extra={"port": port})
    else:
        raise ValueError(f"Unknown target type: {kind}")
    return sample
