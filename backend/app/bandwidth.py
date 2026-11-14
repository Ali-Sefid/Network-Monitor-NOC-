"""Bandwidth from SNMP interface counters.

Learning notes
--------------
ifInOctets / ifOutOctets are *counters*: totals since the device booted, not
rates. To get bandwidth you sample twice and divide the change in bytes by the
change in time, then multiply by 8 to turn bytes into bits:

    rate_bps = (counter_now - counter_prev) * 8 / (ts_now - ts_prev)

Two real-world wrinkles this module handles:

  * **Counter wrap.** 32-bit counters (the classic ifInOctets) roll over at 2**32,
    so a negative delta usually means one wrap and we add 2**32 back. A counter
    that has already exceeded 2**32 must be 64-bit (ifHCInOctets), which cannot
    realistically wrap — there a decrease is a reset and the pair is dropped
    rather than turned into a fabricated ~34 Gbps spike.
  * **Counter reset.** A reboot zeroes the totals. We detect a reboot via a
    *decreasing* sysUpTime and skip that sample pair entirely. A manual
    `clear counters` without a reboot is indistinguishable from a wrap while both
    readings are still below 2**32 — a known limitation; real NMS use 64-bit ifHC
    counters + uptime.

Rates are computed on read from the stored raw samples — nothing new is persisted,
so the graph always reflects whatever history is currently retained.
"""

COUNTER32_MAX = 2 ** 32


def _counter(value: object) -> int | None:
    """Octet counters come from device JSON: null or garbage must not raise."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _rate_bps(prev: int | None, cur: int | None, dt: float) -> float | None:
    """Bits/sec between two counter readings, or None if the pair is unusable."""
    if prev is None or cur is None or dt <= 0:
        return None
    delta = cur - prev
    if delta < 0:
        if max(prev, cur) >= COUNTER32_MAX:
            return None  # 64-bit counter went backwards: a reset, not a wrap
        delta += COUNTER32_MAX  # both readings fit in 32 bits: assume one wrap
    return delta * 8.0 / dt


def _interfaces(sample: dict) -> dict[int, dict]:
    extra = sample.get("extra")
    if not isinstance(extra, dict):
        return {}
    ifaces = extra.get("interfaces")
    if not isinstance(ifaces, list):
        return {}
    out = {}
    for iface in ifaces:
        if not isinstance(iface, dict):
            continue
        idx = _counter(iface.get("index"))
        if idx is not None:
            out[idx] = iface
    return out


def _uptime(sample: dict) -> float | None:
    extra = sample.get("extra")
    if isinstance(extra, dict):
        up = extra.get("uptime_seconds")
        if isinstance(up, (int, float)):
            return float(up)
    return None


def interface_rates(samples: list[dict]) -> list[dict]:
    """Turn time-ordered SNMP samples into per-interface in/out bps series.

    `samples` must be sorted by ts ascending with `extra` already decoded to a
    dict. Each returned interface carries the points where a valid rate could be
    computed (a point needs two consecutive readings of the same interface).
    """
    series: dict[int, dict] = {}
    prev = None
    for cur in samples:
        if prev is not None:
            dt = cur["ts"] - prev["ts"]
            prev_up, cur_up = _uptime(prev), _uptime(cur)
            rebooted = prev_up is not None and cur_up is not None and cur_up < prev_up
            if not rebooted and dt > 0:
                prev_ifaces, cur_ifaces = _interfaces(prev), _interfaces(cur)
                for idx, c in cur_ifaces.items():
                    p = prev_ifaces.get(idx)
                    if p is None:
                        continue
                    in_bps = _rate_bps(_counter(p.get("in_octets")), _counter(c.get("in_octets")), dt)
                    out_bps = _rate_bps(_counter(p.get("out_octets")), _counter(c.get("out_octets")), dt)
                    if in_bps is None and out_bps is None:
                        continue
                    entry = series.setdefault(idx, {
                        "index": idx, "name": c.get("name", f"if{idx}"),
                        "oper_status": c.get("oper_status", "unknown"), "points": [],
                    })
                    entry["name"] = c.get("name", entry["name"])
                    entry["oper_status"] = c.get("oper_status", entry["oper_status"])
                    entry["points"].append({
                        "ts": cur["ts"],
                        "in_bps": round(in_bps, 1) if in_bps is not None else None,
                        "out_bps": round(out_bps, 1) if out_bps is not None else None,
                    })
        prev = cur
    return [series[i] for i in sorted(series)]


def bandwidth_report(target: str, minutes: int, samples: list[dict]) -> dict:
    return {"target": target, "minutes": minutes, "interfaces": interface_rates(samples)}