"""Bandwidth from SNMP interface counters.

Learning notes
--------------
ifInOctets / ifOutOctets are *counters*: totals since the device booted, not
rates. To get bandwidth you sample twice and divide the change in bytes by the
change in time, then multiply by 8 to turn bytes into bits:

    rate_bps = (counter_now - counter_prev) * 8 / (ts_now - ts_prev)

Two real-world wrinkles this module handles:

  * **Counter wrap.** 32-bit counters (the classic ifInOctets) roll over at 2**32.
    A negative delta usually means one wrap, so we add 2**32 back. (64-bit
    ifHCInOctets exist for fast links; the same math works, they just rarely wrap.)
  * **Counter reset.** A reboot zeroes the totals. We detect a reboot via a
    *decreasing* sysUpTime and skip that sample pair entirely. A manual
    `clear counters` without a reboot is indistinguishable from a wrap on 32-bit
    counters — a known limitation; real NMS use 64-bit ifHC counters + uptime.

Rates are computed on read from the stored raw samples — nothing new is persisted,
so the graph always reflects whatever history is currently retained.
"""

COUNTER32_MAX = 2 ** 32


def _rate_bps(prev: int, cur: int, dt: float) -> float | None:
    """Bits/sec between two counter readings, or None if the pair is unusable."""
    if dt <= 0:
        return None
    delta = cur - prev
    if delta < 0:
        delta += COUNTER32_MAX  # assume a single 32-bit wrap
    if delta < 0:
        return None  # drop larger than one full counter space: not a single wrap
    return delta * 8.0 / dt


def _interfaces(sample: dict) -> dict[int, dict]:
    extra = sample.get("extra")
    if not isinstance(extra, dict):
        return {}
    out = {}
    for iface in extra.get("interfaces", []):
        if isinstance(iface, dict) and "index" in iface:
            out[int(iface["index"])] = iface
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
                    in_bps = _rate_bps(int(p.get("in_octets", 0)), int(c.get("in_octets", 0)), dt)
                    out_bps = _rate_bps(int(p.get("out_octets", 0)), int(c.get("out_octets", 0)), dt)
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