"""Summarize discovery evidence for the current network and saved ranges."""
import json

from . import database as db
from . import ranges
from .discovery import parse_network, spec_label


def report(spec: str) -> list[dict]:
    addresses = set(parse_network(spec))
    scope = spec_label(spec)
    scopes = {scope: {"label": "Selected range", "addresses": addresses}}
    for saved in ranges.get_ranges():
        if saved["cidr"] not in scopes:
            scopes[saved["cidr"]] = {"label": saved["label"], "addresses": set(parse_network(saved["cidr"]))}
    monitored_range = set().union(*(row["addresses"] for row in scopes.values()))

    with db.get_conn() as conn:
        conn.execute("BEGIN")
        known_hosts = {row["ip"] for row in conn.execute("SELECT ip FROM discovered_hosts WHERE scan_id IS NOT NULL")}
        neighbor_ips = {row[0] for row in conn.execute(
            "SELECT neighbor_ip FROM cdp_neighbors WHERE is_mock=0 AND neighbor_ip IS NOT NULL "
            "UNION SELECT neighbor_ip FROM lldp_neighbors WHERE is_mock=0 AND neighbor_ip IS NOT NULL"
        )}
        leases = {lease["ip"] for row in conn.execute("SELECT leases FROM census_snapshots") for lease in json.loads(row[0])}
        checked = {}
        for sweep in conn.execute("SELECT cidr,MAX(finished_at) AS finished FROM scans "
                                  "WHERE status='done' AND scanned=total AND finished_at IS NOT NULL GROUP BY cidr"):
            try:
                swept = monitored_range.intersection(parse_network(sweep["cidr"]))
            except ValueError:
                continue
            for ip in swept:
                checked[ip] = max(checked.get(ip, 0), sweep["finished"])
    evidence = known_hosts | neighbor_ips | leases
    return [
        {"range": key, "label": row["label"], "total": len(ips),
         "swept": len(ips.intersection(checked)), "last_sweep": max((checked[ip] for ip in ips if ip in checked), default=None),
         "sweep_seen": len(ips & known_hosts), "dhcp_seen": len(ips & leases),
         "neighbor_seen": len(ips & neighbor_ips), "observed": len(ips & evidence)}
        for key, row in scopes.items() if (ips := row["addresses"])
    ]
