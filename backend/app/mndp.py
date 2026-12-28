"""Discover IPv4 MikroTik neighbors with one local MNDP broadcast."""

import ipaddress
import socket
import struct
import sys
import time

import psutil

from .config import settings


PORT = 5678
WAIT_SECONDS = 8
MAX_NEIGHBORS = 1024
MAX_PACKET = 4096
REQUEST = b"\0" * 4
_PKTINFO = getattr(socket, "IP_PKTINFO", 8) if sys.platform.startswith("linux") else None
_TEXT_FIELDS = {5: "identity", 7: "version", 8: "platform", 12: "board", 16: "interface"}
_LOCAL_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")))


def interfaces() -> list[dict[str, str]]:
    if not settings.mndp_enabled:
        return []
    stats = psutil.net_if_stats()
    result = []
    for name, addresses in psutil.net_if_addrs().items():
        status = stats.get(name)
        if not status or not status.isup:
            continue
        for entry in addresses:
            if entry.family != socket.AF_INET or not entry.netmask or entry.ptp:
                continue
            try:
                local = ipaddress.IPv4Interface(f"{entry.address}/{entry.netmask}")
            except ValueError:
                continue
            if local.network.prefixlen > 30 or not any(local.network.subnet_of(net) for net in _LOCAL_NETWORKS):
                continue
            result.append({"name": name, "address": str(local.ip), "subnet": str(local.network)})
    return sorted(result, key=lambda row: (row["name"], row["address"]))


def parse_announcement(packet: bytes, source: str, network: ipaddress.IPv4Network) -> dict | None:
    if not 14 <= len(packet) <= MAX_PACKET:
        return None
    fields = {field: "" for field in _TEXT_FIELDS.values()}
    mac = None
    addresses = set()
    offset = 4
    while offset < len(packet):
        if len(packet) - offset < 4:
            return None
        kind, length = struct.unpack_from("!HH", packet, offset)
        offset += 4
        if offset + length > len(packet):
            return None
        value = packet[offset:offset + length]
        offset += length
        if kind == 1 and length == 6 and any(value) and not value[0] & 1:
            mac = value.hex(":").upper()
        elif kind in _TEXT_FIELDS:
            text = value[:128].decode("utf-8", errors="replace")
            fields[_TEXT_FIELDS[kind]] = "".join(char for char in text if char.isprintable()).strip()
        elif kind == 17 and length == 4:
            addresses.add(ipaddress.IPv4Address(value))
    if not mac:
        return None
    sender = ipaddress.IPv4Address(source)
    if sender != ipaddress.IPv4Address("0.0.0.0"):
        addresses.add(sender)
    addresses = sorted(ip for ip in addresses if ip in network and ip not in (
        network.network_address, network.broadcast_address,
    ))
    primary = sender if sender in addresses else next(iter(addresses), None)
    return {**fields, "mac": mac, "ip": str(primary) if primary else None}


def _broadcast(sock: socket.socket, local: dict[str, str], index: int, broadcast: str) -> None:
    if _PKTINFO is not None:
        info = struct.pack("=I4s4s", index, socket.inet_aton(local["address"]), b"\0" * 4)
        sock.sendmsg([REQUEST], [(socket.IPPROTO_IP, _PKTINFO, info)], 0, (broadcast, PORT))
        return
    # Verify the route on systems without Linux's per-packet interface selection.
    # UDP connect chooses a local address without sending a packet.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
        route.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        route.connect((broadcast, PORT))
        if route.getsockname()[0] != local["address"]:
            raise RuntimeError("The selected interface does not own the route to this broadcast address.")
    sock.sendto(REQUEST, (broadcast, PORT))


def collect(local: dict[str, str]) -> list[dict]:
    network = ipaddress.IPv4Network(local["subnet"])
    index = socket.if_nametoindex(local["name"]) if _PKTINFO is not None else 0
    found: dict[str, dict] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if _PKTINFO is not None:
            sock.setsockopt(socket.IPPROTO_IP, _PKTINFO, 1)
        sock.bind(("0.0.0.0", PORT))
        _broadcast(sock, local, index, str(network.broadcast_address))
        deadline = time.monotonic() + WAIT_SECONDS
        while len(found) < MAX_NEIGHBORS and (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                if _PKTINFO is not None:
                    packet, metadata, flags, (source, port) = sock.recvmsg(MAX_PACKET, socket.CMSG_SPACE(12))
                    if flags & socket.MSG_TRUNC or not any(
                        level == socket.IPPROTO_IP and kind == _PKTINFO
                        and len(data) >= 12 and struct.unpack_from("=I", data)[0] == index
                        for level, kind, data in metadata
                    ):
                        continue
                else:
                    packet, (source, port) = sock.recvfrom(MAX_PACKET + 1)
            except TimeoutError:
                break
            if port != PORT or source == local["address"]:
                continue
            if ipaddress.IPv4Address(source) not in network and not (index and source == "0.0.0.0"):
                continue
            row = parse_announcement(packet, source, network)
            if row:
                previous = found.get(row["mac"], {})
                found[row["mac"]] = {key: value or previous.get(key) or value for key, value in row.items()}
    return list(found.values())
