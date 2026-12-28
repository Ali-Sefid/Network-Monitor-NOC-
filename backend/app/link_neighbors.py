"""Passively read CDP and LLDP advertisements visible on one LAN interface."""

import ipaddress
import shutil
import struct
import subprocess


WAIT_SECONDS = 65
PACKET_LIMIT = 1024
_CDP_DEST = bytes.fromhex("01000ccccccc")
_LLDP_DESTS = tuple(bytes.fromhex(value) for value in ("0180c2000000", "0180c2000003", "0180c200000e"))
_FILTER = " or ".join(f"ether dst {mac.hex(':')}" for mac in (_CDP_DEST, *_LLDP_DESTS))
_CDP_SNAP = bytes.fromhex("aaaa0300000c2000")


def _text(data: bytes) -> str:
    return "".join(char for char in data[:128].decode("utf-8", errors="replace") if char.isprintable()).strip()


def _address(data: bytes) -> str | None:
    if len(data) not in (4, 16):
        return None
    address = ipaddress.ip_address(data)
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        return None
    return str(address)


def _pick_address(addresses: list[str]) -> str | None:
    return next((address for address in addresses if ":" not in address), None) or next(iter(addresses), None)


def _cdp_addresses(payload: bytes) -> list[str]:
    if len(payload) < 4:
        return []
    count = int.from_bytes(payload[:4], "big")
    offset = 4
    addresses = []
    for _ in range(min(count, 64)):
        if offset + 2 > len(payload):
            break
        protocol_type, protocol_size = payload[offset:offset + 2]
        offset += 2
        if offset + protocol_size + 2 > len(payload):
            break
        protocol = payload[offset:offset + protocol_size]
        offset += protocol_size
        size = int.from_bytes(payload[offset:offset + 2], "big")
        offset += 2
        if offset + size > len(payload):
            break
        if ((protocol_type, protocol, size) == (1, b"\xcc", 4)
                or (protocol_type, protocol, size) == (2, bytes.fromhex("aaaa0300000086dd"), 16)):
            address = _address(payload[offset:offset + size])
            if address:
                addresses.append(address)
        offset += size
    return addresses


def _cdp(data: bytes, row: dict) -> dict | None:
    if len(data) < 4 or data[0] not in (1, 2) or not data[1]:
        return None
    offset = 4
    addresses: dict[int, list[str]] = {}
    text_fields = {1: "identity", 3: "interface", 5: "version", 6: "platform"}
    while offset < len(data):
        if offset + 4 > len(data):
            return None
        kind, size = struct.unpack_from("!HH", data, offset)
        if size < 4 or offset + size > len(data):
            return None
        value = data[offset + 4:offset + size]
        if kind in text_fields:
            row[text_fields[kind]] = _text(value)
        if kind in (2, 22):
            addresses[kind] = _cdp_addresses(value)
        offset += size
    if not row["identity"]:
        return None
    row["ip"] = _pick_address(addresses.get(22, [])) or _pick_address(addresses.get(2, []))
    return row


def _lldp(data: bytes, row: dict) -> dict | None:
    offset = 0
    mandatory = 1
    addresses = []
    while offset + 2 <= len(data):
        header = int.from_bytes(data[offset:offset + 2], "big")
        kind, size = header >> 9, header & 511
        offset += 2
        if offset + size > len(data):
            return None
        value = data[offset:offset + size]
        offset += size
        if mandatory <= 3:
            if kind != mandatory or size < 2:
                return None
            mandatory += 1
        if kind == 0:
            if size or mandatory <= 3:
                return None
            row["ip"] = _pick_address(addresses)
            return row
        if kind == 1 and value[:1] == b"\x04" and size == 7 and any(value[1:]) and not value[1] & 1:
            row["mac"] = value[1:].hex(":").upper()
        elif kind == 2 and value[:1] in (b"\x01", b"\x02", b"\x05", b"\x07"):
            row["interface"] = _text(value[1:])
        elif kind == 3 and (size != 2 or not any(value)):
            return None
        elif kind == 5:
            row["identity"] = _text(value)
        elif kind == 6:
            row["platform"] = _text(value)
        elif kind == 8 and size >= 2 and ((value[0], value[1]) in ((5, 1), (17, 2))) and size > value[0]:
            address = _address(value[2:1 + value[0]])
            if address:
                addresses.append(address)
    return None


def parse_frame(frame: bytes, own_macs: set[str]) -> dict | None:
    if len(frame) < 14:
        return None
    destination, source = frame[:6], frame[6:12]
    mac = source.hex(":").upper()
    if not any(source) or source[0] & 1 or mac in own_macs:
        return None
    field = int.from_bytes(frame[12:14], "big")
    offset = 14
    for _ in range(2):
        if field not in (0x8100, 0x88A8):
            break
        if len(frame) < offset + 4:
            return None
        field = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4
    row = {"mac": mac, "ip": None, "identity": "", "interface": "", "platform": "", "board": "", "version": ""}
    if destination in _LLDP_DESTS and field == 0x88CC:
        return _lldp(frame[offset:], {**row, "protocols": ["LLDP"]})
    if destination == _CDP_DEST and len(_CDP_SNAP) <= field <= 1500 and len(frame) >= offset + field:
        payload = frame[offset:offset + field]
        if payload.startswith(_CDP_SNAP):
            return _cdp(payload[len(_CDP_SNAP):], {**row, "protocols": ["CDP"]})
    return None


def _pcap_frames(data: bytes):
    magic = data[:4]
    if len(data) < 24 or magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                                       b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        raise ValueError("Invalid packet capture header.")
    endian = "<" if magic[0] in (0xD4, 0x4D) else ">"
    if struct.unpack_from(endian + "I", data, 20)[0] & 0xFFFF != 1:
        raise ValueError("The capture does not contain Ethernet frames.")
    offset = 24
    while offset + 16 <= len(data):
        size = struct.unpack_from(endian + "I", data, offset + 8)[0]
        offset += 16
        if size > 2048 or offset + size > len(data):
            break
        yield data[offset:offset + size]
        offset += size


def available() -> bool:
    return shutil.which("tcpdump") is not None


def listen(interface: str, own_macs: set[str]) -> tuple[list[dict], str | None]:
    binary = shutil.which("tcpdump")
    if not binary:
        return [], "CDP and LLDP listening needs tcpdump on the Aurora server."
    try:
        with subprocess.Popen(
            [binary, "-i", interface, "-y", "EN10MB", "-p", "-nn", "-U", "-s", "2048",
             "-c", str(PACKET_LIMIT), "-w", "-", _FILTER],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as process:
            try:
                data, _ = process.communicate(timeout=WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    data, _ = process.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    data, _ = process.communicate()
            if not data:
                return [], "Could not listen for CDP or LLDP. Check capture permissions and the selected interface."
    except OSError:
        return [], "Could not start the CDP and LLDP listener on the Aurora server."
    try:
        frames = list(_pcap_frames(data))
        rows = [row for frame in frames if (row := parse_frame(frame, own_macs))]
    except ValueError:
        return [], "The selected interface did not provide an Ethernet capture for CDP and LLDP."
    limit = "The CDP and LLDP packet limit was reached before the listen window ended." if len(frames) >= PACKET_LIMIT else None
    return rows, limit
