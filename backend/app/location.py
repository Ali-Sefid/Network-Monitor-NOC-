"""Non-secret location metadata for comparing observations."""
import socket
from urllib.parse import urlsplit


def source_address(address: str, port: int) -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((address, port))
            return sock.getsockname()[0]
    except (OSError, ValueError):
        return None


def target_source(target: dict) -> str | None:
    if target.get("type") == "host" or target.get("transport") == "mock":
        return None
    address = target["address"]
    if "://" in address:
        address = urlsplit(address).hostname
    return source_address(address, int(target.get("port") or 161)) if address else None


def failure_reason(sample: dict, kind: str) -> str | None:
    if sample["up"]:
        return None
    category = (sample.get("extra") or {}).get("error_kind")
    if category in {"auth", "permission", "timeout", "no-response", "tls-pin", "config"}:
        return category
    return f"HTTP {sample['status_code']}" if sample.get("status_code") else f"{kind} check failed"
