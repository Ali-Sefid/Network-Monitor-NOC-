"""Report monitoring observations from an explicitly configured location."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import time
import tomllib

import httpx

from . import database as db
from .collector import collect_target
from .location import target_source, failure_reason
from .config import settings


def _report_url(server: str) -> httpx.URL:
    url = httpx.URL(server)
    if (not url.host or url.userinfo or url.query or url.fragment
            or url.scheme not in {"http", "https"}
            or (url.scheme == "http" and url.host not in {"127.0.0.1", "localhost", "::1"})):
        raise ValueError("Use an HTTPS server URL, or loopback HTTP for a local test.")
    return url.copy_with(path=url.path.rstrip("/") + "/api/probe-observations")


def _sample(pair: tuple[str, dict]) -> dict:
    remote_name, target = pair
    try:
        sample = collect_target(target)
    except Exception:
        # A local configuration or collector failure does not prove the device is down.
        print(f"Could not collect {remote_name!r} at this location.")
        return {}
    return {"target": remote_name, "up": bool(sample["up"]),
            "source_ip": target_source(target), "reason": failure_reason(sample, target["type"]),
            "latency_ms": sample.get("latency_ms"), "observed_at": time.time()}


def report(client: httpx.Client, url: httpx.URL, location: str, mapping: dict[str, str]) -> int:
    pairs = []
    for remote_name, local_name in mapping.items():
        target = db.get_target(local_name)
        if target is None:
            print(f"Local target {local_name!r} is missing.")
            continue
        if not target.get("paused"):
            pairs.append((remote_name, target))
    with ThreadPoolExecutor(max_workers=8) as pool:
        observations = [row for row in pool.map(_sample, pairs) if row]
    if not observations:
        return 0
    response = client.post(url, json={"location": location, "observations": observations})
    response.raise_for_status()
    return response.json()["saved"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="TOML file with server, location, and [targets] mapping")
    parser.add_argument("--once", action="store_true", help="Exit after one reporting cycle")
    parser.add_argument("--interval", type=int, choices=range(15, 121), metavar="15-120", default=30)
    args = parser.parse_args()
    try:
        with args.config.open("rb") as handle:
            config = tomllib.load(handle)
        url = _report_url(config["server"])
        location, mapping = config["location"], config["targets"]
        if (not isinstance(location, str) or not 1 <= len(location.strip()) <= 64
                or not isinstance(mapping, dict) or not 1 <= len(mapping) <= 64
                or not all(1 <= len(key) <= 512 and isinstance(value, str) and value.strip()
                           for key, value in mapping.items())):
            raise ValueError("Use a location name and map 1–64 central target names to local target names.")
        token = os.environ.get("AURORA_PROBE_TOKEN", "")
        if len(token) < 32:
            raise ValueError("Set AURORA_PROBE_TOKEN to the token for this reporting location.")
        if not Path(settings.db_path).is_file():
            raise ValueError("Configure the local monitoring database before starting the probe.")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))

    with httpx.Client(headers={"Authorization": f"Bearer {token}"}, follow_redirects=False,
                      timeout=10.0, trust_env=False) as client:
        try:
            while True:
                started = time.monotonic()
                try:
                    saved = report(client, url, location.strip(), mapping)
                    print(f"Saved {saved}/{len(mapping)} observations for {location.strip()}.", flush=True)
                except (httpx.HTTPError, ValueError, KeyError):
                    print("Could not submit observations. Check the server URL, TLS, token, and clock.", flush=True)
                    if args.once:
                        raise SystemExit(1) from None
                if args.once:
                    raise SystemExit(0 if saved == len(mapping) else 1)
                time.sleep(max(0, args.interval - (time.monotonic() - started)))
        except KeyboardInterrupt:
            return


if __name__ == "__main__":
    main()
