"""Host discovery helpers (ping sweep light)."""
from __future__ import annotations

import concurrent.futures
import ipaddress
import subprocess
from datetime import datetime
from typing import Callable, Optional

from core.validation import ValidationError, validate_cidr


def host_discovery(
    cidr: str,
    progress: Optional[Callable] = None,
    max_hosts: int = 256,
) -> dict:
    try:
        net = ipaddress.ip_network(validate_cidr(cidr), strict=False)
    except ValidationError as e:
        return {"error": e.code, "message": e.message, "alive": []}

    hosts = list(net.hosts())
    if len(hosts) > max_hosts:
        hosts = hosts[:max_hosts]

    alive = []
    total = len(hosts) or 1

    def ping_one(ip) -> Optional[str]:
        try:
            r = subprocess.run(
                ["ping", "-c", "1", "-W", "1", str(ip)],
                capture_output=True,
                timeout=3,
            )
            return str(ip) if r.returncode == 0 else None
        except Exception:
            return None

    if progress:
        progress(5, f"Ping sweep {cidr}…")

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        futs = [pool.submit(ping_one, ip) for ip in hosts]
        for i, fut in enumerate(concurrent.futures.as_completed(futs)):
            res = fut.result()
            if res:
                alive.append(res)
            if progress and i % 20 == 0:
                progress(5 + int(90 * i / total), f"{len(alive)} up / {i}/{total}")

    alive.sort(key=lambda x: tuple(int(p) for p in x.split(".")))
    if progress:
        progress(100, f"{len(alive)} hôtes up")
    return {
        "cidr": str(net),
        "started": datetime.now().isoformat(timespec="seconds"),
        "scanned": len(hosts),
        "alive": alive,
        "count": len(alive),
    }
