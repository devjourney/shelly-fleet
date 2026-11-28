#!/usr/bin/env python3
import asyncio
import ipaddress
import sys
from typing import Optional

import httpx

from common.async_utils import gather_limited
from common.constants import (
    DEFAULT_SCAN_CONCURRENCY,
    DEFAULT_SCAN_CONNECT_TIMEOUT,
    DEFAULT_SCAN_TIMEOUT,
    DEFAULT_SUBNET,
    DEVICE_HEADERS,
    SHELLY_DISCOVERY_PATH,
)
from common.csvio import write_csv_rows
from common.rpc import build_timeout
from common.types import DiscoveredDeviceRow


def parse_args(argv):
    # Backward-compatible argument parsing:
    #   scan-subnet.py <csv_file>
    #   scan-subnet.py <subnet> <csv_file>
    if len(argv) < 2:
        print("Usage: scan-subnet.py [subnet] <output.csv>", file=sys.stderr)
        sys.exit(2)

    if len(argv) == 2:
        subnet = DEFAULT_SUBNET
        csv_file = argv[1]
    else:
        subnet = argv[1]
        csv_file = argv[2]

    return ipaddress.ip_network(subnet), csv_file


async def probe(client, ip) -> Optional[DiscoveredDeviceRow]:
    try:
        r = await client.get(f"http://{ip}{SHELLY_DISCOVERY_PATH}")
        if r.status_code != 200:
            return None
        d = r.json()
    except (httpx.HTTPError, ValueError):
        return None

    if "gen" in d:
        return {
            "ip": str(ip),
            "generation": f"Gen{d['gen']}",
            "model_or_type": d.get("model"),
            "app": d.get("app"),
            "id_or_mac": d.get("id"),
            "version": d.get("ver"),
            "auth_enabled": d.get("auth_en"),
            "name": d.get("name"),
        }

    if "type" in d and "mac" in d:
        return {
            "ip": str(ip),
            "generation": "Gen1",
            "model_or_type": d.get("type"),
            "app": None,
            "id_or_mac": d.get("mac"),
            "version": d.get("fw"),
            "auth_enabled": d.get("auth"),
            "name": None,
        }

    return None


async def main():
    net, csv_file = parse_args(sys.argv)

    timeout = build_timeout(DEFAULT_SCAN_TIMEOUT, connect=DEFAULT_SCAN_CONNECT_TIMEOUT)
    async with httpx.AsyncClient(timeout=timeout) as c:
        rows = [
            r
            for r in await gather_limited(
                net.hosts(),
                lambda ip: probe(c, ip),
                limit=DEFAULT_SCAN_CONCURRENCY,
            )
            if r
        ]

    rows = sorted(rows, key=lambda r: ipaddress.ip_address(r["ip"]))

    write_csv_rows(csv_file, rows, fieldnames=DEVICE_HEADERS)

    print(f"Wrote {len(rows)} Shelly devices to {csv_file}", file=sys.stderr)
    print(
        f"{sum(1 for r in rows if r['auth_enabled'] is False)} with auth DISABLED",
        file=sys.stderr,
    )


asyncio.run(main())
