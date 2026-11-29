#!/usr/bin/env python3
import argparse
import asyncio
import ipaddress
import re
from typing import Optional

import httpx

from common.async_utils import gather_limited
from common.cli import add_timeout_args, add_verbose_arg
from common.constants import (
    DEFAULT_SCAN_CONCURRENCY,
    DEFAULT_SCAN_CONNECT_TIMEOUT,
    DEFAULT_SCAN_TIMEOUT,
    DEFAULT_SUBNET,
    DEVICE_HEADERS,
    SHELLY_DISCOVERY_PATH,
)
from common.csvio import write_csv_rows, write_stdout_csv
from common.output import format_device_label, print_status, vlog
from common.rpc import build_timeout
from common.targets import parse_shelly_discovery_payload
from common.types import DiscoveredDeviceRow


def _looks_like_cidr_or_ip_attempt(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9A-Fa-f:.]+(?:/\d+)?", value.strip()))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        usage="%(prog)s [-h] [--timeout TIMEOUT] [--connect-timeout CONNECT_TIMEOUT] [--read-timeout READ_TIMEOUT] [-v] [subnet] [output_csv]",
        description=(
            f"Discover Shelly devices by probing {SHELLY_DISCOVERY_PATH} across an IPv4/IPv6 subnet "
            "and write inventory CSV to a file or stdout."
        ),
    )
    p.add_argument(
        "arg1",
        nargs="?",
        metavar="subnet_or_output_csv",
        help=f"Subnet in CIDR notation (default: {DEFAULT_SUBNET}) or output CSV path",
    )
    p.add_argument(
        "arg2",
        nargs="?",
        metavar="output_csv",
        help="Output CSV file when subnet is specified (writes to stdout if omitted)",
    )
    add_timeout_args(
        p,
        default_timeout=DEFAULT_SCAN_TIMEOUT,
        default_connect_timeout=DEFAULT_SCAN_CONNECT_TIMEOUT,
        include_split_timeouts=True,
    )
    add_verbose_arg(p)

    args = p.parse_args(argv)

    if args.arg1 is None:
        p.error("specify an output CSV file, a subnet, or both: [subnet] [output_csv]")

    if args.arg2 is not None:
        try:
            args.network = ipaddress.ip_network(args.arg1, strict=False)
        except ValueError as e:
            p.error(f"invalid subnet {args.arg1!r}: {e}")
        args.output_csv = args.arg2
    else:
        try:
            args.network = ipaddress.ip_network(args.arg1, strict=False)
            args.output_csv = None
        except ValueError as e:
            if _looks_like_cidr_or_ip_attempt(args.arg1):
                p.error(f"invalid subnet {args.arg1!r}: {e}")
            args.network = ipaddress.ip_network(DEFAULT_SUBNET, strict=False)
            args.output_csv = args.arg1

    return args


async def probe(
    client: httpx.AsyncClient,
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    verbose: bool = False,
) -> Optional[DiscoveredDeviceRow]:
    url = f"http://{ip}{SHELLY_DISCOVERY_PATH}"
    try:
        r = await client.get(url)
        if r.status_code != 200:
            return None
        payload = r.json()
    except (httpx.HTTPError, ValueError):
        return None

    row = parse_shelly_discovery_payload(str(ip), payload)
    if row is not None:
        vlog(
            verbose,
            f"Discovered {format_device_label(row['ip'], row['name'])}: "
            f"{row['generation']} {row['model_or_type'] or 'unknown'} "
            f"(fw={row['version'] or 'unknown'}, auth_enabled={row['auth_enabled']})",
        )
    return row


async def main() -> None:
    args = parse_args()
    net = args.network
    hosts = list(net.hosts()) if net.num_addresses > 1 else [net.network_address]

    vlog(
        args.verbose,
        f"Scanning {len(hosts)} host(s) in {net} "
        f"(timeout={args.timeout}s, connect_timeout={args.connect_timeout}s, concurrency={DEFAULT_SCAN_CONCURRENCY})...",
    )

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    async with httpx.AsyncClient(timeout=timeout) as client:
        rows = [
            r
            for r in await gather_limited(
                hosts,
                lambda ip: probe(client, ip, verbose=args.verbose),
                limit=DEFAULT_SCAN_CONCURRENCY,
            )
            if r
        ]

    rows = sorted(rows, key=lambda r: ipaddress.ip_address(r["ip"]))

    if args.output_csv:
        write_csv_rows(args.output_csv, rows, fieldnames=DEVICE_HEADERS)
    else:
        write_stdout_csv(rows, fieldnames=DEVICE_HEADERS)

    auth_disabled = sum(1 for r in rows if r["auth_enabled"] is False)
    dest = f"; wrote {args.output_csv}" if args.output_csv else ""
    print_status(
        f"Discovered {len(rows)} Shelly device(s) on {net} ({auth_disabled} with auth disabled){dest}"
    )


if __name__ == "__main__":
    asyncio.run(main())
