#!/usr/bin/env python3
import argparse
import asyncio
from dataclasses import dataclass, field
import ipaddress
import sys
import time
from typing import Any, Optional

import httpx

from common.async_utils import gather_limited
from common.cli import add_timeout_args, add_verbose_arg
from common.constants import (
    DEFAULT_MDNS_BROWSE_TIME,
    DEFAULT_MDNS_RESOLVE_TIMEOUT,
    DEFAULT_RPC_TIMEOUT,
    DEFAULT_SCAN_CONCURRENCY,
    DEVICE_HEADERS,
    SHELLY_DISCOVERY_PATH,
    SHELLY_MDNS_SERVICE_TYPE,
)
from common.csvio import write_csv_rows, write_stdout_csv
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import build_timeout
from common.targets import parse_shelly_discovery_payload
from common.types import DiscoveredDeviceRow


class MdnsBrowseError(RuntimeError):
    """Raised when mDNS browsing cannot be started (missing dependency, socket errors, etc.)."""


@dataclass
class MdnsHost:
    """A unique IPv4 address advertising one or more _shelly._tcp service instances."""

    ip: str
    port: int | None = None
    instances: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    txt: dict[str, str] = field(default_factory=dict)

    @property
    def label_name(self) -> str:
        # Prefer a friendly instance name (one that isn't the device ID, e.g. 'Kitchen South LEDs')
        for inst in self.instances:
            if " " in inst or not inst.lower().startswith("shelly"):
                return inst
        return self.instances[0] if self.instances else ""


def _positive_float(value: str) -> float:
    try:
        f = float(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"invalid number: {value!r}") from e
    if f <= 0:
        raise argparse.ArgumentTypeError(f"must be > 0 (got {value})")
    return f


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            f"Discover Shelly devices by browsing mDNS for {SHELLY_MDNS_SERVICE_TYPE.rstrip('.')} "
            f"services, probe {SHELLY_DISCOVERY_PATH} on each advertised IPv4 address, and write "
            "inventory CSV to a file or stdout."
        ),
    )
    p.add_argument(
        "output_csv",
        nargs="?",
        default=None,
        help="Output CSV file (writes to stdout if omitted)",
    )
    p.add_argument(
        "--browse-time",
        type=_positive_float,
        default=DEFAULT_MDNS_BROWSE_TIME,
        help=(
            "Seconds (fractions allowed, e.g. 1.5) to browse for mDNS service "
            f"announcements (default: {DEFAULT_MDNS_BROWSE_TIME})"
        ),
    )
    # mDNS-advertised hosts are known to exist, so use RPC-style timeouts rather than the
    # aggressive scan-subnet.py connect timeout (Wi-Fi devices can take >1s to accept TCP).
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    return p.parse_args(argv)


def _decode_txt(properties: dict[Any, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in properties.items():
        key = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
        if v is None:
            val = ""
        elif isinstance(v, bytes):
            val = v.decode("utf-8", "replace")
        else:
            val = str(v)
        out[key] = val
    return out


def _instance_label(service_name: str) -> str:
    suffix = f".{SHELLY_MDNS_SERVICE_TYPE}"
    return service_name[: -len(suffix)] if service_name.endswith(suffix) else service_name


async def browse_shelly_services(
    browse_time: float,
    *,
    resolve_timeout: float = DEFAULT_MDNS_RESOLVE_TIMEOUT,
    verbose: bool = False,
) -> tuple[dict[str, MdnsHost], list[str]]:
    """Browse _shelly._tcp for `browse_time` seconds and resolve each instance to IPv4.

    Returns (hosts_by_ip, unresolved_instance_names).
    """
    try:
        from zeroconf import IPVersion, ServiceStateChange
        from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf
    except ImportError as e:
        raise MdnsBrowseError(
            "the 'zeroconf' package is required for mDNS discovery "
            "(install with: pip install -r requirements.txt)"
        ) from e

    try:
        azc = AsyncZeroconf(ip_version=IPVersion.V4Only)
    except OSError as e:
        raise MdnsBrowseError(f"unable to open mDNS socket: {e}") from e

    hosts: dict[str, MdnsHost] = {}
    unresolved: list[str] = []
    seen: set[str] = set()
    pending: set[asyncio.Task[None]] = set()
    resolve_ms = int(resolve_timeout * 1000)

    async def resolve(service_type: str, name: str) -> None:
        label = _instance_label(name)
        info = AsyncServiceInfo(service_type, name)
        try:
            ok = await info.async_request(azc.zeroconf, resolve_ms)
        except Exception as e:  # zeroconf may raise on malformed/closing state
            vlog(verbose, f"mDNS resolve failed for {label!r}: {type(e).__name__}: {e}")
            unresolved.append(label)
            return
        addrs = [a for a in (info.parsed_addresses(IPVersion.V4Only) if ok else []) if a]
        if not addrs:
            vlog(verbose, f"mDNS instance {label!r} did not resolve to an IPv4 address")
            unresolved.append(label)
            return
        server = (info.server or "").rstrip(".")
        txt = _decode_txt(info.properties or {})
        for ip in addrs:
            host = hosts.setdefault(ip, MdnsHost(ip=ip, port=info.port))
            if label not in host.instances:
                host.instances.append(label)
            if server and server not in host.hostnames:
                host.hostnames.append(server)
            host.txt.update(txt)
        vlog(
            verbose,
            f"mDNS resolved {label!r} -> {', '.join(addrs)} "
            f"(host={server or 'unknown'}, port={info.port}, "
            f"txt={' '.join(f'{k}={v}' for k, v in txt.items()) or 'none'})",
        )

    def on_change(
        zeroconf: Any,
        service_type: str,
        name: str,
        state_change: Any,
    ) -> None:
        if state_change not in (ServiceStateChange.Added, ServiceStateChange.Updated):
            return
        if name in seen:
            return
        seen.add(name)
        task = asyncio.ensure_future(resolve(service_type, name))
        pending.add(task)
        task.add_done_callback(pending.discard)

    browser = None
    try:
        vlog(verbose, f"Browsing mDNS for {SHELLY_MDNS_SERVICE_TYPE} for {browse_time}s...")
        browser = AsyncServiceBrowser(azc.zeroconf, [SHELLY_MDNS_SERVICE_TYPE], handlers=[on_change])
        await asyncio.sleep(browse_time)
        await browser.async_cancel()
        browser = None
        if pending:
            vlog(verbose, f"Browse window ended; waiting for {len(pending)} pending mDNS resolution(s)...")
            await asyncio.gather(*list(pending), return_exceptions=True)
    finally:
        if browser is not None:
            await browser.async_cancel()
        await azc.async_close()

    vlog(
        verbose,
        f"mDNS browse found {len(seen)} service instance(s) on {len(hosts)} unique IPv4 address(es)",
    )
    return hosts, sorted(unresolved)


async def probe(
    client: httpx.AsyncClient,
    host: MdnsHost,
    *,
    verbose: bool = False,
) -> tuple[Optional[DiscoveredDeviceRow], str]:
    connect_host = host.ip if host.port in (None, 80) else f"{host.ip}:{host.port}"
    url = f"http://{connect_host}{SHELLY_DISCOVERY_PATH}"
    try:
        r = await client.get(url)
    except httpx.HTTPError as e:
        msg = str(e).strip()
        return None, f"{SHELLY_DISCOVERY_PATH}: {type(e).__name__}{': ' + msg if msg else ''}"
    if r.status_code != 200:
        return None, f"{SHELLY_DISCOVERY_PATH}: HTTP {r.status_code}"
    try:
        payload = r.json()
    except ValueError:
        return None, f"{SHELLY_DISCOVERY_PATH}: invalid JSON response"

    row = parse_shelly_discovery_payload(host.ip, payload)
    if row is None:
        return None, f"unexpected {SHELLY_DISCOVERY_PATH} payload"

    vlog(
        verbose,
        f"Discovered {format_device_label(row['ip'], row['name'])}: "
        f"{row['generation']} {row['model_or_type'] or 'unknown'} "
        f"(fw={row['version'] or 'unknown'}, auth_enabled={row['auth_enabled']})",
    )
    return row, ""


async def main() -> None:
    args = parse_args()

    start = time.monotonic()
    try:
        hosts, unresolved = await browse_shelly_services(args.browse_time, verbose=args.verbose)
    except MdnsBrowseError as e:
        print_error(str(e))
        sys.exit(1)

    host_list = sorted(hosts.values(), key=lambda h: ipaddress.ip_address(h.ip))
    vlog(
        args.verbose,
        f"Probing {SHELLY_DISCOVERY_PATH} on {len(host_list)} host(s) "
        f"(timeout={args.timeout}s, connect_timeout={args.connect_timeout}s, concurrency={DEFAULT_SCAN_CONCURRENCY})...",
    )

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    async with httpx.AsyncClient(timeout=timeout) as client:
        results = await gather_limited(
            host_list,
            lambda h: probe(client, h, verbose=args.verbose),
            limit=DEFAULT_SCAN_CONCURRENCY,
        )

    rows: list[DiscoveredDeviceRow] = []
    errors: list[tuple[str | None, str | None, str]] = []
    for host, (row, err) in zip(host_list, results):
        if row is not None:
            rows.append(row)
        else:
            errors.append((host.ip, host.label_name, err))
    for name in unresolved:
        errors.append((None, name, "mDNS service instance did not resolve to an IPv4 address"))

    if args.output_csv:
        write_csv_rows(args.output_csv, rows, fieldnames=DEVICE_HEADERS)
    else:
        write_stdout_csv(rows, fieldnames=DEVICE_HEADERS)

    auth_disabled = sum(1 for r in rows if r["auth_enabled"] is False)
    dest = f"; wrote {args.output_csv}" if args.output_csv else ""
    elapsed = time.monotonic() - start
    print_status(
        f"Discovered {len(rows)} Shelly device(s) via mDNS in {elapsed:.1f}s "
        f"({auth_disabled} with auth disabled, {len(errors)} error(s)){dest}"
    )
    print_device_errors(errors)


if __name__ == "__main__":
    asyncio.run(main())
