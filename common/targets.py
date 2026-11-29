import asyncio
from dataclasses import dataclass
import ipaddress
import os
import re
import socket
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

from common.constants import DEVICE_HEADERS, SHELLY_DISCOVERY_PATH
from common.csvio import read_csv_rows
from common.output import format_device_label, vlog
from common.rpc import DigestAuthManager, extract_rpc_error_detail, get_json_with_digest_retry
from common.types import CsvRow, DiscoveredDeviceRow


class TargetResolutionError(RuntimeError):
    """Raised when a target CSV path or single device IP/name cannot be resolved."""


@dataclass(frozen=True)
class ResolvedHost:
    input_target: str
    connect_host: str
    ip: str
    port: int | None = None
    hostname: str | None = None


def parse_shelly_discovery_payload(ip: str, payload: Any) -> DiscoveredDeviceRow | None:
    if not isinstance(payload, dict):
        return None

    if "gen" in payload:
        return {
            "ip": str(ip),
            "generation": f"Gen{payload['gen']}",
            "model_or_type": payload.get("model"),
            "app": payload.get("app"),
            "id_or_mac": payload.get("id"),
            "version": payload.get("ver"),
            "auth_enabled": payload.get("auth_en"),
            "name": payload.get("name"),
        }

    if "type" in payload and "mac" in payload:
        return {
            "ip": str(ip),
            "generation": "Gen1",
            "model_or_type": payload.get("type"),
            "app": None,
            "id_or_mac": payload.get("mac"),
            "version": payload.get("fw"),
            "auth_enabled": payload.get("auth"),
            "name": None,
        }

    return None


def discovered_row_to_csv_row(row: DiscoveredDeviceRow) -> CsvRow:
    return {
        "ip": str(row["ip"]),
        "generation": "" if row["generation"] is None else str(row["generation"]),
        "model_or_type": "" if row["model_or_type"] is None else str(row["model_or_type"]),
        "app": "" if row["app"] is None else str(row["app"]),
        "id_or_mac": "" if row["id_or_mac"] is None else str(row["id_or_mac"]),
        "version": "" if row["version"] is None else str(row["version"]),
        "auth_enabled": "" if row["auth_enabled"] is None else str(row["auth_enabled"]),
        "name": "" if row["name"] is None else str(row["name"]),
    }


def classify_target(target: str) -> Literal["csv", "device"]:
    raw = target.strip()
    if not raw:
        raise TargetResolutionError("Target cannot be empty")

    if raw.startswith(("http://", "https://")):
        return "device"

    if os.path.isdir(raw):
        raise TargetResolutionError(
            f"'{raw}' is a directory; expected a CSV file, IP address, or device name"
        )

    if os.path.exists(raw):
        return "csv"

    if raw.lower().endswith(".csv"):
        raise TargetResolutionError(f"CSV file not found: {raw}")

    if raw.startswith(("./", "../", "~/")) or (os.altsep and raw.startswith((".\\", "..\\"))):
        raise TargetResolutionError(f"CSV file not found: {raw}")

    parent = os.path.dirname(raw)
    if parent and os.path.isdir(parent):
        raise TargetResolutionError(f"CSV file not found: {raw}")

    return "device"


def _split_host_and_port(raw_target: str) -> tuple[str, int | None]:
    value = raw_target.strip()
    if not value:
        raise TargetResolutionError("Device target cannot be empty")

    if "://" in value:
        try:
            parsed = urlparse(value)
            port = parsed.port
        except ValueError as e:
            raise TargetResolutionError(f"Invalid target URL {raw_target!r}: {e}") from e
        if parsed.scheme not in {"http", "https"}:
            raise TargetResolutionError(
                f"Unsupported URL scheme {parsed.scheme!r} in target {raw_target!r}"
            )
        if not parsed.hostname:
            raise TargetResolutionError(f"Invalid target URL: {raw_target!r}")
        return parsed.hostname, port

    if re.fullmatch(r"[A-Za-z0-9._:\[\]%+-]+/", value):
        value = value.rstrip("/")

    if value.startswith("["):
        if "]" not in value:
            raise TargetResolutionError(f"Invalid bracketed host: {raw_target!r}")
        closing = value.index("]")
        host_part = value[1:closing]
        rest = value[closing + 1 :]
        if not rest:
            return host_part, None
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
            if 1 <= port <= 65535:
                return host_part, port
        raise TargetResolutionError(f"Invalid port in target: {raw_target!r}")

    if value.count(":") == 1:
        host_part, port_part = value.rsplit(":", 1)
        if port_part.isdigit():
            port = int(port_part)
            if not (1 <= port <= 65535):
                raise TargetResolutionError(f"Invalid port in target: {raw_target!r}")
            return host_part, port

    return value, None


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    ip_only = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(ip_only)
    except ValueError:
        return None


def _format_connect_host(host_or_ip: str, port: int | None) -> str:
    if ":" in host_or_ip and not host_or_ip.startswith("["):
        base = f"[{host_or_ip}]"
    else:
        base = host_or_ip
    return f"{base}:{port}" if port is not None else base


def build_hostname_candidates(name: str) -> list[str]:
    candidates: list[str] = []

    def add(candidate: str) -> None:
        cleaned = candidate.strip(".")
        if cleaned and cleaned not in candidates:
            candidates.append(cleaned)

    if re.fullmatch(r"[A-Za-z0-9._-]+", name):
        add(name)

    # Shelly Gen2+ fw 2.0+ converts friendly device names to DHCP hostnames
    # by replacing each non-[A-Za-z0-9-] character with '-'.
    exact_dash = re.sub(r"[^A-Za-z0-9-]", "-", name)
    exact_dash_trimmed = exact_dash.strip("-")
    if exact_dash_trimmed:
        add(exact_dash_trimmed)
        add(exact_dash)

    collapsed_dash = re.sub(r"-+", "-", exact_dash).strip("-")
    if collapsed_dash:
        add(collapsed_dash)

    base_candidates = list(candidates)
    for base in base_candidates:
        if "." not in base:
            add(f"{base}.local")

    return candidates


async def resolve_single_device_host(
    raw_target: str,
    *,
    verbose: bool = False,
) -> ResolvedHost:
    cleaned = raw_target.strip()
    if not cleaned:
        raise TargetResolutionError("Device target cannot be empty")

    if not cleaned.startswith(("http://", "https://")):
        if os.path.isdir(cleaned):
            raise TargetResolutionError(
                f"'{cleaned}' is a directory; expected a device IP address or name"
            )
        if cleaned.lower().endswith(".csv") or os.path.isfile(cleaned):
            raise TargetResolutionError(
                f"Expected a single device IP address or name, not a file: {cleaned}"
            )

    host_only, port = _split_host_and_port(cleaned)
    ip_obj = _parse_ip_literal(host_only)
    if ip_obj is not None:
        connect_host = _format_connect_host(host_only, port)
        ip_str = str(ip_obj)
        vlog(verbose, f"Target {cleaned!r} is IP literal {ip_str}")
        return ResolvedHost(
            input_target=cleaned,
            connect_host=connect_host,
            ip=ip_str,
            port=port,
            hostname=None,
        )

    candidates = build_hostname_candidates(host_only)
    if not candidates:
        raise TargetResolutionError(f"Invalid device name or hostname: {raw_target!r}")

    loop = asyncio.get_running_loop()
    lookup_port = port or 80

    # Prefer IPv4 resolution across candidates first
    for candidate in candidates:
        try:
            infos = await loop.getaddrinfo(
                candidate,
                lookup_port,
                family=socket.AF_INET,
                type=socket.SOCK_STREAM,
            )
        except OSError:
            continue
        if infos and infos[0][4]:
            ipv4 = str(infos[0][4][0])
            connect_host = _format_connect_host(ipv4, port)
            via = f" (via hostname {candidate!r})" if candidate != cleaned else ""
            vlog(verbose, f"Resolved target {cleaned!r} -> {ipv4}{via}")
            return ResolvedHost(
                input_target=cleaned,
                connect_host=connect_host,
                ip=ipv4,
                port=port,
                hostname=candidate,
            )

    # Fallback to any address family (e.g. IPv6 mDNS)
    for candidate in candidates:
        try:
            infos_any = await loop.getaddrinfo(
                candidate,
                lookup_port,
                type=socket.SOCK_STREAM,
            )
        except OSError:
            continue
        if infos_any and infos_any[0][4]:
            addr = str(infos_any[0][4][0])
            # For link-local IPv6 with scope IDs, connecting via the resolved hostname is most portable
            if "%" in addr:
                connect_host = _format_connect_host(candidate, port)
            else:
                connect_host = _format_connect_host(addr, port)
            ip_clean = addr.split("%", 1)[0]
            via = f" (via hostname {candidate!r})" if candidate != cleaned else ""
            vlog(verbose, f"Resolved target {cleaned!r} -> {ip_clean}{via}")
            return ResolvedHost(
                input_target=cleaned,
                connect_host=connect_host,
                ip=ip_clean,
                port=port,
                hostname=candidate,
            )

    tried = ", ".join(candidates)
    raise TargetResolutionError(
        f"Could not resolve device {cleaned!r} via DNS/mDNS (tried: {tried}). "
        "Specify a valid CSV file, device IP address, or resolvable device name/hostname."
    )


async def probe_live_device_row(
    client: httpx.AsyncClient,
    ip: str,
    *,
    fallback_row: CsvRow | None = None,
    password: str | None = None,
    verbose: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> tuple[CsvRow | None, str]:
    """Query /shelly on `ip` to obtain live device metadata rather than trusting stale CSV fields."""
    shelly_url = f"http://{ip}{SHELLY_DISCOVERY_PATH}"
    res = await get_json_with_digest_retry(
        client,
        shelly_url,
        password,
        verbose=verbose,
        device_id=ip,
        auth_manager=auth_manager,
    )
    if res.error:
        return None, extract_rpc_error_detail(res)

    discovered = parse_shelly_discovery_payload(ip, res.payload)
    if discovered is None:
        return None, f"unexpected {SHELLY_DISCOVERY_PATH} payload"

    csv_row = discovered_row_to_csv_row(discovered)
    if not csv_row["name"] and fallback_row:
        fallback_name = (fallback_row.get("name") or "").strip()
        if fallback_name:
            csv_row["name"] = fallback_name
    return csv_row, ""


async def load_target_devices(
    target: str,
    client: httpx.AsyncClient,
    *,
    password: str | None = None,
    verbose: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> tuple[list[str], list[CsvRow], bool]:
    kind = classify_target(target)
    if kind == "csv":
        headers, rows = read_csv_rows(target.strip())
        vlog(verbose, f"Loaded {len(rows)} device(s) from {target.strip()}")
        return headers, rows, True

    resolved = await resolve_single_device_host(target, verbose=verbose)
    shelly_url = f"http://{resolved.connect_host}{SHELLY_DISCOVERY_PATH}"
    res = await get_json_with_digest_retry(
        client,
        shelly_url,
        password,
        verbose=verbose,
        device_id=resolved.connect_host,
        auth_manager=auth_manager,
    )
    if res.error:
        raise TargetResolutionError(
            f"Failed to reach Shelly device {target.strip()!r} ({resolved.connect_host}): "
            f"{extract_rpc_error_detail(res)}"
        )

    discovered = parse_shelly_discovery_payload(resolved.connect_host, res.payload)
    if discovered is None:
        raise TargetResolutionError(
            f"Host {resolved.connect_host} did not return a recognized Shelly payload at {SHELLY_DISCOVERY_PATH}"
        )

    csv_row = discovered_row_to_csv_row(discovered)
    vlog(
        verbose,
        f"Identified {format_device_label(csv_row['ip'], csv_row['name'])}: "
        f"{csv_row['generation']} {csv_row['model_or_type'] or 'unknown'} "
        f"(fw={csv_row['version'] or 'unknown'}, auth_enabled={csv_row['auth_enabled'] or 'unknown'})",
    )
    return list(DEVICE_HEADERS), [csv_row], False
