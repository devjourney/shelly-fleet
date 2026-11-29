#!/usr/bin/env python3
import argparse
import asyncio
import json
import math
import sys
from typing import Any
from urllib.parse import quote

import httpx

from common.async_utils import gather_limited
from common.cli import (
    add_auth_args,
    add_target_arg,
    add_timeout_args,
    add_verbose_arg,
    resolve_password,
)
from common.constants import (
    DEFAULT_RPC_CONCURRENCY,
    DEFAULT_RPC_TIMEOUT,
    RPC_SYS_GET_CONFIG_PATH,
    RPC_SYS_SET_CONFIG_PATH,
)
from common.csvio import write_stdout_csv
from common.json_utils import as_dict
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    get_json_with_digest_retry,
    is_v2_or_newer_firmware,
)
from common.targets import TargetResolutionError, load_target_devices
from common.types import CsvRow, FlatRow

OUTPUT_HEADERS = [
    "ip",
    "name",
    "tz_before",
    "tz_after",
    "lat_before",
    "lat_after",
    "lon_before",
    "lon_after",
    "sntp_server_before",
    "sntp_server_after",
    "set_called",
    "changed",
    "restart_required",
    "auth_required",
    "error",
]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Audit or standardize time settings (timezone, latitude, longitude, SNTP server) "
            "for a device CSV file or a single device (IP address or device name) "
            "using Sys.GetConfig and Sys.SetConfig."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    p.add_argument("--tz", default=None, help="IANA timezone name (e.g. America/New_York)")
    p.add_argument("--lat", type=float, default=None, help="Location latitude in degrees (e.g. 40.7128)")
    p.add_argument("--lon", type=float, default=None, help="Location longitude in degrees (e.g. -74.0060)")
    p.add_argument(
        "--sntp-server",
        default=None,
        help="SNTP/NTP server hostname or IP (e.g. time.cloudflare.com; empty string to disable)",
    )
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args(argv)
    args.password = resolve_password(args.password)
    return args


def _extract_time_settings(payload: Any) -> dict[str, Any]:
    d = as_dict(payload)
    location = as_dict(d.get("location"))
    sntp = as_dict(d.get("sntp"))
    return {
        "tz": location.get("tz"),
        "lat": location.get("lat"),
        "lon": location.get("lon"),
        "sntp_server": sntp.get("server"),
    }


def _csv_val(value: Any) -> Any:
    return "" if value is None else value


def _floats_equal(current: Any, target: float) -> bool:
    if isinstance(current, bool) or current is None:
        return False
    try:
        return math.isclose(float(current), target, rel_tol=0.0, abs_tol=1e-6)
    except (TypeError, ValueError):
        return False


def _build_config_patch(
    current: dict[str, Any],
    *,
    tz: str | None,
    lat: float | None,
    lon: float | None,
    sntp_server: str | None,
) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    location_patch: dict[str, Any] = {}

    if tz is not None and current.get("tz") != tz:
        location_patch["tz"] = tz
    if lat is not None and not _floats_equal(current.get("lat"), lat):
        location_patch["lat"] = lat
    if lon is not None and not _floats_equal(current.get("lon"), lon):
        location_patch["lon"] = lon

    if location_patch:
        patch["location"] = location_patch

    if sntp_server is not None and current.get("sntp_server") != sntp_server:
        patch["sntp"] = {"server": sntp_server}

    return patch


def _settings_differ(before: dict[str, Any], after: dict[str, Any]) -> bool:
    if before.get("tz") != after.get("tz"):
        return True
    if before.get("sntp_server") != after.get("sntp_server"):
        return True

    for key in ("lat", "lon"):
        b_val = before.get(key)
        a_val = after.get(key)
        if b_val is None and a_val is None:
            continue
        if b_val is None or a_val is None:
            return True
        if not _floats_equal(b_val, float(a_val)):
            return True

    return False


async def update_device_time_settings(
    client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool,
    auth_manager: DigestAuthManager | None = None,
    *,
    tz: str | None = None,
    lat: float | None = None,
    lon: float | None = None,
    sntp_server: str | None = None,
) -> FlatRow:
    ip = (row.get("ip") or "").strip()
    name = (row.get("name") or "").strip()
    version = (row.get("version") or "").strip()

    out: FlatRow = {
        "ip": ip,
        "name": name,
        "tz_before": "",
        "tz_after": "",
        "lat_before": "",
        "lat_after": "",
        "lon_before": "",
        "lon_after": "",
        "sntp_server_before": "",
        "sntp_server_after": "",
        "set_called": False,
        "changed": False,
        "restart_required": False,
        "auth_required": False,
        "error": "",
    }

    if not ip:
        out["error"] = "missing ip"
        return out

    use_nonce_opt = is_v2_or_newer_firmware(version)
    get_url = f"http://{ip}{RPC_SYS_GET_CONFIG_PATH}"

    get_before = await get_json_with_digest_retry(
        client,
        get_url,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = get_before.auth_required
    if get_before.error:
        out["error"] = f"Sys.GetConfig (before): {get_before.error}"
        return out

    before = _extract_time_settings(get_before.payload)
    out["tz_before"] = _csv_val(before["tz"])
    out["lat_before"] = _csv_val(before["lat"])
    out["lon_before"] = _csv_val(before["lon"])
    out["sntp_server_before"] = _csv_val(before["sntp_server"])

    patch = _build_config_patch(before, tz=tz, lat=lat, lon=lon, sntp_server=sntp_server)
    if not patch:
        out["tz_after"] = out["tz_before"]
        out["lat_after"] = out["lat_before"]
        out["lon_after"] = out["lon_before"]
        out["sntp_server_after"] = out["sntp_server_before"]
        return out

    out["set_called"] = True
    config_json = json.dumps(patch, separators=(",", ":"))
    set_url = f"http://{ip}{RPC_SYS_SET_CONFIG_PATH}?config={quote(config_json, safe='')}"

    set_result = await get_json_with_digest_retry(
        client,
        set_url,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or set_result.auth_required
    if set_result.error:
        out["error"] = f"Sys.SetConfig: {set_result.error}"
        return out

    set_payload = as_dict(set_result.payload)
    out["restart_required"] = bool(set_payload.get("restart_required", False))

    get_after = await get_json_with_digest_retry(
        client,
        get_url,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or get_after.auth_required
    if get_after.error:
        out["error"] = f"Sys.GetConfig (after): {get_after.error}"
        return out

    after = _extract_time_settings(get_after.payload)
    out["tz_after"] = _csv_val(after["tz"])
    out["lat_after"] = _csv_val(after["lat"])
    out["lon_after"] = _csv_val(after["lon"])
    out["sntp_server_after"] = _csv_val(after["sntp_server"])
    out["changed"] = _settings_differ(before, after)

    remaining_patch = _build_config_patch(after, tz=tz, lat=lat, lon=lon, sntp_server=sntp_server)
    if remaining_patch:
        out["error"] = (
            f"settings did not match after Sys.SetConfig: "
            f"{json.dumps(remaining_patch, separators=(',', ':'))}"
        )

    return out


async def main() -> None:
    args = parse_args()
    is_audit_only = all(v is None for v in (args.tz, args.lat, args.lon, args.sntp_server))

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.password) if args.password else None

    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            _, rows, _ = await load_target_devices(
                args.target,
                client,
                password=args.password,
                verbose=args.verbose,
                auth_manager=auth_manager,
            )
        except TargetResolutionError as e:
            print_error(str(e))
            sys.exit(1)

        if not rows:
            write_stdout_csv([], OUTPUT_HEADERS)
            print_status(f"No devices found in {args.target}")
            return

        total = len(rows)

        async def run_one(idx_row: tuple[int, CsvRow]) -> FlatRow:
            idx, row = idx_row
            res = await update_device_time_settings(
                client,
                row,
                args.password,
                args.verbose,
                auth_manager,
                tz=args.tz,
                lat=args.lat,
                lon=args.lon,
                sntp_server=args.sntp_server,
            )
            label = format_device_label(res.get("ip"), res.get("name"))
            if res.get("error"):
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({res['error']})")
            else:
                state_word = (
                    "ok"
                    if is_audit_only
                    else ("updated" if res.get("changed") else "unchanged")
                )
                vlog(
                    args.verbose,
                    f"[{idx}/{total}] {label}: {state_word} "
                    f"(tz={res['tz_after']!r}, lat={res['lat_after']}, "
                    f"lon={res['lon_after']}, sntp={res['sntp_server_after']!r})",
                )
            return res

        results = await gather_limited(
            list(enumerate(rows, start=1)),
            run_one,
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    write_stdout_csv(results, OUTPUT_HEADERS)

    errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in results
        if r.get("error")
    ]
    if is_audit_only:
        ok_count = len(results) - len(errors)
        print_status(f"Checked {len(results)} device(s): {ok_count} ok, {len(errors)} error(s)")
    else:
        changed_count = sum(1 for r in results if not r.get("error") and r.get("changed"))
        unchanged_count = sum(1 for r in results if not r.get("error") and not r.get("changed"))
        restart_count = sum(1 for r in results if not r.get("error") and r.get("restart_required"))
        restart_note = f" ({restart_count} restart required)" if restart_count else ""
        print_status(
            f"Checked {len(results)} device(s): {changed_count} updated{restart_note}, "
            f"{unchanged_count} unchanged, {len(errors)} error(s)"
        )

    print_device_errors(errors)


if __name__ == "__main__":
    asyncio.run(main())
