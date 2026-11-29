#!/usr/bin/env python3
import argparse
import asyncio
from collections.abc import Sequence
import difflib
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
    fetch_supported_methods,
    fetch_supported_timezones,
    get_json_with_digest_retry,
    has_rpc_method,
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

TIME_UNSUPPORTED_ERROR = "Time settings not supported"


class TimezoneCache:
    """Caches Shelly.ListTimezones results per (model, firmware) across fleet runs."""

    def __init__(self) -> None:
        self._data: dict[tuple[str, str], tuple[list[str], frozenset[str]]] = {}
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}

    @staticmethod
    def _make_key(row: CsvRow, ip: str) -> tuple[str, str]:
        model = (row.get("model_or_type") or "").strip()
        version = (row.get("version") or "").strip()
        if model and version:
            return (model, version)
        return ("ip", ip)

    async def get_timezones(
        self,
        client: httpx.AsyncClient,
        row: CsvRow,
        ip: str,
        password: str | None,
        *,
        verbose: bool,
        use_nonce_opt: bool,
        auth_manager: DigestAuthManager | None,
    ) -> tuple[list[str] | None, frozenset[str] | None, bool, str]:
        key = self._make_key(row, ip)
        cached = self._data.get(key)
        if cached is not None:
            return cached[0], cached[1], False, ""

        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self._data.get(key)
            if cached is not None:
                return cached[0], cached[1], False, ""

            tz_list, auth_req, err = await fetch_supported_timezones(
                client,
                ip,
                password,
                verbose=verbose,
                use_nonce_reuse_optimization=use_nonce_opt,
                auth_manager=auth_manager,
            )
            if err or tz_list is None:
                return None, None, auth_req, err

            tz_set = frozenset(tz_list)
            self._data[key] = (tz_list, tz_set)
            return tz_list, tz_set, auth_req, ""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Audit or standardize time settings (timezone, latitude, longitude, SNTP server) "
            "for a device CSV file or a single device (IP address or device name) "
            "using Shelly.ListMethods, Shelly.ListTimezones, Sys.GetConfig, and Sys.SetConfig."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    p.add_argument(
        "--tz",
        default=None,
        help="IANA timezone name validated via Shelly.ListTimezones (e.g. America/New_York)",
    )
    p.add_argument("--lat", type=float, default=None, help="Location latitude in degrees (-90 to 90, e.g. 40.7128)")
    p.add_argument("--lon", type=float, default=None, help="Location longitude in degrees (-180 to 180, e.g. -74.0060)")
    p.add_argument(
        "--sntp-server",
        default=None,
        help="SNTP/NTP server hostname or IP (e.g. time.cloudflare.com; empty string to disable)",
    )
    p.add_argument(
        "--list-timezones",
        action="store_true",
        help="Print supported timezone names from Shelly.ListTimezones to stdout and exit",
    )
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)

    args = p.parse_args(argv)
    if args.lat is not None and (math.isnan(args.lat) or not (-90.0 <= args.lat <= 90.0)):
        p.error("--lat must be between -90 and 90")
    if args.lon is not None and (math.isnan(args.lon) or not (-180.0 <= args.lon <= 180.0)):
        p.error("--lon must be between -180 and 180")
    if args.list_timezones and any(v is not None for v in (args.tz, args.lat, args.lon, args.sntp_server)):
        p.error("--list-timezones cannot be combined with --tz, --lat, --lon, or --sntp-server")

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


def _format_invalid_tz_error(tz: str, supported: Sequence[str], *, context: str = "invalid timezone") -> str:
    cleaned = tz.strip()
    lower_target = cleaned.lower()
    normalized_target = lower_target.replace(" ", "_")

    case_matches = [
        item for item in supported if item.lower() in {lower_target, normalized_target}
    ]
    if case_matches:
        suggestions = case_matches[:3]
    else:
        suggestions = difflib.get_close_matches(cleaned.replace(" ", "_"), supported, n=3, cutoff=0.7)
        if not suggestions and len(normalized_target) >= 3:
            substr_matches = [item for item in supported if normalized_target in item.lower()]
            suggestions = substr_matches[:3]

    if suggestions:
        joined = ", ".join(suggestions)
        return f"{context} {tz!r} (not in Shelly.ListTimezones; did you mean: {joined}?)"
    return f"{context} {tz!r} (not in Shelly.ListTimezones)"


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


async def _run_list_timezones_mode(
    client: httpx.AsyncClient,
    rows: Sequence[CsvRow],
    password: str | None,
    *,
    verbose: bool,
    auth_manager: DigestAuthManager | None,
) -> None:
    last_error = ""
    for row in rows:
        ip = (row.get("ip") or "").strip()
        if not ip:
            continue
        name = (row.get("name") or "").strip()
        version = (row.get("version") or "").strip()
        generation = (row.get("generation") or "").strip()
        use_nonce_opt = is_v2_or_newer_firmware(version)
        label = format_device_label(ip, name)

        methods, _, methods_err = await fetch_supported_methods(
            client,
            ip,
            password,
            generation=generation,
            verbose=verbose,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        if methods_err:
            last_error = f"{label}: {methods_err}"
            continue
        if not methods or not has_rpc_method(methods, "Shelly.ListTimezones"):
            last_error = f"{label}: Shelly.ListTimezones is not supported"
            continue

        tz_list, _, tz_err = await fetch_supported_timezones(
            client,
            ip,
            password,
            verbose=verbose,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        if tz_err or tz_list is None:
            last_error = f"{label}: {tz_err}"
            continue

        for tz_name in tz_list:
            print(tz_name)
        print_status(f"Listed {len(tz_list)} supported timezone(s) from {label}")
        return

    detail = last_error or "no reachable device supporting Shelly.ListTimezones found"
    print_error(f"Could not list timezones ({detail})")
    sys.exit(1)


async def update_device_time_settings(
    client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool,
    auth_manager: DigestAuthManager | None = None,
    *,
    tz_cache: TimezoneCache | None = None,
    tz: str | None = None,
    lat: float | None = None,
    lon: float | None = None,
    sntp_server: str | None = None,
) -> FlatRow:
    ip = (row.get("ip") or "").strip()
    name = (row.get("name") or "").strip()
    version = (row.get("version") or "").strip()
    generation = (row.get("generation") or "").strip()
    wants_update = any(v is not None for v in (tz, lat, lon, sntp_server))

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

    methods, methods_auth_req, methods_error = await fetch_supported_methods(
        client,
        ip,
        password,
        generation=generation,
        verbose=verbose,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = methods_auth_req
    if methods_error:
        out["error"] = methods_error
        return out
    assert methods is not None

    if not has_rpc_method(methods, "Sys.GetConfig") or (
        wants_update and not has_rpc_method(methods, "Sys.SetConfig")
    ):
        out["error"] = TIME_UNSUPPORTED_ERROR
        return out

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
    out["auth_required"] = out["auth_required"] or get_before.auth_required
    if get_before.error:
        out["error"] = f"Sys.GetConfig (before): {get_before.error}"
        return out

    before = _extract_time_settings(get_before.payload)
    out["tz_before"] = _csv_val(before["tz"])
    out["lat_before"] = _csv_val(before["lat"])
    out["lon_before"] = _csv_val(before["lon"])
    out["sntp_server_before"] = _csv_val(before["sntp_server"])

    supports_tz_list = has_rpc_method(methods, "Shelly.ListTimezones")
    current_tz = before.get("tz")
    need_tz_list = supports_tz_list and (
        tz is not None or (not wants_update and isinstance(current_tz, str) and bool(current_tz.strip()))
    )

    supported_tz_list: list[str] | None = None
    supported_tz_set: frozenset[str] | None = None
    if need_tz_list:
        cache = tz_cache or TimezoneCache()
        supported_tz_list, supported_tz_set, tz_auth_req, tz_err = await cache.get_timezones(
            client,
            row,
            ip,
            password,
            verbose=verbose,
            use_nonce_opt=use_nonce_opt,
            auth_manager=auth_manager,
        )
        out["auth_required"] = out["auth_required"] or tz_auth_req
        if tz_err:
            out["tz_after"] = out["tz_before"]
            out["lat_after"] = out["lat_before"]
            out["lon_after"] = out["lon_before"]
            out["sntp_server_after"] = out["sntp_server_before"]
            out["error"] = tz_err
            return out

    # Validate requested --tz before attempting Sys.SetConfig
    if tz is not None and supported_tz_list is not None and supported_tz_set is not None:
        if tz not in supported_tz_set:
            out["tz_after"] = out["tz_before"]
            out["lat_after"] = out["lat_before"]
            out["lon_after"] = out["lon_before"]
            out["sntp_server_after"] = out["sntp_server_before"]
            out["error"] = _format_invalid_tz_error(tz, supported_tz_list)
            return out

    # In audit mode, flag devices whose currently configured timezone is unrecognized by firmware
    if (
        not wants_update
        and isinstance(current_tz, str)
        and current_tz.strip()
        and supported_tz_list is not None
        and supported_tz_set is not None
        and current_tz not in supported_tz_set
    ):
        out["tz_after"] = out["tz_before"]
        out["lat_after"] = out["lat_before"]
        out["lon_after"] = out["lon_before"]
        out["sntp_server_after"] = out["sntp_server_before"]
        out["error"] = _format_invalid_tz_error(
            current_tz,
            supported_tz_list,
            context="configured timezone",
        )
        return out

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
    tz_cache = TimezoneCache()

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
            if not args.list_timezones:
                write_stdout_csv([], OUTPUT_HEADERS)
            print_status(f"No devices found in {args.target}")
            return

        if args.list_timezones:
            await _run_list_timezones_mode(
                client,
                rows,
                args.password,
                verbose=args.verbose,
                auth_manager=auth_manager,
            )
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
                tz_cache=tz_cache,
                tz=args.tz,
                lat=args.lat,
                lon=args.lon,
                sntp_server=args.sntp_server,
            )
            label = format_device_label(res.get("ip"), res.get("name"))
            err = res.get("error")
            if err == TIME_UNSUPPORTED_ERROR:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {TIME_UNSUPPORTED_ERROR}")
            elif err:
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({err})")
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

    unsupported_count = sum(1 for r in results if r.get("error") == TIME_UNSUPPORTED_ERROR)
    real_errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in results
        if r.get("error") and r.get("error") != TIME_UNSUPPORTED_ERROR
    ]
    if is_audit_only:
        ok_count = len(results) - unsupported_count - len(real_errors)
        print_status(
            f"Checked {len(results)} device(s): {ok_count} ok, "
            f"{unsupported_count} unsupported, {len(real_errors)} error(s)"
        )
    else:
        changed_count = sum(1 for r in results if not r.get("error") and r.get("changed"))
        unchanged_count = sum(1 for r in results if not r.get("error") and not r.get("changed"))
        restart_count = sum(1 for r in results if not r.get("error") and r.get("restart_required"))
        restart_note = f" ({restart_count} restart required)" if restart_count else ""
        print_status(
            f"Checked {len(results)} device(s): {changed_count} updated{restart_note}, "
            f"{unchanged_count} unchanged, {unsupported_count} unsupported, {len(real_errors)} error(s)"
        )

    print_device_errors(real_errors)


if __name__ == "__main__":
    asyncio.run(main())
