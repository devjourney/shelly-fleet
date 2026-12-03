#!/usr/bin/env python3
import argparse
import asyncio
import json
from pathlib import Path
import sys
from typing import Any

import httpx

from common.async_utils import gather_limited
from common.cli import (
    add_auth_args,
    add_target_arg,
    add_timeout_args,
    add_verbose_arg,
    resolve_password,
)
from common.constants import DEFAULT_RPC_CONCURRENCY, DEFAULT_RPC_TIMEOUT, DEVICE_HEADERS
from common.csvio import write_csv_rows, write_stdout_csv
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    fetch_supported_methods,
    has_rpc_method,
    is_v2_or_newer_firmware,
)
from common.targets import TargetResolutionError, load_target_devices
from common.types import CsvRow

OUTPUT_HEADERS = list(DEVICE_HEADERS)

UNSUPPORTED_ERROR = "Shelly.ListMethods not supported"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "List devices from a device CSV file or single device (IP address or device name) "
            "that implement a given RPC method according to /rpc/Shelly.ListMethods "
            "(optionally using a JSON cache file)."
        )
    )
    add_target_arg(p)
    p.add_argument(
        "method",
        help="RPC method name to match (case-insensitive, e.g. Switch.Set or BLE.GetStatus)",
    )
    p.add_argument(
        "output_csv",
        nargs="?",
        default=None,
        help="Output CSV file (writes to stdout if omitted)",
    )
    add_auth_args(p)
    p.add_argument(
        "--cache",
        metavar="PATH",
        default=None,
        help="JSON file used to read and save per-device Shelly.ListMethods results",
    )
    p.add_argument(
        "--refresh-cache",
        action="store_true",
        help="Re-query devices even if present in --cache and overwrite cached entries",
    )
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args(argv)
    args.method = args.method.strip()
    if not args.method:
        p.error("method cannot be empty")
    args.password = resolve_password(args.password)
    return args


def load_methods_cache(path: str, verbose: bool = False) -> dict[str, dict[str, Any]]:
    cache_path = Path(path)
    if not cache_path.exists():
        vlog(verbose, f"Cache file {path} does not exist yet; will query live and create it")
        return {}
    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise RuntimeError(f"Failed to read methods cache {path}: {e}") from e
    if not isinstance(raw, dict):
        raise RuntimeError(f"Invalid methods cache format in {path}: expected a JSON object")

    cache: dict[str, dict[str, Any]] = {}
    for ip, entry in raw.items():
        if not isinstance(ip, str) or not isinstance(entry, dict):
            continue
        methods = entry.get("methods")
        if isinstance(methods, list) and all(isinstance(m, str) for m in methods):
            cache[ip] = dict(entry)
    vlog(verbose, f"Loaded {len(cache)} cached device entry(ies) from {path}")
    return cache


def save_methods_cache(path: str, cache: dict[str, dict[str, Any]], verbose: bool = False) -> None:
    cache_path = Path(path)
    if cache_path.parent and not cache_path.parent.exists():
        cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(cache, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    vlog(verbose, f"Saved {len(cache)} device entry(ies) to cache {path}")


def _get_cached_methods(
    cache: dict[str, dict[str, Any]] | None,
    ip: str,
    version: str,
    refresh_cache: bool,
) -> set[str] | None:
    if cache is None or refresh_cache:
        return None
    entry = cache.get(ip)
    if not entry:
        return None
    cached_version = str(entry.get("version") or "").strip()
    if version and cached_version and cached_version != version:
        return None
    methods = entry.get("methods")
    if isinstance(methods, list):
        return {m for m in methods if isinstance(m, str)}
    return None


def _normalize_device_row(row: CsvRow) -> dict[str, str]:
    return {col: (row.get(col) or "").strip() for col in OUTPUT_HEADERS}


async def check_device_method(
    client: httpx.AsyncClient,
    row: CsvRow,
    method: str,
    password: str | None,
    verbose: bool,
    auth_manager: DigestAuthManager | None = None,
    *,
    cache: dict[str, dict[str, Any]] | None = None,
    refresh_cache: bool = False,
) -> dict[str, Any]:
    normalized = _normalize_device_row(row)
    ip = normalized["ip"]
    version = normalized["version"]
    generation = normalized["generation"]

    result: dict[str, Any] = {
        "row": normalized,
        "ip": ip,
        "name": normalized["name"],
        "matched": False,
        "from_cache": False,
        "methods": None,
        "error": "",
    }
    if not ip:
        result["error"] = "missing ip"
        return result

    cached_methods = _get_cached_methods(cache, ip, version, refresh_cache)
    if cached_methods is not None:
        result["from_cache"] = True
        result["methods"] = cached_methods
        if not cached_methods:
            result["error"] = UNSUPPORTED_ERROR
            return result
        result["matched"] = has_rpc_method(cached_methods, method)
        return result

    methods, _, err = await fetch_supported_methods(
        client,
        ip,
        password,
        generation=generation,
        verbose=verbose,
        use_nonce_reuse_optimization=is_v2_or_newer_firmware(version),
        auth_manager=auth_manager,
    )
    if err:
        result["error"] = err
        return result

    result["methods"] = methods if methods is not None else set()
    if not result["methods"]:
        result["error"] = UNSUPPORTED_ERROR
        return result

    result["matched"] = has_rpc_method(result["methods"], method)
    return result


def write_output(rows: list[dict[str, str]], output_csv: str | None) -> None:
    if output_csv:
        write_csv_rows(output_csv, rows, fieldnames=OUTPUT_HEADERS)
    else:
        write_stdout_csv(rows, OUTPUT_HEADERS)


async def main() -> None:
    args = parse_args()

    cache: dict[str, dict[str, Any]] | None = None
    if args.cache:
        try:
            cache = load_methods_cache(args.cache, verbose=args.verbose)
        except RuntimeError as e:
            print_error(str(e))
            sys.exit(1)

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
            write_output([], args.output_csv)
            print_status(f"No devices found in {args.target}")
            return

        total = len(rows)

        async def run_one(idx_row: tuple[int, CsvRow]) -> dict[str, Any]:
            idx, row = idx_row
            res = await check_device_method(
                client,
                row,
                args.method,
                args.password,
                args.verbose,
                auth_manager,
                cache=cache,
                refresh_cache=args.refresh_cache,
            )
            label = format_device_label(res["ip"], res["name"])
            source = " (cached)" if res["from_cache"] else ""
            if res["error"] == UNSUPPORTED_ERROR:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {UNSUPPORTED_ERROR}{source}")
            elif res["error"]:
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({res['error']})")
            elif res["matched"]:
                vlog(args.verbose, f"[{idx}/{total}] {label}: implements {args.method}{source}")
            else:
                vlog(args.verbose, f"[{idx}/{total}] {label}: does not implement {args.method}{source}")
            return res

        all_results = await gather_limited(
            list(enumerate(rows, start=1)),
            run_one,
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    if cache is not None and args.cache:
        updated = False
        for res in all_results:
            if not res["from_cache"] and res["methods"] is not None:
                row_data = res["row"]
                ip = res["ip"]
                if ip:
                    cache[ip] = {
                        "name": row_data["name"],
                        "generation": row_data["generation"],
                        "model_or_type": row_data["model_or_type"],
                        "version": row_data["version"],
                        "methods": sorted(res["methods"]),
                    }
                    updated = True
        if updated or not Path(args.cache).exists():
            try:
                save_methods_cache(args.cache, cache, verbose=args.verbose)
            except OSError as e:
                print_error(f"Failed to write methods cache {args.cache}: {e}")

    matched_rows = [r["row"] for r in all_results if r["matched"]]
    write_output(matched_rows, args.output_csv)

    unsupported_count = sum(1 for r in all_results if r["error"] == UNSUPPORTED_ERROR)
    real_errors = [
        (r["ip"], r["name"], str(r["error"]))
        for r in all_results
        if r["error"] and r["error"] != UNSUPPORTED_ERROR
    ]
    matched_count = len(matched_rows)
    not_matched_count = len(all_results) - matched_count - unsupported_count - len(real_errors)
    cache_hits = sum(1 for r in all_results if r["from_cache"])
    cache_note = f", {cache_hits} cached" if args.cache else ""
    dest = f"; wrote {args.output_csv}" if args.output_csv else ""
    print_status(
        f"Checked {len(all_results)} device(s) for '{args.method}': "
        f"{matched_count} matched, {not_matched_count} not matched, "
        f"{unsupported_count} unsupported, {len(real_errors)} error(s){cache_note}{dest}"
    )
    print_device_errors(real_errors)


if __name__ == "__main__":
    asyncio.run(main())
