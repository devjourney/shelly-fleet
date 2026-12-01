#!/usr/bin/env python3
import argparse
import asyncio
from collections import Counter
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
from common.constants import DEFAULT_RPC_CONCURRENCY, DEFAULT_RPC_TIMEOUT
from common.csvio import write_csv_rows, write_stdout_csv
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    fetch_supported_methods,
    is_v2_or_newer_firmware,
)
from common.targets import TargetResolutionError, load_target_devices
from common.types import CsvRow

OUTPUT_HEADERS = ["MethodName", "InstanceCount"]

UNSUPPORTED_ERROR = "Shelly.ListMethods not supported"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Call /rpc/Shelly.ListMethods for a device CSV file or a single device "
            "(IP address or device name) and output a CSV of each RPC method name "
            "with the number of devices that support it."
        )
    )
    add_target_arg(p)
    p.add_argument(
        "output_csv",
        nargs="?",
        default=None,
        help="Output CSV file (writes to stdout if omitted)",
    )
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args(argv)
    args.password = resolve_password(args.password)
    return args


async def fetch_device_methods(
    client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool,
    auth_manager: DigestAuthManager | None = None,
) -> dict[str, Any]:
    ip = (row.get("ip") or "").strip()
    name = (row.get("name") or "").strip()
    version = (row.get("version") or "").strip()
    generation = (row.get("generation") or "").strip()

    out: dict[str, Any] = {"ip": ip, "name": name, "methods": set(), "error": ""}
    if not ip:
        out["error"] = "missing ip"
        return out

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
        out["error"] = err
        return out
    if not methods:
        # Gen1 devices (or devices without /rpc/Shelly.ListMethods)
        out["error"] = UNSUPPORTED_ERROR
        return out

    out["methods"] = methods
    return out


def tally_methods(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    for r in results:
        counts.update(set(r.get("methods") or ()))
    return [
        {"MethodName": method, "InstanceCount": count}
        for method, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
    ]


def write_output(rows: list[dict[str, Any]], output_csv: str | None) -> None:
    if output_csv:
        write_csv_rows(output_csv, rows, fieldnames=OUTPUT_HEADERS)
    else:
        write_stdout_csv(rows, OUTPUT_HEADERS)


async def main() -> None:
    args = parse_args()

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
            res = await fetch_device_methods(client, row, args.password, args.verbose, auth_manager)
            label = format_device_label(res.get("ip"), res.get("name"))
            if res["error"]:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {res['error']}")
            else:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {len(res['methods'])} method(s)")
            return res

        all_results = await gather_limited(
            list(enumerate(rows, start=1)),
            run_one,
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    tally = tally_methods(all_results)
    write_output(tally, args.output_csv)

    unsupported_count = sum(1 for r in all_results if r["error"] == UNSUPPORTED_ERROR)
    real_errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in all_results
        if r["error"] and r["error"] != UNSUPPORTED_ERROR
    ]
    ok_count = len(all_results) - unsupported_count - len(real_errors)
    dest = f"; wrote {args.output_csv}" if args.output_csv else ""
    print_status(
        f"Checked {len(all_results)} device(s): {ok_count} ok, {unsupported_count} unsupported, "
        f"{len(real_errors)} error(s); {len(tally)} distinct method(s){dest}"
    )
    print_device_errors(real_errors)


if __name__ == "__main__":
    asyncio.run(main())
