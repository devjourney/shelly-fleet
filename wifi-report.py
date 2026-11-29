#!/usr/bin/env python3
import argparse
import asyncio
import sys

import httpx

from common.async_utils import gather_limited
from common.cli import (
    add_auth_args,
    add_target_arg,
    add_timeout_args,
    add_verbose_arg,
    resolve_password,
)
from common.constants import DEFAULT_RPC_CONCURRENCY, DEFAULT_RPC_TIMEOUT, RPC_WIFI_GET_CONFIG_PATH
from common.csvio import write_stdout_csv
from common.json_utils import as_dict, is_true_like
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
    "ap.enable",
    "sta.enable",
    "sta.ssid",
    "sta1.enable",
    "sta1.ssid",
    "auth_required",
    "error",
]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Call /rpc/WiFi.GetConfig for a device CSV file or a single device "
            "(IP address or device name) and output selected WiFi configuration fields as CSV."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args(argv)
    args.password = resolve_password(args.password)
    return args


async def fetch_wifi_report_row(
    client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool,
    auth_manager: DigestAuthManager | None = None,
) -> FlatRow:
    ip = (row.get("ip") or "").strip()
    name = (row.get("name") or "").strip()
    version = (row.get("version") or "").strip()

    out: FlatRow = {
        "ip": ip,
        "name": name,
        "ap.enable": "",
        "sta.enable": "",
        "sta.ssid": "",
        "sta1.enable": "",
        "sta1.ssid": "",
        "auth_required": False,
        "error": "",
    }

    if not ip:
        out["error"] = "missing ip"
        return out

    url = f"http://{ip}{RPC_WIFI_GET_CONFIG_PATH}"
    rpc_result = await get_json_with_digest_retry(
        client,
        url,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=is_v2_or_newer_firmware(version),
        auth_manager=auth_manager,
    )

    out["auth_required"] = rpc_result.auth_required
    if rpc_result.error:
        out["error"] = rpc_result.error
        return out

    payload = as_dict(rpc_result.payload)
    ap = as_dict(payload.get("ap"))
    sta = as_dict(payload.get("sta"))
    sta1 = as_dict(payload.get("sta1"))

    out["ap.enable"] = ap.get("enable", "")
    out["sta.enable"] = sta.get("enable", "")
    out["sta.ssid"] = sta.get("ssid", "")
    out["sta1.enable"] = sta1.get("enable", "")
    out["sta1.ssid"] = sta1.get("ssid", "")
    return out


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
            write_stdout_csv([], OUTPUT_HEADERS)
            print_status(f"No devices found in {args.target}")
            return

        total = len(rows)

        async def run_one(idx_row: tuple[int, CsvRow]) -> FlatRow:
            idx, row = idx_row
            res = await fetch_wifi_report_row(
                client,
                row,
                args.password,
                args.verbose,
                auth_manager,
            )
            label = format_device_label(res.get("ip"), res.get("name"))
            if res.get("error"):
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({res['error']})")
            else:
                vlog(
                    args.verbose,
                    f"[{idx}/{total}] {label}: ap.enable={res['ap.enable']}, "
                    f"sta.enable={res['sta.enable']} (ssid={res['sta.ssid']!r}), "
                    f"sta1.enable={res['sta1.enable']} (ssid={res['sta1.ssid']!r})",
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
    ok_count = len(results) - len(errors)
    ap_enabled = sum(1 for r in results if not r.get("error") and is_true_like(r.get("ap.enable")))
    print_status(
        f"Checked {len(results)} device(s): {ok_count} ok ({ap_enabled} AP enabled), {len(errors)} error(s)"
    )
    print_device_errors(errors)


if __name__ == "__main__":
    asyncio.run(main())
