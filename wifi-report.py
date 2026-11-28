#!/usr/bin/env python3
import argparse
import asyncio
import sys
from typing import Any

import httpx

from common.async_utils import gather_limited
from common.cli import add_auth_args, add_timeout_args, add_verbose_arg, resolve_password
from common.constants import DEFAULT_RPC_CONCURRENCY, DEFAULT_RPC_TIMEOUT, RPC_WIFI_GET_CONFIG_PATH
from common.csvio import read_csv_rows, write_stdout_csv
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    get_json_with_digest_retry,
    is_v2_or_newer_firmware,
)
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


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Read devices from CSV and call /rpc/WiFi.GetConfig for each device, "
            "reporting selected WiFi configuration fields."
        )
    )
    p.add_argument("input_csv", help="Input CSV (e.g. devices.csv)")
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args()
    args.password = resolve_password(args.password)
    return args


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


async def fetch_wifi_report_row(
    client: httpx.AsyncClient,
    row: CsvRow,
    username: str,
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
        username,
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

    payload = _as_dict(rpc_result.payload)
    ap = _as_dict(payload.get("ap"))
    sta = _as_dict(payload.get("sta"))
    sta1 = _as_dict(payload.get("sta1"))

    out["ap.enable"] = ap.get("enable", "")
    out["sta.enable"] = sta.get("enable", "")
    out["sta.ssid"] = sta.get("ssid", "")
    out["sta1.enable"] = sta1.get("enable", "")
    out["sta1.ssid"] = sta1.get("ssid", "")
    return out


async def main() -> None:
    args = parse_args()

    _, rows = read_csv_rows(args.input_csv)
    if not rows:
        print(f"No devices found in {args.input_csv}", file=sys.stderr)
        return

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.username, args.password) if args.password else None

    async with httpx.AsyncClient(timeout=timeout) as client:
        results = await gather_limited(
            rows,
            lambda row: fetch_wifi_report_row(
                client,
                row,
                args.username,
                args.password,
                args.verbose,
                auth_manager,
            ),
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    write_stdout_csv(results, OUTPUT_HEADERS)

    errors = [r for r in results if r.get("error")]
    if errors:
        print(f"Encountered errors for {len(errors)} device(s):", file=sys.stderr)
        for r in errors:
            ip = r.get("ip") or "(missing ip)"
            print(f"  {ip}: {r.get('error')}", file=sys.stderr)


if __name__ == "__main__":
    asyncio.run(main())
