#!/usr/bin/env python3
import argparse
import asyncio
import sys

import httpx

from common.async_utils import gather_limited
from common.cli import add_auth_args, add_timeout_args, add_verbose_arg, resolve_password
from common.constants import DEFAULT_RPC_CONCURRENCY, DEFAULT_RPC_TIMEOUT, RPC_GET_STATUS_PATH
from common.csvio import read_csv_rows, write_csv_rows
from common.json_utils import flatten_json
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    get_json_with_digest_retry,
    is_v2_or_newer_firmware,
)
from common.types import CsvRow, FlatRow


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Fetch /rpc/Shelly.GetStatus from devices listed in a CSV file "
            "(such as output from scan-subnet.py) and write flattened results to CSV."
        )
    )
    p.add_argument("input_csv", help="Input CSV (e.g. devices.csv)")
    p.add_argument("output_csv", help="Output CSV file")
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT)
    add_verbose_arg(p)
    args = p.parse_args()
    args.password = resolve_password(args.password)
    return args


async def fetch_status(
    client: httpx.AsyncClient,
    row: CsvRow,
    username: str,
    password: str | None,
    verbose: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> FlatRow:
    out: FlatRow = dict(row)

    ip = (row.get("ip") or "").strip()
    if not ip:
        out["error"] = "missing ip"
        return out

    url = f"http://{ip}{RPC_GET_STATUS_PATH}"

    rpc_result = await get_json_with_digest_retry(
        client,
        url,
        username,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=is_v2_or_newer_firmware((row.get("version") or "").strip()),
        auth_manager=auth_manager,
    )

    if rpc_result.error:
        out["error"] = rpc_result.error
        return out

    payload = rpc_result.payload
    out.update(flatten_json(payload, "status"))
    return out


async def main() -> None:
    args = parse_args()

    input_headers, rows = read_csv_rows(args.input_csv)

    if not rows:
        write_csv_rows(args.output_csv, [], fieldnames=input_headers + ["error"])
        print(f"No devices found in {args.input_csv}; wrote empty {args.output_csv}", file=sys.stderr)
        return

    timeout = build_timeout(args.timeout)
    auth_manager = DigestAuthManager(args.username, args.password) if args.password else None
    async with httpx.AsyncClient(timeout=timeout) as client:
        results = await gather_limited(
            rows,
            lambda row: fetch_status(
                client,
                row,
                args.username,
                args.password,
                args.verbose,
                auth_manager,
            ),
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    all_keys = set(input_headers)
    for result in results:
        all_keys.update(result.keys())

    base_headers = [h for h in input_headers if h in all_keys]
    extra_headers = sorted(k for k in all_keys if k not in base_headers)
    headers = base_headers + extra_headers

    write_csv_rows(args.output_csv, results, fieldnames=headers)

    ok = sum(1 for r in results if not r.get("error"))
    print(f"Wrote {len(results)} rows to {args.output_csv} ({ok} successful)", file=sys.stderr)


if __name__ == "__main__":
    asyncio.run(main())
