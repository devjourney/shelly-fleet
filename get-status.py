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
from common.constants import DEFAULT_RPC_CONCURRENCY, DEFAULT_RPC_TIMEOUT, RPC_GET_STATUS_PATH
from common.csvio import write_csv_rows, write_stdout_csv
from common.json_utils import flatten_json
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    get_json_with_digest_retry,
    is_v2_or_newer_firmware,
)
from common.targets import TargetResolutionError, load_target_devices, probe_live_device_row
from common.types import CsvRow, FlatRow


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Fetch /rpc/Shelly.GetStatus from a device CSV file or a single device "
            "(IP address or device name) and write flattened results as CSV."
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


async def fetch_status(
    client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool = False,
    auth_manager: DigestAuthManager | None = None,
    *,
    already_probed: bool = False,
) -> tuple[FlatRow, bool]:
    out: FlatRow = dict(row)

    ip = (row.get("ip") or "").strip()
    if not ip:
        out["error"] = "missing ip"
        return out, False

    live_version = (row.get("version") or "").strip()
    if not already_probed:
        live_row, probe_err = await probe_live_device_row(
            client,
            ip,
            fallback_row=row,
            password=password,
            verbose=verbose,
            auth_manager=auth_manager,
        )
        if live_row is None:
            out["error"] = probe_err
            return out, False
        live_version = live_row.get("version") or ""
        for k, v in live_row.items():
            if k in out:
                out[k] = v

    url = f"http://{ip}{RPC_GET_STATUS_PATH}"

    rpc_result = await get_json_with_digest_retry(
        client,
        url,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=is_v2_or_newer_firmware(live_version),
        auth_manager=auth_manager,
    )

    if rpc_result.error:
        out["error"] = rpc_result.error
        return out, rpc_result.auth_required

    payload = rpc_result.payload
    out.update(flatten_json(payload, "status"))
    return out, rpc_result.auth_required


async def main() -> None:
    args = parse_args()

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.password) if args.password else None

    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            input_headers, rows, is_csv = await load_target_devices(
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
            empty_headers = input_headers + (["error"] if "error" not in input_headers else [])
            if args.output_csv:
                write_csv_rows(args.output_csv, [], fieldnames=empty_headers)
                print_status(f"No devices found in {args.target}; wrote empty {args.output_csv}")
            else:
                write_stdout_csv([], fieldnames=empty_headers)
                print_status(f"No devices found in {args.target}")
            return

        total = len(rows)

        async def run_one(idx_row: tuple[int, CsvRow]) -> FlatRow:
            idx, row = idx_row
            result, auth_req = await fetch_status(
                client,
                row,
                args.password,
                args.verbose,
                auth_manager,
                already_probed=not is_csv,
            )
            label = format_device_label(result.get("ip"), result.get("name"))
            if result.get("error"):
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({result['error']})")
            else:
                status_keys = sum(1 for k in result if k.startswith("status."))
                vlog(
                    args.verbose,
                    f"[{idx}/{total}] {label}: ok ({status_keys} status fields, auth_required={auth_req})",
                )
            return result

        results = await gather_limited(
            list(enumerate(rows, start=1)),
            run_one,
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    all_keys = set(input_headers)
    for result in results:
        all_keys.update(result.keys())

    base_headers = [h for h in input_headers if h in all_keys]
    extra_headers = sorted(k for k in all_keys if k not in base_headers)
    headers = base_headers + extra_headers

    if args.output_csv:
        write_csv_rows(args.output_csv, results, fieldnames=headers)
    else:
        write_stdout_csv(results, fieldnames=headers)

    errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in results
        if r.get("error")
    ]
    ok = len(results) - len(errors)
    dest = f"; wrote {args.output_csv}" if args.output_csv else ""
    print_status(f"Checked {len(results)} device(s): {ok} ok, {len(errors)} error(s){dest}")
    print_device_errors(errors)


if __name__ == "__main__":
    asyncio.run(main())
