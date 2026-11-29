#!/usr/bin/env python3
import argparse
import asyncio
import json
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
    RPC_MATTER_GET_CONFIG_PATH,
    RPC_MATTER_SET_CONFIG_PATH,
)
from common.csvio import write_stdout_csv
from common.json_utils import as_dict, is_true_like
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    fetch_supported_methods,
    get_json_with_digest_retry,
    has_rpc_method,
    is_v2_or_newer_firmware,
)
from common.targets import TargetResolutionError, load_target_devices
from common.types import CsvRow, FlatRow

OUTPUT_HEADERS = [
    "ip",
    "name",
    "matter_enabled_before",
    "matter_enabled_after",
    "set_called",
    "changed",
    "auth_required",
    "error",
]

MATTER_UNSUPPORTED_ERROR = "Matter not supported"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Check Matter support via /rpc/Shelly.ListMethods and disable Matter protocol "
            "for a device CSV file or a single device (IP address or device name) using "
            "Matter.GetConfig and Matter.SetConfig."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args(argv)
    args.password = resolve_password(args.password)
    return args


def _extract_matter_enabled(payload: Any) -> Any:
    d = as_dict(payload)
    if "enable" in d:
        return d.get("enable")
    matter = d.get("matter")
    if isinstance(matter, dict) and "enable" in matter:
        return matter.get("enable")
    return ""


async def fetch_disable_row(
    client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool,
    auth_manager: DigestAuthManager | None = None,
) -> FlatRow:
    ip = (row.get("ip") or "").strip()
    name = (row.get("name") or "").strip()
    version = (row.get("version") or "").strip()
    generation = (row.get("generation") or "").strip()

    out: FlatRow = {
        "ip": ip,
        "name": name,
        "matter_enabled_before": "",
        "matter_enabled_after": "",
        "set_called": False,
        "changed": False,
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

    if not (has_rpc_method(methods, "Matter.GetConfig") and has_rpc_method(methods, "Matter.SetConfig")):
        out["error"] = MATTER_UNSUPPORTED_ERROR
        return out

    get_url = f"http://{ip}{RPC_MATTER_GET_CONFIG_PATH}"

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
        out["error"] = f"Matter.GetConfig (before): {get_before.error}"
        return out

    enabled_before = _extract_matter_enabled(get_before.payload)
    out["matter_enabled_before"] = enabled_before

    if not is_true_like(enabled_before):
        out["matter_enabled_after"] = enabled_before
        return out

    out["set_called"] = True
    config_json = json.dumps({"enable": False}, separators=(",", ":"))
    set_url = f"http://{ip}{RPC_MATTER_SET_CONFIG_PATH}?config={quote(config_json, safe='')}"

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
        out["error"] = f"Matter.SetConfig: {set_result.error}"
        return out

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
        out["error"] = f"Matter.GetConfig (after): {get_after.error}"
        return out

    enabled_after = _extract_matter_enabled(get_after.payload)
    out["matter_enabled_after"] = enabled_after
    out["changed"] = is_true_like(enabled_before) and not is_true_like(enabled_after)
    if not out["changed"]:
        out["error"] = "Matter still enabled after SetConfig"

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
            res = await fetch_disable_row(
                client,
                row,
                args.password,
                args.verbose,
                auth_manager,
            )
            label = format_device_label(res.get("ip"), res.get("name"))
            err = res.get("error")
            if err == MATTER_UNSUPPORTED_ERROR:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {MATTER_UNSUPPORTED_ERROR}")
            elif err:
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({err})")
            elif res.get("changed"):
                vlog(args.verbose, f"[{idx}/{total}] {label}: disabled Matter")
            else:
                vlog(args.verbose, f"[{idx}/{total}] {label}: already disabled")
            return res

        results = await gather_limited(
            list(enumerate(rows, start=1)),
            run_one,
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    write_stdout_csv(results, OUTPUT_HEADERS)

    disabled_count = sum(1 for r in results if not r.get("error") and r.get("changed"))
    already_disabled_count = sum(1 for r in results if not r.get("error") and not r.get("changed"))
    unsupported_count = sum(1 for r in results if r.get("error") == MATTER_UNSUPPORTED_ERROR)
    real_errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in results
        if r.get("error") and r.get("error") != MATTER_UNSUPPORTED_ERROR
    ]

    print_status(
        f"Checked {len(results)} device(s): {disabled_count} disabled, "
        f"{already_disabled_count} already disabled, {unsupported_count} unsupported, "
        f"{len(real_errors)} error(s)"
    )
    print_device_errors(real_errors)


if __name__ == "__main__":
    asyncio.run(main())
