#!/usr/bin/env python3
import argparse
import asyncio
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
from common.constants import (
    DEFAULT_RPC_CONCURRENCY,
    DEFAULT_RPC_TIMEOUT,
    RPC_CLOUD_GET_CONFIG_PATH,
    RPC_CLOUD_GET_STATUS_PATH,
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
    "cloud.enable",
    "cloud.server",
    "cloud.connected",
    "auth_required",
    "error",
]

CLOUD_UNSUPPORTED_ERROR = "Cloud not supported"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Check Cloud support via /rpc/Shelly.ListMethods and call /rpc/Cloud.GetConfig "
            "and /rpc/Cloud.GetStatus for a device CSV file or a single device "
            "(IP address or device name), outputting cloud status as CSV."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    p.add_argument(
        "--status-enabled-only",
        action="store_true",
        help="Only output rows where Cloud.GetStatus returns enabled=true",
    )
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args(argv)
    args.password = resolve_password(args.password)
    return args


def _extract_enabled_from_status(payload: dict[str, Any]) -> Any:
    if "enabled" in payload:
        return payload.get("enabled")
    cloud = payload.get("cloud")
    if isinstance(cloud, dict) and "enabled" in cloud:
        return cloud.get("enabled")
    return None


async def fetch_cloud_report_row(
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
        "cloud.enable": "",
        "cloud.server": "",
        "cloud.connected": "",
        "auth_required": False,
        "error": "",
        "_cloud_status_enabled": "",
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

    if not has_rpc_method(methods, "Cloud.GetConfig"):
        out["error"] = CLOUD_UNSUPPORTED_ERROR
        return out

    config_result = await get_json_with_digest_retry(
        client,
        f"http://{ip}{RPC_CLOUD_GET_CONFIG_PATH}",
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or config_result.auth_required

    errors: list[str] = []
    config_enabled: Any = ""
    if config_result.error:
        errors.append(f"Cloud.GetConfig: {config_result.error}")
    else:
        config = as_dict(config_result.payload)
        config_enabled = config.get("enable", "")
        out["cloud.enable"] = config_enabled
        out["cloud.server"] = config.get("server", "")

    if has_rpc_method(methods, "Cloud.GetStatus"):
        status_result = await get_json_with_digest_retry(
            client,
            f"http://{ip}{RPC_CLOUD_GET_STATUS_PATH}",
            password,
            verbose=verbose,
            device_id=ip,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        out["auth_required"] = out["auth_required"] or status_result.auth_required

        if status_result.error:
            errors.append(f"Cloud.GetStatus: {status_result.error}")
            out["_cloud_status_enabled"] = config_enabled
        else:
            status = as_dict(status_result.payload)
            out["cloud.connected"] = status.get("connected", "")
            status_enabled = _extract_enabled_from_status(status)
            out["_cloud_status_enabled"] = config_enabled if status_enabled is None else status_enabled
    else:
        out["_cloud_status_enabled"] = config_enabled

    if errors:
        out["error"] = " | ".join(errors)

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
            res = await fetch_cloud_report_row(
                client,
                row,
                args.password,
                args.verbose,
                auth_manager,
            )
            label = format_device_label(res.get("ip"), res.get("name"))
            err = res.get("error")
            if err == CLOUD_UNSUPPORTED_ERROR:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {CLOUD_UNSUPPORTED_ERROR}")
            elif err:
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({err})")
            else:
                vlog(
                    args.verbose,
                    f"[{idx}/{total}] {label}: cloud.enable={res['cloud.enable']}, "
                    f"cloud.connected={res['cloud.connected']}, server={res['cloud.server']!r}",
                )
            return res

        all_results = await gather_limited(
            list(enumerate(rows, start=1)),
            run_one,
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    unsupported_count = sum(1 for r in all_results if r.get("error") == CLOUD_UNSUPPORTED_ERROR)
    real_errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in all_results
        if r.get("error") and r.get("error") != CLOUD_UNSUPPORTED_ERROR
    ]
    ok_count = len(all_results) - unsupported_count - len(real_errors)
    enabled_count = sum(
        1 for r in all_results if not r.get("error") and is_true_like(r.get("_cloud_status_enabled"))
    )
    connected_count = sum(
        1 for r in all_results if not r.get("error") and is_true_like(r.get("cloud.connected"))
    )

    if args.status_enabled_only:
        output_results = [r for r in all_results if is_true_like(r.get("_cloud_status_enabled"))]
    else:
        output_results = list(all_results)

    for row in all_results:
        row.pop("_cloud_status_enabled", None)

    write_stdout_csv(output_results, OUTPUT_HEADERS)

    filter_note = f"; wrote {len(output_results)} enabled row(s)" if args.status_enabled_only else ""
    print_status(
        f"Checked {len(all_results)} device(s): {ok_count} ok "
        f"({enabled_count} cloud enabled, {connected_count} connected), "
        f"{unsupported_count} unsupported, {len(real_errors)} error(s){filter_note}"
    )
    print_device_errors(real_errors)


if __name__ == "__main__":
    asyncio.run(main())
