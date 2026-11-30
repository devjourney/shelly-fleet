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
    RPC_MQTT_GET_CONFIG_PATH,
    RPC_MQTT_GET_STATUS_PATH,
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
    "mqtt.enable",
    "mqtt.connected",
    "mqtt.server",
    "mqtt.client_id",
    "mqtt.user",
    "mqtt.topic_prefix",
    "mqtt.ssl_ca",
    "mqtt.use_client_cert",
    "mqtt.rpc_ntf",
    "mqtt.status_ntf",
    "mqtt.enable_rpc",
    "mqtt.enable_control",
    "auth_required",
    "error",
]

MQTT_UNSUPPORTED_ERROR = "MQTT not supported"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Check MQTT support via /rpc/Shelly.ListMethods and call /rpc/MQTT.GetConfig "
            "and /rpc/MQTT.GetStatus for a device CSV file or a single device "
            "(IP address or device name), outputting MQTT configuration and status as CSV."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    p.add_argument(
        "--status-disabled-only",
        action="store_true",
        help="Only output rows where MQTT is disabled",
    )
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args(argv)
    args.password = resolve_password(args.password)
    return args


def _clean_value(value: Any) -> Any:
    return "" if value is None else value


async def fetch_mqtt_report_row(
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
        "mqtt.enable": "",
        "mqtt.connected": "",
        "mqtt.server": "",
        "mqtt.client_id": "",
        "mqtt.user": "",
        "mqtt.topic_prefix": "",
        "mqtt.ssl_ca": "",
        "mqtt.use_client_cert": "",
        "mqtt.rpc_ntf": "",
        "mqtt.status_ntf": "",
        "mqtt.enable_rpc": "",
        "mqtt.enable_control": "",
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

    if not has_rpc_method(methods, "MQTT.GetConfig"):
        out["error"] = MQTT_UNSUPPORTED_ERROR
        return out

    errors: list[str] = []

    config_result = await get_json_with_digest_retry(
        client,
        f"http://{ip}{RPC_MQTT_GET_CONFIG_PATH}",
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or config_result.auth_required

    if config_result.error:
        errors.append(f"MQTT.GetConfig: {config_result.error}")
    else:
        config = as_dict(config_result.payload)
        out["mqtt.enable"] = _clean_value(config.get("enable"))
        out["mqtt.server"] = _clean_value(config.get("server"))
        out["mqtt.client_id"] = _clean_value(config.get("client_id"))
        out["mqtt.user"] = _clean_value(config.get("user"))
        out["mqtt.topic_prefix"] = _clean_value(config.get("topic_prefix"))
        out["mqtt.ssl_ca"] = _clean_value(config.get("ssl_ca"))
        out["mqtt.use_client_cert"] = _clean_value(config.get("use_client_cert"))
        out["mqtt.rpc_ntf"] = _clean_value(config.get("rpc_ntf"))
        out["mqtt.status_ntf"] = _clean_value(config.get("status_ntf"))
        out["mqtt.enable_rpc"] = _clean_value(config.get("enable_rpc"))
        out["mqtt.enable_control"] = _clean_value(config.get("enable_control"))

    if has_rpc_method(methods, "MQTT.GetStatus"):
        status_result = await get_json_with_digest_retry(
            client,
            f"http://{ip}{RPC_MQTT_GET_STATUS_PATH}",
            password,
            verbose=verbose,
            device_id=ip,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        out["auth_required"] = out["auth_required"] or status_result.auth_required

        if status_result.error:
            errors.append(f"MQTT.GetStatus: {status_result.error}")
        else:
            status = as_dict(status_result.payload)
            out["mqtt.connected"] = _clean_value(status.get("connected"))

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
            res = await fetch_mqtt_report_row(
                client,
                row,
                args.password,
                args.verbose,
                auth_manager,
            )
            label = format_device_label(res.get("ip"), res.get("name"))
            err = res.get("error")
            if err == MQTT_UNSUPPORTED_ERROR:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {MQTT_UNSUPPORTED_ERROR}")
            elif err:
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({err})")
            else:
                vlog(
                    args.verbose,
                    f"[{idx}/{total}] {label}: mqtt.enable={res['mqtt.enable']!r}, "
                    f"mqtt.connected={res['mqtt.connected']!r}, server={res['mqtt.server']!r}, "
                    f"topic_prefix={res['mqtt.topic_prefix']!r}",
                )
            return res

        all_results = await gather_limited(
            list(enumerate(rows, start=1)),
            run_one,
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    unsupported_count = sum(1 for r in all_results if r.get("error") == MQTT_UNSUPPORTED_ERROR)
    real_errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in all_results
        if r.get("error") and r.get("error") != MQTT_UNSUPPORTED_ERROR
    ]
    ok_count = len(all_results) - unsupported_count - len(real_errors)
    enabled_count = sum(
        1 for r in all_results if not r.get("error") and is_true_like(r.get("mqtt.enable"))
    )
    connected_count = sum(
        1 for r in all_results if not r.get("error") and is_true_like(r.get("mqtt.connected"))
    )

    if args.status_disabled_only:
        output_results = [
            r
            for r in all_results
            if r.get("mqtt.enable") != "" and not is_true_like(r.get("mqtt.enable"))
        ]
    else:
        output_results = list(all_results)

    write_stdout_csv(output_results, OUTPUT_HEADERS)

    filter_note = f"; wrote {len(output_results)} disabled row(s)" if args.status_disabled_only else ""
    print_status(
        f"Checked {len(all_results)} device(s): {ok_count} ok "
        f"({enabled_count} mqtt enabled, {connected_count} connected), "
        f"{unsupported_count} unsupported, {len(real_errors)} error(s){filter_note}"
    )
    print_device_errors(real_errors)


if __name__ == "__main__":
    asyncio.run(main())
