#!/usr/bin/env python3
import argparse
import asyncio
import json
import re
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
    RPC_BLE_GET_CONFIG_PATH,
    RPC_BLE_GET_STATUS_PATH,
    RPC_KVS_GET_PATH,
    RPC_SCRIPT_GET_STATUS_PATH,
    RPC_SCRIPT_LIST_PATH,
)
from common.csvio import write_stdout_csv
from common.json_utils import as_dict, is_true_like
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import (
    DigestAuthManager,
    RpcCallResult,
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
    "ble.enable",
    "ble.rpc.enable",
    "ble.observer.enable",
    "ble.addr",
    "ble.flags",
    "ble_script.installed",
    "ble_script.running",
    "ble_script.names",
    "ble_proxy.exception_key",
    "ble_proxy.exception_value",
    "ble_proxy.compliant",
    "auth_required",
    "error",
]

BLE_UNSUPPORTED_ERROR = "BLE not supported"
BLE_SCRIPT_NAME_RE = re.compile(r"(?:^|[^a-z0-9])ble(?:$|[^a-z0-9])")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Check BLE support via /rpc/Shelly.ListMethods and collect BLE configuration, "
            "status, BLE proxy script state, and optional KVS compliance exception status "
            "for a device CSV file or a single device (IP address or device name), outputting CSV."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    p.add_argument(
        "--proxy-exception-key",
        default=None,
        help=(
            "KVS key name indicating a device is allowed to operate as a Bluetooth proxy "
            "(e.g. is_ble_proxy). If omitted, any running Bluetooth proxy is reported as non-compliant. "
            "When provided, a value of 1 or true marks a running Bluetooth proxy as compliant."
        ),
    )
    p.add_argument(
        "--non-compliant-only",
        action="store_true",
        help="Only output rows where ble_proxy.compliant is False",
    )
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args(argv)
    args.password = resolve_password(args.password)
    if args.proxy_exception_key is not None:
        args.proxy_exception_key = args.proxy_exception_key.strip() or None
    return args


def _is_ble_script_name(name: str) -> bool:
    return bool(BLE_SCRIPT_NAME_RE.search(name.strip().lower()))


def _is_proxy_exception_enabled(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true"}
    return False


def _is_kvs_key_not_found(result: RpcCallResult) -> bool:
    if result.status_code == 404:
        return True
    if not result.response_text:
        return False
    try:
        body = json.loads(result.response_text)
    except ValueError:
        return False
    return isinstance(body, dict) and body.get("code") == -105


def _format_kvs_value(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"))
    return value


async def fetch_ble_report_row(
    client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool,
    auth_manager: DigestAuthManager | None = None,
    *,
    proxy_exception_key: str | None = None,
) -> FlatRow:
    ip = (row.get("ip") or "").strip()
    name = (row.get("name") or "").strip()
    version = (row.get("version") or "").strip()
    generation = (row.get("generation") or "").strip()

    out: FlatRow = {
        "ip": ip,
        "name": name,
        "ble.enable": "",
        "ble.rpc.enable": "",
        "ble.observer.enable": "",
        "ble.addr": "",
        "ble.flags": "",
        "ble_script.installed": "",
        "ble_script.running": "",
        "ble_script.names": "",
        "ble_proxy.exception_key": proxy_exception_key or "",
        "ble_proxy.exception_value": "",
        "ble_proxy.compliant": "",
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

    if not has_rpc_method(methods, "BLE.GetConfig"):
        out["error"] = BLE_UNSUPPORTED_ERROR
        return out

    errors: list[str] = []

    config_result = await get_json_with_digest_retry(
        client,
        f"http://{ip}{RPC_BLE_GET_CONFIG_PATH}",
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or config_result.auth_required

    if config_result.error:
        errors.append(f"BLE.GetConfig: {config_result.error}")
    else:
        config = as_dict(config_result.payload)
        if "enable" in config:
            out["ble.enable"] = config.get("enable", "")
        rpc_cfg = as_dict(config.get("rpc"))
        if "enable" in rpc_cfg:
            out["ble.rpc.enable"] = rpc_cfg.get("enable", "")
        observer_cfg = as_dict(config.get("observer"))
        if "enable" in observer_cfg:
            out["ble.observer.enable"] = observer_cfg.get("enable", "")

    if has_rpc_method(methods, "BLE.GetStatus"):
        status_result = await get_json_with_digest_retry(
            client,
            f"http://{ip}{RPC_BLE_GET_STATUS_PATH}",
            password,
            verbose=verbose,
            device_id=ip,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        out["auth_required"] = out["auth_required"] or status_result.auth_required

        if status_result.error:
            errors.append(f"BLE.GetStatus: {status_result.error}")
        else:
            status = as_dict(status_result.payload)
            if "addr" in status:
                out["ble.addr"] = status.get("addr", "")
            flags = status.get("flags")
            if isinstance(flags, list):
                out["ble.flags"] = ",".join(str(flag) for flag in flags)

    script_check_ok = True
    ble_script_running = False
    if has_rpc_method(methods, "Script.List"):
        script_list_result = await get_json_with_digest_retry(
            client,
            f"http://{ip}{RPC_SCRIPT_LIST_PATH}",
            password,
            verbose=verbose,
            device_id=ip,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        out["auth_required"] = out["auth_required"] or script_list_result.auth_required

        if script_list_result.error:
            script_check_ok = False
            errors.append(f"Script.List: {script_list_result.error}")
        else:
            script_payload = as_dict(script_list_result.payload)
            raw_scripts = script_payload.get("scripts")
            scripts = [item for item in raw_scripts if isinstance(item, dict)] if isinstance(raw_scripts, list) else []
            ble_scripts = [
                item
                for item in scripts
                if isinstance(item.get("name"), str) and _is_ble_script_name(item["name"])
            ]

            out["ble_script.installed"] = bool(ble_scripts)
            out["ble_script.names"] = "; ".join(str(item["name"]) for item in ble_scripts)

            running_states: list[bool] = []
            for item in ble_scripts:
                if "running" in item:
                    running_states.append(is_true_like(item.get("running")))
                elif has_rpc_method(methods, "Script.GetStatus") and isinstance(item.get("id"), int):
                    script_id = item["id"]
                    st_res = await get_json_with_digest_retry(
                        client,
                        f"http://{ip}{RPC_SCRIPT_GET_STATUS_PATH}?id={script_id}",
                        password,
                        verbose=verbose,
                        device_id=ip,
                        use_nonce_reuse_optimization=use_nonce_opt,
                        auth_manager=auth_manager,
                    )
                    out["auth_required"] = out["auth_required"] or st_res.auth_required
                    if st_res.error:
                        script_check_ok = False
                        errors.append(f"Script.GetStatus(id={script_id}): {st_res.error}")
                    else:
                        running_states.append(is_true_like(as_dict(st_res.payload).get("running")))
                else:
                    script_check_ok = False
                    errors.append(f"Script.List: missing running flag for script {item.get('name')!r}")

            if script_check_ok:
                ble_script_running = any(running_states)
                out["ble_script.running"] = ble_script_running
    else:
        out["ble_script.installed"] = False
        out["ble_script.running"] = False

    kvs_check_ok = True
    exception_granted = False
    if proxy_exception_key:
        if has_rpc_method(methods, "KVS.Get"):
            encoded_key = quote(proxy_exception_key, safe="")
            kvs_result = await get_json_with_digest_retry(
                client,
                f"http://{ip}{RPC_KVS_GET_PATH}?key={encoded_key}",
                password,
                verbose=verbose,
                device_id=ip,
                use_nonce_reuse_optimization=use_nonce_opt,
                auth_manager=auth_manager,
            )
            out["auth_required"] = out["auth_required"] or kvs_result.auth_required

            if kvs_result.error:
                if _is_kvs_key_not_found(kvs_result):
                    vlog(verbose, f"{ip}: KVS key {proxy_exception_key!r} not found")
                else:
                    kvs_check_ok = False
                    errors.append(f"KVS.Get({proxy_exception_key}): {kvs_result.error}")
            else:
                kvs_value = as_dict(kvs_result.payload).get("value")
                out["ble_proxy.exception_value"] = _format_kvs_value(kvs_value)
                exception_granted = _is_proxy_exception_enabled(kvs_value)
        else:
            vlog(verbose, f"{ip}: KVS.Get not supported; key {proxy_exception_key!r} treated as not found")

    if script_check_ok:
        if not ble_script_running:
            out["ble_proxy.compliant"] = True
        elif not proxy_exception_key:
            out["ble_proxy.compliant"] = False
        elif kvs_check_ok:
            out["ble_proxy.compliant"] = exception_granted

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
            res = await fetch_ble_report_row(
                client,
                row,
                args.password,
                args.verbose,
                auth_manager,
                proxy_exception_key=args.proxy_exception_key,
            )
            label = format_device_label(res.get("ip"), res.get("name"))
            err = res.get("error")
            if err == BLE_UNSUPPORTED_ERROR:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {BLE_UNSUPPORTED_ERROR}")
            elif err:
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({err})")
            else:
                vlog(
                    args.verbose,
                    f"[{idx}/{total}] {label}: ble.enable={res['ble.enable']!r}, "
                    f"ble.rpc.enable={res['ble.rpc.enable']!r}, ble.flags={res['ble.flags']!r}, "
                    f"ble_script.running={res['ble_script.running']!r}, "
                    f"ble_proxy.compliant={res['ble_proxy.compliant']!r}",
                )
            return res

        all_results = await gather_limited(
            list(enumerate(rows, start=1)),
            run_one,
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    unsupported_count = sum(1 for r in all_results if r.get("error") == BLE_UNSUPPORTED_ERROR)
    real_errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in all_results
        if r.get("error") and r.get("error") != BLE_UNSUPPORTED_ERROR
    ]
    ok_count = len(all_results) - unsupported_count - len(real_errors)
    proxy_running_count = sum(
        1 for r in all_results if not r.get("error") and r.get("ble_script.running") is True
    )
    non_compliant_count = sum(
        1 for r in all_results if not r.get("error") and r.get("ble_proxy.compliant") is False
    )

    if args.non_compliant_only:
        output_results = [r for r in all_results if r.get("ble_proxy.compliant") is False]
    else:
        output_results = list(all_results)

    write_stdout_csv(output_results, OUTPUT_HEADERS)

    filter_note = f"; wrote {len(output_results)} non-compliant row(s)" if args.non_compliant_only else ""
    print_status(
        f"Checked {len(all_results)} device(s): {ok_count} ok "
        f"({proxy_running_count} BLE proxy running, {non_compliant_count} non-compliant), "
        f"{unsupported_count} unsupported, {len(real_errors)} error(s){filter_note}"
    )
    print_device_errors(real_errors)


if __name__ == "__main__":
    asyncio.run(main())
