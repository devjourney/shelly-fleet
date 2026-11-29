#!/usr/bin/env python3
import argparse
import asyncio
import json
import sys
import time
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
    DEFAULT_BACKUP_INITIAL_WAIT,
    DEFAULT_BACKUP_POLL_INTERVAL,
    DEFAULT_BACKUP_REBOOT_DELAY_MS,
    DEFAULT_BACKUP_RPC_TIMEOUT,
    DEFAULT_BACKUP_WAIT_TIMEOUT,
    DEFAULT_RPC_CONCURRENCY,
    DEFAULT_RPC_TIMEOUT,
    RPC_CLOUD_GET_CONFIG_PATH,
    RPC_CLOUD_SET_CONFIG_PATH,
    RPC_SHELLY_REBOOT_PATH,
    RPC_SYS_GET_STATUS_PATH,
)
from common.csvio import write_stdout_csv
from common.json_utils import as_dict, is_true_like
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    extract_rpc_error_detail,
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
    "cloud_enabled_before",
    "cloud_enabled_after",
    "set_called",
    "changed",
    "restart_required",
    "rebooted",
    "auth_required",
    "error",
]

CLOUD_UNSUPPORTED_ERROR = "Cloud not supported"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Check Cloud support via /rpc/Shelly.ListMethods and disable Shelly Cloud "
            "for a device CSV file or a single device (IP address or device name) using "
            "Cloud.GetConfig, Cloud.SetConfig, and Shelly.Reboot when a restart is required."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    p.add_argument(
        "--reboot-delay-ms",
        type=int,
        default=DEFAULT_BACKUP_REBOOT_DELAY_MS,
        help=f"Delay in milliseconds passed to Shelly.Reboot when restart is required (default: {DEFAULT_BACKUP_REBOOT_DELAY_MS})",
    )
    p.add_argument(
        "--reboot-initial-wait",
        type=float,
        default=DEFAULT_BACKUP_INITIAL_WAIT,
        help=f"Seconds to wait after Shelly.Reboot before polling Sys.GetStatus (default: {DEFAULT_BACKUP_INITIAL_WAIT})",
    )
    p.add_argument(
        "--reboot-poll-interval",
        type=float,
        default=DEFAULT_BACKUP_POLL_INTERVAL,
        help=f"Seconds between post-reboot Sys.GetStatus polls (default: {DEFAULT_BACKUP_POLL_INTERVAL})",
    )
    p.add_argument(
        "--reboot-wait-timeout",
        type=float,
        default=DEFAULT_BACKUP_WAIT_TIMEOUT,
        help=f"Max seconds to wait for device reboot completion (default: {DEFAULT_BACKUP_WAIT_TIMEOUT})",
    )
    add_verbose_arg(p)

    args = p.parse_args(argv)
    if args.reboot_delay_ms < 0:
        p.error("--reboot-delay-ms must be >= 0")
    if args.reboot_initial_wait < 0:
        p.error("--reboot-initial-wait must be >= 0")
    if args.reboot_poll_interval <= 0:
        p.error("--reboot-poll-interval must be > 0")
    if args.reboot_wait_timeout <= 0:
        p.error("--reboot-wait-timeout must be > 0")

    args.password = resolve_password(args.password)
    return args


def _extract_cloud_enabled(payload: Any) -> Any:
    d = as_dict(payload)
    if "enable" in d:
        return d.get("enable")
    cloud = d.get("cloud")
    if isinstance(cloud, dict) and "enable" in cloud:
        return cloud.get("enable")
    return ""


def _build_relaxed_reboot_timeout(args: argparse.Namespace) -> httpx.Timeout:
    base = max(args.timeout, DEFAULT_BACKUP_RPC_TIMEOUT)
    connect = max(
        args.connect_timeout if args.connect_timeout is not None else args.timeout,
        DEFAULT_BACKUP_RPC_TIMEOUT,
    )
    read = max(
        args.read_timeout if args.read_timeout is not None else args.timeout,
        DEFAULT_BACKUP_RPC_TIMEOUT,
    )
    return build_timeout(base, connect=connect, read=read)


async def _wait_for_post_reboot_ready(
    client: httpx.AsyncClient,
    *,
    ip: str,
    name: str,
    password: str | None,
    verbose: bool,
    use_nonce_opt: bool,
    auth_manager: DigestAuthManager | None,
    prev_uptime: int | float | None,
    initial_wait: float,
    poll_interval: float,
    wait_timeout: float,
) -> tuple[bool, bool, str]:
    label = format_device_label(ip, name)
    if initial_wait > 0:
        vlog(verbose, f"{label}: waiting {initial_wait:.1f}s before polling post-reboot status...")
        await asyncio.sleep(initial_wait)

    deadline = time.monotonic() + wait_timeout
    status_url = f"http://{ip}{RPC_SYS_GET_STATUS_PATH}"
    auth_required_seen = False
    last_error = ""

    while time.monotonic() < deadline:
        res = await get_json_with_digest_retry(
            client,
            status_url,
            password,
            verbose=verbose,
            log_request=False,
            device_id=ip,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        auth_required_seen = auth_required_seen or res.auth_required

        if res.error:
            last_error = extract_rpc_error_detail(res)
            vlog(verbose, f"{label}: device not ready yet ({last_error}); retrying...")
            await asyncio.sleep(poll_interval)
            continue

        if not isinstance(res.payload, dict):
            last_error = "invalid Sys.GetStatus payload"
            vlog(verbose, f"{label}: {last_error}; retrying...")
            await asyncio.sleep(poll_interval)
            continue

        status = res.payload
        restart_required = bool(status.get("restart_required", False))
        uptime = status.get("uptime")

        if restart_required:
            last_error = "device has not completed reboot yet (restart_required=true)"
            vlog(verbose, f"{label}: {last_error}; retrying...")
            await asyncio.sleep(poll_interval)
            continue

        if (
            isinstance(prev_uptime, (int, float))
            and prev_uptime > 20
            and isinstance(uptime, (int, float))
            and uptime >= prev_uptime
        ):
            last_error = f"device uptime ({uptime}s) has not reset from pre-reboot ({prev_uptime}s) yet"
            vlog(verbose, f"{label}: {last_error}; retrying...")
            await asyncio.sleep(poll_interval)
            continue

        vlog(verbose, f"{label}: device back online after reboot (uptime={uptime}s)")
        return True, auth_required_seen, ""

    detail = f" ({last_error})" if last_error else ""
    return False, auth_required_seen, f"timed out after {wait_timeout:.0f}s waiting for reboot{detail}"


async def disable_cloud_on_device(
    client: httpx.AsyncClient,
    reboot_client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool,
    auth_manager: DigestAuthManager | None = None,
    *,
    reboot_delay_ms: int = DEFAULT_BACKUP_REBOOT_DELAY_MS,
    reboot_initial_wait: float = DEFAULT_BACKUP_INITIAL_WAIT,
    reboot_poll_interval: float = DEFAULT_BACKUP_POLL_INTERVAL,
    reboot_wait_timeout: float = DEFAULT_BACKUP_WAIT_TIMEOUT,
) -> FlatRow:
    ip = (row.get("ip") or "").strip()
    name = (row.get("name") or "").strip()
    version = (row.get("version") or "").strip()
    generation = (row.get("generation") or "").strip()
    label = format_device_label(ip, name)

    out: FlatRow = {
        "ip": ip,
        "name": name,
        "cloud_enabled_before": "",
        "cloud_enabled_after": "",
        "set_called": False,
        "changed": False,
        "restart_required": False,
        "rebooted": False,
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

    if not (has_rpc_method(methods, "Cloud.GetConfig") and has_rpc_method(methods, "Cloud.SetConfig")):
        out["error"] = CLOUD_UNSUPPORTED_ERROR
        return out

    get_url = f"http://{ip}{RPC_CLOUD_GET_CONFIG_PATH}"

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
        out["error"] = f"Cloud.GetConfig (before): {get_before.error}"
        return out

    enabled_before = _extract_cloud_enabled(get_before.payload)
    out["cloud_enabled_before"] = enabled_before

    if not is_true_like(enabled_before):
        out["cloud_enabled_after"] = enabled_before
        return out

    # Capture pre-change uptime (best-effort) so a subsequent reboot can be verified cleanly.
    prev_uptime: int | float | None = None
    pre_status_res = await get_json_with_digest_retry(
        client,
        f"http://{ip}{RPC_SYS_GET_STATUS_PATH}",
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or pre_status_res.auth_required
    if not pre_status_res.error and isinstance(pre_status_res.payload, dict):
        raw_uptime = pre_status_res.payload.get("uptime")
        if isinstance(raw_uptime, (int, float)):
            prev_uptime = raw_uptime

    out["set_called"] = True
    config_json = json.dumps({"enable": False}, separators=(",", ":"))
    set_url = f"http://{ip}{RPC_CLOUD_SET_CONFIG_PATH}?config={quote(config_json, safe='')}"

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
        out["error"] = f"Cloud.SetConfig: {set_result.error}"
        return out

    set_payload = as_dict(set_result.payload)
    restart_required = bool(set_payload.get("restart_required", False))
    out["restart_required"] = restart_required

    verify_client = client
    if restart_required:
        print_status(f"{label}: restart required after Cloud.SetConfig; rebooting device...")
        reboot_url = f"http://{ip}{RPC_SHELLY_REBOOT_PATH}?delay_ms={reboot_delay_ms}"
        reboot_res = await get_json_with_digest_retry(
            reboot_client,
            reboot_url,
            password,
            verbose=verbose,
            device_id=ip,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        out["auth_required"] = out["auth_required"] or reboot_res.auth_required
        if reboot_res.error:
            if reboot_res.status_code is None and isinstance(
                reboot_res.exception, (httpx.RemoteProtocolError, httpx.ReadError)
            ):
                vlog(
                    verbose,
                    f"{label}: connection closed during Shelly.Reboot (expected immediate reboot)",
                )
            else:
                out["error"] = f"Shelly.Reboot: {reboot_res.error}"
                return out

        if auth_manager:
            auth_manager.reset(ip)

        ready, auth_seen, wait_error = await _wait_for_post_reboot_ready(
            reboot_client,
            ip=ip,
            name=name,
            password=password,
            verbose=verbose,
            use_nonce_opt=use_nonce_opt,
            auth_manager=auth_manager,
            prev_uptime=prev_uptime,
            initial_wait=reboot_initial_wait,
            poll_interval=reboot_poll_interval,
            wait_timeout=reboot_wait_timeout,
        )
        out["auth_required"] = out["auth_required"] or auth_seen
        if not ready:
            out["error"] = wait_error
            return out

        out["rebooted"] = True
        verify_client = reboot_client

    get_after = await get_json_with_digest_retry(
        verify_client,
        get_url,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or get_after.auth_required
    if get_after.error:
        out["error"] = f"Cloud.GetConfig (after): {get_after.error}"
        return out

    enabled_after = _extract_cloud_enabled(get_after.payload)
    out["cloud_enabled_after"] = enabled_after
    out["changed"] = is_true_like(enabled_before) and not is_true_like(enabled_after)
    if not out["changed"]:
        out["error"] = "Cloud still enabled after Cloud.SetConfig"

    return out


async def main() -> None:
    args = parse_args()

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    reboot_timeout = _build_relaxed_reboot_timeout(args)
    auth_manager = DigestAuthManager(args.password) if args.password else None

    async with (
        httpx.AsyncClient(timeout=timeout) as client,
        httpx.AsyncClient(timeout=reboot_timeout) as reboot_client,
    ):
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
            res = await disable_cloud_on_device(
                client,
                reboot_client,
                row,
                args.password,
                args.verbose,
                auth_manager,
                reboot_delay_ms=args.reboot_delay_ms,
                reboot_initial_wait=args.reboot_initial_wait,
                reboot_poll_interval=args.reboot_poll_interval,
                reboot_wait_timeout=args.reboot_wait_timeout,
            )
            label = format_device_label(res.get("ip"), res.get("name"))
            err = res.get("error")
            if err == CLOUD_UNSUPPORTED_ERROR:
                vlog(args.verbose, f"[{idx}/{total}] {label}: {CLOUD_UNSUPPORTED_ERROR}")
            elif err:
                vlog(args.verbose, f"[{idx}/{total}] {label}: error ({err})")
            elif res.get("changed"):
                reboot_note = " (rebooted)" if res.get("rebooted") else ""
                vlog(args.verbose, f"[{idx}/{total}] {label}: disabled Cloud{reboot_note}")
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
    rebooted_count = sum(1 for r in results if not r.get("error") and r.get("rebooted"))
    already_disabled_count = sum(1 for r in results if not r.get("error") and not r.get("changed"))
    unsupported_count = sum(1 for r in results if r.get("error") == CLOUD_UNSUPPORTED_ERROR)
    real_errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in results
        if r.get("error") and r.get("error") != CLOUD_UNSUPPORTED_ERROR
    ]

    reboot_note = f" ({rebooted_count} rebooted)" if rebooted_count else ""
    print_status(
        f"Checked {len(results)} device(s): {disabled_count} disabled{reboot_note}, "
        f"{already_disabled_count} already disabled, {unsupported_count} unsupported, "
        f"{len(real_errors)} error(s)"
    )
    print_device_errors(real_errors)


if __name__ == "__main__":
    asyncio.run(main())
