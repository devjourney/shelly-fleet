#!/usr/bin/env python3
import argparse
import asyncio
import sys
import time
from typing import Any, Optional

import httpx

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
    RPC_CHECK_UPDATE_STABLE_PATH,
    RPC_UPDATE_STABLE_PATH,
    UPDATE_OUTPUT_HEADERS,
)
from common.csvio import write_stdout_csv
from common.output import format_device_label, print_device_errors, print_error, print_status, vlog
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    get_json_with_digest_retry,
    is_v2_or_newer_firmware,
)
from common.targets import TargetResolutionError, load_target_devices, probe_live_device_row
from common.types import CsvRow, UpdateResultRow


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Call /rpc/Shelly.CheckForUpdate for a device CSV file or a single device "
            "(IP address or device name) and output devices with available stable updates as CSV."
        )
    )
    add_target_arg(p)
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    p.add_argument(
        "--apply-update",
        action="store_true",
        help="Authorize and trigger Shelly.Update(stage=stable) when a stable update is available",
    )
    p.add_argument(
        "--update-initial-wait",
        type=float,
        default=10.0,
        help="Seconds to wait after Shelly.Update before polling CheckForUpdate again (default: 10.0)",
    )
    p.add_argument(
        "--update-poll-interval",
        type=float,
        default=5.0,
        help="Seconds between post-update CheckForUpdate polls (default: 5.0)",
    )
    p.add_argument(
        "--update-wait-timeout",
        type=float,
        default=300.0,
        help="Max seconds to wait for reboot + update verification (default: 300.0)",
    )
    add_verbose_arg(p)

    args = p.parse_args(argv)
    if args.update_poll_interval <= 0:
        p.error("--update-poll-interval must be > 0")
    if args.update_wait_timeout <= 0:
        p.error("--update-wait-timeout must be > 0")

    args.password = resolve_password(args.password)
    return args


def _pick_available_version(payload: dict[str, Any], current_version: str) -> Optional[str]:
    has_update = payload.get("has_update")
    if has_update is False:
        return None

    stable_info = payload.get("stable")
    if isinstance(stable_info, dict):
        value = stable_info.get("version")
        if isinstance(value, str) and value.strip():
            candidate = value.strip()
            if current_version and candidate == current_version:
                return None
            return candidate

    for key in ("new_version", "available_version", "version"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            candidate = value.strip()
            if current_version and candidate == current_version:
                return None
            return candidate

    if has_update is True:
        return "unknown"

    return None


async def _wait_until_post_update_checked(
    client: httpx.AsyncClient,
    *,
    ip: str,
    name: str,
    password: str | None,
    current_version: str,
    verbose: bool,
    auth_manager: DigestAuthManager | None,
    timeout_seconds: float,
    poll_interval: float,
    initial_wait: float,
) -> tuple[bool, Optional[str], bool, str]:
    label = format_device_label(ip, name)
    if initial_wait > 0:
        vlog(verbose, f"{label}: waiting {initial_wait:.1f}s before polling post-update status...")
        await asyncio.sleep(initial_wait)

    deadline = time.monotonic() + timeout_seconds
    auth_required_seen = False
    last_error = ""
    last_available: Optional[str] = None
    check_url = f"http://{ip}{RPC_CHECK_UPDATE_STABLE_PATH}"

    while time.monotonic() < deadline:
        rpc_result = await get_json_with_digest_retry(
            client,
            check_url,
            password,
            verbose=verbose,
            log_request=False,
            device_id=ip,
            use_nonce_reuse_optimization=is_v2_or_newer_firmware(current_version),
            auth_manager=auth_manager,
        )
        auth_required_seen = auth_required_seen or rpc_result.auth_required

        if rpc_result.error:
            last_error = rpc_result.error
        else:
            payload = rpc_result.payload
            if isinstance(payload, dict):
                available = _pick_available_version(payload, current_version)
                if available is None:
                    vlog(verbose, f"{label}: post-update check confirmed no remaining stable update")
                    return True, None, auth_required_seen, ""
                last_available = available
                last_error = f"stable={available} still reported as available"
            else:
                last_error = "unexpected JSON response type"

        vlog(verbose, f"{label}: post-update check pending ({last_error}); retrying...")
        await asyncio.sleep(poll_interval)

    if last_available is not None:
        return False, last_available, auth_required_seen, "update still reported as available"
    if last_error:
        return False, None, auth_required_seen, f"timed out waiting for device after update ({last_error})"
    return False, None, auth_required_seen, "timed out waiting for device after update"


async def fetch_update_info(
    client: httpx.AsyncClient,
    row: CsvRow,
    password: str | None,
    verbose: bool = False,
    auth_manager: DigestAuthManager | None = None,
    apply_update: bool = False,
    update_initial_wait: float = 10.0,
    update_poll_interval: float = 5.0,
    update_wait_timeout: float = 300.0,
    *,
    already_probed: bool = False,
) -> UpdateResultRow:
    ip = (row.get("ip") or "").strip()
    csv_name = (row.get("name") or "").strip()

    out: UpdateResultRow = {
        "ip": ip,
        "name": csv_name,
        "previous_firmware_version": "",
        "current_firmware_version": "",
        "available_firmware_version": "",
        "auth_required": False,
        "error": "",
        "update_requested": False,
        "update_applied": False,
        "status": "",
    }

    if not ip:
        out["error"] = "missing ip"
        out["status"] = "error"
        return out

    if already_probed:
        live_row = row
    else:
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
            out["status"] = "error"
            return out

    name = (live_row.get("name") or csv_name).strip()
    current_version = (live_row.get("version") or "").strip()
    generation = (live_row.get("generation") or "").strip()
    out["name"] = name
    out["current_firmware_version"] = current_version

    if generation.lower() == "gen1":
        out["error"] = "Shelly.CheckForUpdate not supported on Gen1 devices"
        out["status"] = "error"
        return out

    check_url = f"http://{ip}{RPC_CHECK_UPDATE_STABLE_PATH}"

    check_result = await get_json_with_digest_retry(
        client,
        check_url,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=is_v2_or_newer_firmware(current_version),
        auth_manager=auth_manager,
    )

    out["auth_required"] = check_result.auth_required
    if check_result.error:
        out["error"] = check_result.error
        out["status"] = "error"
        return out

    payload = check_result.payload
    if not isinstance(payload, dict):
        out["error"] = "unexpected JSON response type"
        out["status"] = "error"
        return out

    available_version = _pick_available_version(payload, current_version)
    if available_version is None:
        out["up_to_date"] = True
        out["status"] = "up-to-date"
        return out

    out["available_firmware_version"] = available_version
    out["up_to_date"] = False

    if not apply_update:
        out["status"] = "update-available"
        return out

    out["update_requested"] = True
    update_url = f"http://{ip}{RPC_UPDATE_STABLE_PATH}"
    update_result = await get_json_with_digest_retry(
        client,
        update_url,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=is_v2_or_newer_firmware(current_version),
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or update_result.auth_required

    if update_result.error:
        out["error"] = f"update call failed: {update_result.error}"
        out["status"] = "update-failed"
        return out

    if auth_manager:
        auth_manager.reset(ip)

    verified, remaining_available, auth_seen, wait_error = await _wait_until_post_update_checked(
        client,
        ip=ip,
        name=name,
        password=password,
        current_version=current_version,
        verbose=verbose,
        auth_manager=auth_manager,
        timeout_seconds=update_wait_timeout,
        poll_interval=update_poll_interval,
        initial_wait=update_initial_wait,
    )

    out["auth_required"] = out["auth_required"] or auth_seen
    if verified:
        out["previous_firmware_version"] = current_version
        post_row, _ = await probe_live_device_row(
            client,
            ip,
            fallback_row=live_row,
            password=password,
            verbose=verbose,
            auth_manager=auth_manager,
        )
        if post_row and post_row.get("version"):
            out["current_firmware_version"] = post_row["version"].strip()
        out["up_to_date"] = True
        out["update_applied"] = True
        out["available_firmware_version"] = ""
        out["status"] = "updated"
        return out

    out["up_to_date"] = False
    if remaining_available:
        out["available_firmware_version"] = remaining_available

    out["error"] = wait_error
    out["status"] = "update-unconfirmed"
    return out


def _progress_line(result: UpdateResultRow) -> str:
    label = format_device_label(result.get("ip"), result.get("name"))
    status = result.get("status", "")
    error = result.get("error", "")
    previous = result.get("previous_firmware_version", "")
    current = result.get("current_firmware_version", "")
    available = result.get("available_firmware_version", "")

    if error:
        return f"{label}: {status} ({error})"
    if status == "updated":
        if previous and current and previous != current:
            return f"{label}: {status} ({previous} -> {current})"
        return f"{label}: {status} (fw={current})" if current else f"{label}: {status}"
    if available:
        if current:
            return f"{label}: {status} ({current} -> {available})"
        return f"{label}: {status} (stable={available})"
    if current:
        return f"{label}: {status} (fw={current})"
    return f"{label}: {status}"


async def main() -> None:
    args = parse_args()

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.password) if args.password else None

    semaphore = asyncio.Semaphore(DEFAULT_RPC_CONCURRENCY)

    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            _, rows, is_csv = await load_target_devices(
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
            write_stdout_csv([], fieldnames=UPDATE_OUTPUT_HEADERS)
            print_status(f"No devices found in {args.target}")
            return

        async def run_indexed(idx: int, row: CsvRow) -> tuple[int, UpdateResultRow]:
            async with semaphore:
                res = await fetch_update_info(
                    client,
                    row,
                    args.password,
                    args.verbose,
                    auth_manager,
                    args.apply_update,
                    args.update_initial_wait,
                    args.update_poll_interval,
                    args.update_wait_timeout,
                    already_probed=not is_csv,
                )
                return idx, res

        indexed_results: list[tuple[int, UpdateResultRow]] = []
        tasks = [asyncio.create_task(run_indexed(idx, row)) for idx, row in enumerate(rows)]
        total = len(tasks)
        completed = 0

        for done in asyncio.as_completed(tasks):
            idx, result = await done
            indexed_results.append((idx, result))
            completed += 1
            print_status(f"[{completed}/{total}] {_progress_line(result)}")

    indexed_results.sort(key=lambda item: item[0])
    results = [res for _, res in indexed_results]

    errors = [
        (r.get("ip"), r.get("name"), str(r["error"]))
        for r in results
        if r.get("error")
    ]
    updates = [r for r in results if not r.get("error") and not r.get("up_to_date")]

    output_rows = [
        {
            "ip": r["ip"],
            "name": r["name"],
            "current_firmware_version": r["current_firmware_version"],
            "available_firmware_version": r["available_firmware_version"],
            "auth_required": r["auth_required"],
        }
        for r in updates
    ]
    write_stdout_csv(output_rows, fieldnames=UPDATE_OUTPUT_HEADERS)

    if args.apply_update:
        updated_count = sum(1 for r in results if r.get("update_applied"))
        already_current = sum(
            1 for r in results if not r.get("error") and r.get("up_to_date") and not r.get("update_applied")
        )
        print_status(
            f"Checked {len(results)} device(s): {updated_count} updated, "
            f"{already_current} up-to-date, {len(updates)} remaining, {len(errors)} error(s)"
        )
    else:
        up_to_date_count = sum(1 for r in results if not r.get("error") and r.get("up_to_date"))
        print_status(
            f"Checked {len(results)} device(s): {up_to_date_count} up-to-date, "
            f"{len(updates)} update(s) available, {len(errors)} error(s)"
        )

    print_device_errors(errors)


if __name__ == "__main__":
    asyncio.run(main())
