#!/usr/bin/env python3
import argparse
import asyncio
import sys
import time
from typing import Any, Optional

import httpx

from common.cli import add_auth_args, add_timeout_args, add_verbose_arg, resolve_password
from common.constants import (
    DEFAULT_RPC_CONCURRENCY,
    DEFAULT_RPC_TIMEOUT,
    RPC_CHECK_UPDATE_STABLE_PATH,
    RPC_UPDATE_STABLE_PATH,
    UPDATE_OUTPUT_HEADERS,
)
from common.csvio import read_csv_rows, write_stdout_csv
from common.rpc import (
    DigestAuthManager,
    build_timeout,
    get_json_with_digest_retry,
    is_v2_or_newer_firmware,
)
from common.types import CsvRow, UpdateResultRow


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Call /rpc/Shelly.CheckForUpdate for devices listed in a CSV file "
            "and print only devices with available updates."
        )
    )
    p.add_argument("input_csv", help="Input CSV (e.g. devices.csv)")
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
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
    args = p.parse_args()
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
    username: str,
    password: str | None,
    current_version: str,
    verbose: bool,
    auth_manager: DigestAuthManager | None,
    timeout_seconds: float,
    poll_interval: float,
    initial_wait: float,
) -> tuple[bool, Optional[str], bool, str]:
    if initial_wait > 0:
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
            username,
            password,
            verbose=verbose,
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
                    return True, None, auth_required_seen, ""
                last_available = available
                last_error = ""
            else:
                last_error = "unexpected JSON response type"

        await asyncio.sleep(poll_interval)

    if last_available is not None:
        return False, last_available, auth_required_seen, "update still reported as available"
    if last_error:
        return False, None, auth_required_seen, f"timed out waiting for device after update ({last_error})"
    return False, None, auth_required_seen, "timed out waiting for device after update"


async def fetch_update_info(
    client: httpx.AsyncClient,
    row: CsvRow,
    username: str,
    password: str | None,
    verbose: bool = False,
    auth_manager: DigestAuthManager | None = None,
    apply_update: bool = False,
    update_initial_wait: float = 10.0,
    update_poll_interval: float = 5.0,
    update_wait_timeout: float = 300.0,
) -> UpdateResultRow:
    ip = (row.get("ip") or "").strip()
    name = (row.get("name") or "").strip()
    current_version = (row.get("version") or "").strip()

    out: UpdateResultRow = {
        "ip": ip,
        "name": name,
        "current_firmware_version": current_version,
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

    check_url = f"http://{ip}{RPC_CHECK_UPDATE_STABLE_PATH}"

    check_result = await get_json_with_digest_retry(
        client,
        check_url,
        username,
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
        username,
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

    verified, remaining_available, auth_seen, wait_error = await _wait_until_post_update_checked(
        client,
        ip=ip,
        username=username,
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
    ip = result.get("ip", "")
    status = result.get("status", "")
    error = result.get("error", "")
    available = result.get("available_firmware_version", "")
    if error:
        return f"{ip}: {status} ({error})"
    if available:
        return f"{ip}: {status} (stable={available})"
    return f"{ip}: {status}"


async def main() -> None:
    args = parse_args()

    _, rows = read_csv_rows(args.input_csv)
    if not rows:
        print(f"No devices found in {args.input_csv}", file=sys.stderr)
        return

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.username, args.password) if args.password else None

    semaphore = asyncio.Semaphore(DEFAULT_RPC_CONCURRENCY)

    async def run_row(row: CsvRow) -> UpdateResultRow:
        async with semaphore:
            return await fetch_update_info(
                client,
                row,
                args.username,
                args.password,
                args.verbose,
                auth_manager,
                args.apply_update,
                args.update_initial_wait,
                args.update_poll_interval,
                args.update_wait_timeout,
            )

    results: list[UpdateResultRow] = []
    async with httpx.AsyncClient(timeout=timeout) as client:
        tasks = [asyncio.create_task(run_row(row)) for row in rows]
        total = len(tasks)
        completed = 0

        for done in asyncio.as_completed(tasks):
            result = await done
            results.append(result)
            completed += 1
            print(f"[{completed}/{total}] {_progress_line(result)}", file=sys.stderr, flush=True)

    errors = [r for r in results if r.get("error")]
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
    if output_rows:
        write_stdout_csv(output_rows, fieldnames=UPDATE_OUTPUT_HEADERS)

    if errors:
        print(f"Encountered errors for {len(errors)} device(s):", file=sys.stderr)
        for r in errors:
            ip = r.get("ip") or "(missing ip)"
            print(f"  {ip}: {r.get('error')}", file=sys.stderr)


if __name__ == "__main__":
    asyncio.run(main())
