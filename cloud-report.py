#!/usr/bin/env python3
import argparse
import asyncio
from typing import Any

import httpx

from common.async_utils import gather_limited
from common.cli import add_auth_args, add_timeout_args, add_verbose_arg, resolve_password
from common.constants import (
    DEFAULT_RPC_CONCURRENCY,
    DEFAULT_RPC_TIMEOUT,
    RPC_CLOUD_GET_CONFIG_PATH,
    RPC_CLOUD_GET_STATUS_PATH,
)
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
    "cloud.enable",
    "cloud.server",
    "cloud.connected",
    "auth_required",
    "error",
]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Read devices from CSV and call /rpc/Cloud.GetConfig and /rpc/Cloud.GetStatus for each device."
        )
    )
    p.add_argument("input_csv", help="Input CSV (e.g. devices.csv)")
    add_auth_args(p)
    p.add_argument(
        "--status-enabled-only",
        action="store_true",
        help="Only output rows where Cloud.GetStatus returns enabled=true",
    )
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args()
    args.password = resolve_password(args.password)
    return args


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _is_true_like(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "on"}
    if isinstance(value, (int, float)):
        return value == 1
    return False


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

    config_result = await get_json_with_digest_retry(
        client,
        f"http://{ip}{RPC_CLOUD_GET_CONFIG_PATH}",
        username,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = config_result.auth_required

    status_result = await get_json_with_digest_retry(
        client,
        f"http://{ip}{RPC_CLOUD_GET_STATUS_PATH}",
        username,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = out["auth_required"] or status_result.auth_required

    errors: list[str] = []
    config_enabled: Any = ""
    if config_result.error:
        errors.append(f"Cloud.GetConfig: {config_result.error}")
    else:
        config = _as_dict(config_result.payload)
        config_enabled = config.get("enable", "")
        out["cloud.enable"] = config_enabled
        out["cloud.server"] = config.get("server", "")

    if status_result.error:
        errors.append(f"Cloud.GetStatus: {status_result.error}")
    else:
        status = _as_dict(status_result.payload)
        out["cloud.connected"] = status.get("connected", "")
        status_enabled = _extract_enabled_from_status(status)
        out["_cloud_status_enabled"] = config_enabled if status_enabled is None else status_enabled

    if errors:
        out["error"] = " | ".join(errors)

    return out


async def main() -> None:
    args = parse_args()

    _, rows = read_csv_rows(args.input_csv)

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.username, args.password) if args.password else None

    async with httpx.AsyncClient(timeout=timeout) as client:
        results = await gather_limited(
            rows,
            lambda row: fetch_cloud_report_row(
                client,
                row,
                args.username,
                args.password,
                args.verbose,
                auth_manager,
            ),
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    if args.status_enabled_only:
        results = [r for r in results if _is_true_like(r.get("_cloud_status_enabled"))]

    for row in results:
        row.pop("_cloud_status_enabled", None)

    write_stdout_csv(results, OUTPUT_HEADERS)


if __name__ == "__main__":
    asyncio.run(main())
