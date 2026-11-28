#!/usr/bin/env python3
import argparse
import asyncio
import json
from typing import Any
from urllib.parse import quote

import httpx

from common.async_utils import gather_limited
from common.cli import add_auth_args, add_timeout_args, add_verbose_arg, resolve_password
from common.constants import (
    DEFAULT_RPC_CONCURRENCY,
    DEFAULT_RPC_TIMEOUT,
    RPC_MATTER_GET_CONFIG_PATH,
    RPC_MATTER_SET_CONFIG_PATH,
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
    "matter_enabled_before",
    "matter_enabled_after",
    "set_called",
    "changed",
    "auth_required",
    "error",
]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Disable Matter protocol on devices listed in a CSV by calling "
            "Matter.GetConfig and Matter.SetConfig."
        )
    )
    p.add_argument("input_csv", help="Input CSV (e.g. devices.csv)")
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_RPC_TIMEOUT, include_split_timeouts=True)
    add_verbose_arg(p)
    args = p.parse_args()
    args.password = resolve_password(args.password)
    return args


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _extract_matter_enabled(payload: Any) -> Any:
    d = _as_dict(payload)
    if "enable" in d:
        return d.get("enable")
    matter = d.get("matter")
    if isinstance(matter, dict) and "enable" in matter:
        return matter.get("enable")
    return ""


def _is_true_like(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "on"}
    if isinstance(value, (int, float)):
        return value == 1
    return False


def _is_matter_unsupported_error(status_code: int | None, error_text: str) -> bool:
    if status_code != 404:
        return False
    lowered = error_text.lower()
    return "no handler for matter.getconfig" in lowered or lowered.startswith("http 404")


async def fetch_disable_row(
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
    get_url = f"http://{ip}{RPC_MATTER_GET_CONFIG_PATH}"

    get_before = await get_json_with_digest_retry(
        client,
        get_url,
        username,
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    out["auth_required"] = get_before.auth_required
    if get_before.error:
        if _is_matter_unsupported_error(get_before.status_code, get_before.error):
            out["error"] = "Matter not supported"
            return out
        out["error"] = f"Matter.GetConfig (before): {get_before.error}"
        return out

    enabled_before = _extract_matter_enabled(get_before.payload)
    out["matter_enabled_before"] = enabled_before

    if not _is_true_like(enabled_before):
        out["matter_enabled_after"] = enabled_before
        return out

    out["set_called"] = True
    config_json = json.dumps({"enable": False}, separators=(",", ":"))
    set_url = f"http://{ip}{RPC_MATTER_SET_CONFIG_PATH}?config={quote(config_json, safe='')}"

    set_result = await get_json_with_digest_retry(
        client,
        set_url,
        username,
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
        username,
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
    out["changed"] = _is_true_like(enabled_before) and not _is_true_like(enabled_after)
    if not out["changed"]:
        out["error"] = "Matter still enabled after SetConfig"

    return out


async def main() -> None:
    args = parse_args()

    _, rows = read_csv_rows(args.input_csv)

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.username, args.password) if args.password else None

    async with httpx.AsyncClient(timeout=timeout) as client:
        results = await gather_limited(
            rows,
            lambda row: fetch_disable_row(
                client,
                row,
                args.username,
                args.password,
                args.verbose,
                auth_manager,
            ),
            limit=DEFAULT_RPC_CONCURRENCY,
        )

    write_stdout_csv(results, OUTPUT_HEADERS)


if __name__ == "__main__":
    asyncio.run(main())
