#!/usr/bin/env python3
import argparse
import asyncio
import base64
from datetime import datetime
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any
from urllib.parse import urlparse
import zipfile

import httpx

from common.cli import add_auth_args, add_timeout_args, add_verbose_arg, resolve_password
from common.constants import (
    DEFAULT_BACKUP_CHUNK_SIZE,
    DEFAULT_BACKUP_INITIAL_WAIT,
    DEFAULT_BACKUP_POLL_INTERVAL,
    DEFAULT_BACKUP_REBOOT_DELAY_MS,
    DEFAULT_BACKUP_RPC_TIMEOUT,
    DEFAULT_BACKUP_WAIT_TIMEOUT,
    RPC_GET_STATUS_PATH,
    RPC_SHELLY_REBOOT_PATH,
    RPC_SYS_CREATE_BACKUP_PATH,
    RPC_SYS_DOWNLOAD_BACKUP_PATH,
    RPC_SYS_GET_CONFIG_PATH,
    RPC_SYS_GET_STATUS_PATH,
    SHELLY_DISCOVERY_PATH,
)
from common.rpc import (
    DigestAuthManager,
    RpcCallResult,
    build_timeout,
    get_json_with_digest_retry,
    is_v2_or_newer_firmware,
)


class BackupError(RuntimeError):
    """Raised when a device backup operation cannot complete."""


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Create, generate via reboot, and download a configuration backup archive "
            "from a single Gen2+ Shelly device using Sys.CreateBackup, Shelly.Reboot, "
            "and Sys.DownloadBackup."
        )
    )
    p.add_argument(
        "host",
        help="IP address or *.local mDNS hostname of the Shelly device (e.g. 192.168.1.50 or shellyplug.local)",
    )
    p.add_argument(
        "output_dir",
        help="Directory path where the backup .zip file will be saved",
    )
    add_auth_args(p)
    p.add_argument(
        "--encrypt",
        action="store_true",
        help=(
            "Request an AES-128 encrypted backup (Sys.CreateBackup?encrypt=true) and "
            "save the generated decryption key alongside the backup as <backup>.key"
        ),
    )
    add_timeout_args(p, default_timeout=DEFAULT_BACKUP_RPC_TIMEOUT, include_split_timeouts=True)
    p.add_argument(
        "--reboot-delay-ms",
        type=int,
        default=DEFAULT_BACKUP_REBOOT_DELAY_MS,
        help=f"Delay in milliseconds passed to Shelly.Reboot (default: {DEFAULT_BACKUP_REBOOT_DELAY_MS})",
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
        help=f"Max seconds to wait for reboot and backup creation (default: {DEFAULT_BACKUP_WAIT_TIMEOUT})",
    )
    p.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_BACKUP_CHUNK_SIZE,
        help=f"Max bytes to read per Sys.DownloadBackup call (default: {DEFAULT_BACKUP_CHUNK_SIZE})",
    )
    add_verbose_arg(p)

    args = p.parse_args()
    if args.chunk_size <= 0:
        p.error("--chunk-size must be a positive integer")
    if args.reboot_delay_ms < 0:
        p.error("--reboot-delay-ms must be >= 0")
    if args.reboot_poll_interval <= 0:
        p.error("--reboot-poll-interval must be > 0")
    if args.reboot_wait_timeout <= 0:
        p.error("--reboot-wait-timeout must be > 0")

    args.password = resolve_password(args.password)
    return args


def _normalize_host(raw_host: str) -> str:
    value = raw_host.strip()
    if "://" in value:
        parsed = urlparse(value)
        if parsed.netloc:
            value = parsed.netloc
    value = value.rstrip("/")
    if not value:
        raise BackupError("Device host/IP cannot be empty")
    return value


def _extract_rpc_error_detail(result: RpcCallResult) -> str:
    base = result.error or "unknown RPC error"
    if not result.response_text:
        return base
    try:
        body = json.loads(result.response_text)
    except ValueError:
        return base
    if isinstance(body, dict):
        msg = body.get("message")
        code = body.get("code")
        if isinstance(msg, str) and msg.strip():
            if code is not None:
                return f"{base} (code={code}: {msg.strip()})"
            return f"{base} ({msg.strip()})"
    return base


def _encode_ip_for_filename(ip_value: str) -> str:
    # Encode periods (IPv4) and colons (IPv6 fallback) as dashes, stripping zone IDs if any.
    cleaned = ip_value.split("%", 1)[0].strip()
    encoded = re.sub(r"[.:]+", "-", cleaned)
    encoded = re.sub(r"[^A-Za-z0-9_-]", "-", encoded).strip("-")
    return encoded or "unknown-ip"


def _encode_name_for_filename(name_value: str) -> str:
    # Replace spaces with underscores and sanitize filesystem-unsafe characters.
    cleaned = name_value.strip().replace(" ", "_")
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", cleaned)
    cleaned = cleaned.strip("._")
    return cleaned or "unnamed"


def build_backup_filename(ip_address: str, friendly_name: str, *, now: datetime | None = None) -> str:
    ts = (now or datetime.now()).strftime("%Y%m%d-%H%M%S")
    ip_part = _encode_ip_for_filename(ip_address)
    name_part = _encode_name_for_filename(friendly_name)
    return f"{ts}_{ip_part}_{name_part}.zip"


async def _resolve_device_ip(
    host: str,
    client: httpx.AsyncClient,
    username: str,
    password: str | None,
    *,
    verbose: bool,
    use_nonce_opt: bool,
    auth_manager: DigestAuthManager | None,
) -> str:
    # 1) Direct IP literal
    host_only = host
    if host.startswith("[") and "]" in host:
        host_only = host[1 : host.index("]")]
    elif ":" in host and host.count(":") == 1:
        host_only = host.split(":", 1)[0]

    try:
        ip_obj = ipaddress.ip_address(host_only)
        return str(ip_obj)
    except ValueError:
        pass

    # 2) Resolve hostname / *.local via OS / mDNS to IPv4 first
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host_only, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
        if infos and infos[0][4]:
            return str(infos[0][4][0])
    except OSError:
        pass

    # 3) Fallback: query Shelly.GetStatus for eth.ip or wifi.sta_ip (useful if mDNS resolved over IPv6)
    status_res = await get_json_with_digest_retry(
        client,
        f"http://{host}{RPC_GET_STATUS_PATH}",
        username,
        password,
        verbose=verbose,
        device_id=host,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    if not status_res.error and isinstance(status_res.payload, dict):
        for section_key, ip_key in (("eth", "ip"), ("wifi", "sta_ip")):
            section = status_res.payload.get(section_key)
            if isinstance(section, dict):
                candidate = section.get(ip_key)
                if isinstance(candidate, str) and candidate.strip():
                    return candidate.strip()

    # 4) Fallback to any resolved address (e.g. IPv6)
    try:
        infos_any = await loop.getaddrinfo(host_only, None, type=socket.SOCK_STREAM)
        if infos_any and infos_any[0][4]:
            return str(infos_any[0][4][0])
    except OSError:
        pass

    return host_only


async def _fetch_device_metadata(
    client: httpx.AsyncClient,
    host: str,
    username: str,
    password: str | None,
    *,
    verbose: bool,
    auth_manager: DigestAuthManager | None,
) -> dict[str, Any]:
    shelly_url = f"http://{host}{SHELLY_DISCOVERY_PATH}"
    res = await get_json_with_digest_retry(
        client,
        shelly_url,
        username,
        password,
        verbose=verbose,
        device_id=host,
        auth_manager=auth_manager,
    )
    if res.error:
        raise BackupError(f"Failed to query {shelly_url}: {_extract_rpc_error_detail(res)}")
    if not isinstance(res.payload, dict):
        raise BackupError(f"Unexpected response from {shelly_url}")

    info = res.payload
    if "gen" not in info and "type" in info:
        raise BackupError("Gen1 Shelly devices do not support Sys.CreateBackup / Sys.DownloadBackup")

    provision = info.get("provision")
    if isinstance(provision, str) and provision in {"pending", "confirmed"}:
        raise BackupError(
            f"Device provisioning state is '{provision}'; backup RPCs are only permitted "
            "once provisioning is 'complete' or 'locked'"
        )

    version = str(info.get("ver") or "").strip()
    device_id = str(info.get("id") or info.get("mac") or "").strip()
    raw_name = info.get("name")
    friendly_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else ""

    if not friendly_name:
        cfg_res = await get_json_with_digest_retry(
            client,
            f"http://{host}{RPC_SYS_GET_CONFIG_PATH}",
            username,
            password,
            verbose=verbose,
            device_id=host,
            use_nonce_reuse_optimization=is_v2_or_newer_firmware(version),
            auth_manager=auth_manager,
        )
        if not cfg_res.error and isinstance(cfg_res.payload, dict):
            dev_cfg = cfg_res.payload.get("device")
            if isinstance(dev_cfg, dict):
                cfg_name = dev_cfg.get("name")
                if isinstance(cfg_name, str) and cfg_name.strip():
                    friendly_name = cfg_name.strip()

    if not friendly_name:
        friendly_name = device_id or "unnamed"

    return {
        "device_id": device_id,
        "friendly_name": friendly_name,
        "version": version,
        "gen": info.get("gen"),
    }


async def _wait_for_post_reboot_backup(
    client: httpx.AsyncClient,
    *,
    host: str,
    username: str,
    password: str | None,
    verbose: bool,
    use_nonce_opt: bool,
    auth_manager: DigestAuthManager | None,
    prev_backup_created: Any,
    prev_uptime: int | float | None,
    initial_wait: float,
    poll_interval: float,
    wait_timeout: float,
) -> dict[str, Any]:
    if initial_wait > 0:
        if verbose:
            print(f"Waiting {initial_wait:.1f}s before polling post-reboot status...", file=sys.stderr)
        await asyncio.sleep(initial_wait)

    deadline = time.monotonic() + wait_timeout
    status_url = f"http://{host}{RPC_SYS_GET_STATUS_PATH}"
    last_error = ""

    while time.monotonic() < deadline:
        res = await get_json_with_digest_retry(
            client,
            status_url,
            username,
            password,
            verbose=verbose,
            device_id=host,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        if res.error:
            last_error = _extract_rpc_error_detail(res)
            if verbose:
                print(f"Device not ready yet ({last_error}); retrying...", file=sys.stderr)
            await asyncio.sleep(poll_interval)
            continue

        if not isinstance(res.payload, dict):
            last_error = "invalid Sys.GetStatus payload"
            await asyncio.sleep(poll_interval)
            continue

        status = res.payload
        restart_required = bool(status.get("restart_required", False))
        uptime = status.get("uptime")
        backup_info = status.get("backup")

        # Sys.CreateBackup sets restart_required=true and reboot clears it to false.
        if restart_required:
            last_error = "device has not completed reboot yet (restart_required=true)"
            if verbose:
                print(f"{last_error}; retrying...", file=sys.stderr)
            await asyncio.sleep(poll_interval)
            continue

        if isinstance(backup_info, dict):
            err_msg = backup_info.get("error")
            if isinstance(err_msg, str) and err_msg.strip():
                raise BackupError(f"Device failed to generate backup on boot: {err_msg.strip()}")

            created = backup_info.get("created")
            href = backup_info.get("href")
            has_backup = created is not None or bool(href)
            if has_backup:
                # Guard against the unlikely case where Reboot had not yet taken effect
                # and restart_required was somehow already false.
                same_created = prev_backup_created is not None and created == prev_backup_created
                uptime_not_reset = (
                    isinstance(uptime, (int, float))
                    and isinstance(prev_uptime, (int, float))
                    and uptime >= prev_uptime
                )
                if same_created and uptime_not_reset:
                    last_error = "waiting for new backup timestamp after reboot"
                else:
                    return backup_info
            else:
                last_error = "Sys.GetStatus backup object is still empty after reboot"
        else:
            last_error = "Sys.GetStatus did not report a backup object"

        if verbose:
            print(f"Post-reboot check pending ({last_error}); retrying...", file=sys.stderr)
        await asyncio.sleep(poll_interval)

    detail = f" ({last_error})" if last_error else ""
    raise BackupError(f"Timed out after {wait_timeout:.0f}s waiting for device reboot and backup readiness{detail}")


async def _download_backup_chunks(
    client: httpx.AsyncClient,
    *,
    host: str,
    username: str,
    password: str | None,
    chunk_size: int,
    verbose: bool,
    use_nonce_opt: bool,
    auth_manager: DigestAuthManager | None,
) -> bytes:
    offset = 0
    archive = bytearray()
    max_chunk_retries = 3

    while True:
        url = f"http://{host}{RPC_SYS_DOWNLOAD_BACKUP_PATH}?offset={offset}&len={chunk_size}"
        res: RpcCallResult | None = None
        for attempt in range(1, max_chunk_retries + 1):
            res = await get_json_with_digest_retry(
                client,
                url,
                username,
                password,
                verbose=verbose,
                device_id=host,
                use_nonce_reuse_optimization=use_nonce_opt,
                auth_manager=auth_manager,
            )
            if not res.error:
                break
            if attempt < max_chunk_retries:
                if verbose:
                    print(
                        f"Chunk download at offset={offset} failed (attempt {attempt}/{max_chunk_retries}: "
                        f"{_extract_rpc_error_detail(res)}); retrying...",
                        file=sys.stderr,
                    )
                await asyncio.sleep(1.5 * attempt)

        assert res is not None
        if res.error:
            raise BackupError(
                f"Sys.DownloadBackup failed at offset={offset}: {_extract_rpc_error_detail(res)}"
            )

        if not isinstance(res.payload, dict):
            raise BackupError(f"Sys.DownloadBackup returned unexpected JSON at offset={offset}")

        data_b64 = res.payload.get("data")
        left = res.payload.get("left")
        if not isinstance(data_b64, str) or not isinstance(left, int):
            raise BackupError(
                f"Sys.DownloadBackup response missing 'data' or 'left' at offset={offset}: {res.payload!r}"
            )

        try:
            chunk = base64.b64decode(data_b64, validate=True)
        except ValueError as e:
            raise BackupError(f"Invalid base64 data in Sys.DownloadBackup at offset={offset}: {e}") from e

        archive.extend(chunk)
        offset += len(chunk)

        if verbose:
            print(
                f"Downloaded chunk: {len(chunk)} bytes (total={len(archive)}, left={left})",
                file=sys.stderr,
            )

        if left <= 0:
            break
        if len(chunk) == 0:
            raise BackupError(f"Sys.DownloadBackup returned 0 bytes with {left} bytes still remaining")

    return bytes(archive)


async def backup_device(args: argparse.Namespace) -> Path:
    host = _normalize_host(args.host)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.username, args.password) if args.password else None

    async with httpx.AsyncClient(timeout=timeout) as client:
        print(f"Connecting to {host}...", file=sys.stderr)
        meta = await _fetch_device_metadata(
            client,
            host,
            args.username,
            args.password,
            verbose=args.verbose,
            auth_manager=auth_manager,
        )
        version = meta["version"]
        friendly_name = meta["friendly_name"]
        use_nonce_opt = is_v2_or_newer_firmware(version)

        device_ip = await _resolve_device_ip(
            host,
            client,
            args.username,
            args.password,
            verbose=args.verbose,
            use_nonce_opt=use_nonce_opt,
            auth_manager=auth_manager,
        )

        print(
            f"Identified device '{friendly_name}' (ip={device_ip}, fw={version or 'unknown'})",
            file=sys.stderr,
        )

        # Verify auth and record pre-backup Sys.GetStatus before initiating backup/reboot
        pre_status_res = await get_json_with_digest_retry(
            client,
            f"http://{host}{RPC_SYS_GET_STATUS_PATH}",
            args.username,
            args.password,
            verbose=args.verbose,
            device_id=host,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        if pre_status_res.error:
            raise BackupError(f"Sys.GetStatus failed: {_extract_rpc_error_detail(pre_status_res)}")

        pre_status = pre_status_res.payload if isinstance(pre_status_res.payload, dict) else {}
        pre_backup = pre_status.get("backup") if isinstance(pre_status.get("backup"), dict) else {}
        prev_backup_created = pre_backup.get("created")
        prev_uptime = pre_status.get("uptime")

        # Request backup creation (staged to be written early on next boot)
        create_url = f"http://{host}{RPC_SYS_CREATE_BACKUP_PATH}"
        if args.encrypt:
            create_url = f"{create_url}?encrypt=true"

        print("Requesting backup via Sys.CreateBackup...", file=sys.stderr)
        create_res = await get_json_with_digest_retry(
            client,
            create_url,
            args.username,
            args.password,
            verbose=args.verbose,
            device_id=host,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        if create_res.error:
            if create_res.status_code == 404:
                raise BackupError(
                    f"Sys.CreateBackup is not supported on this device/firmware (fw={version or 'unknown'}): "
                    f"{_extract_rpc_error_detail(create_res)}"
                )
            raise BackupError(f"Sys.CreateBackup failed: {_extract_rpc_error_detail(create_res)}")

        create_payload = create_res.payload if isinstance(create_res.payload, dict) else {}
        encryption_key = create_payload.get("key") if args.encrypt else None
        if args.encrypt and (not isinstance(encryption_key, str) or not encryption_key):
            raise BackupError("Encrypted backup was requested, but Sys.CreateBackup did not return a 'key'")

        # Trigger reboot so the device writes the backup archive on early boot
        reboot_url = f"http://{host}{RPC_SHELLY_REBOOT_PATH}?delay_ms={args.reboot_delay_ms}"
        print(f"Rebooting device via Shelly.Reboot (delay_ms={args.reboot_delay_ms})...", file=sys.stderr)
        reboot_res = await get_json_with_digest_retry(
            client,
            reboot_url,
            args.username,
            args.password,
            verbose=args.verbose,
            device_id=host,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        if reboot_res.error:
            raise BackupError(f"Shelly.Reboot failed: {_extract_rpc_error_detail(reboot_res)}")

        if auth_manager:
            auth_manager.reset(host)

        print("Waiting for device to reboot and generate backup...", file=sys.stderr)
        await _wait_for_post_reboot_backup(
            client,
            host=host,
            username=args.username,
            password=args.password,
            verbose=args.verbose,
            use_nonce_opt=use_nonce_opt,
            auth_manager=auth_manager,
            prev_backup_created=prev_backup_created,
            prev_uptime=prev_uptime,
            initial_wait=args.reboot_initial_wait,
            poll_interval=args.reboot_poll_interval,
            wait_timeout=args.reboot_wait_timeout,
        )

        print("Downloading backup chunks via Sys.DownloadBackup...", file=sys.stderr)
        archive_bytes = await _download_backup_chunks(
            client,
            host=host,
            username=args.username,
            password=args.password,
            chunk_size=args.chunk_size,
            verbose=args.verbose,
            use_nonce_opt=use_nonce_opt,
            auth_manager=auth_manager,
        )

    if not archive_bytes:
        raise BackupError("Downloaded backup archive is empty")
    if not zipfile.is_zipfile(io.BytesIO(archive_bytes)):
        raise BackupError("Downloaded backup data is not a valid ZIP archive")

    filename = build_backup_filename(device_ip, friendly_name)
    backup_path = output_dir / filename
    backup_path.write_bytes(archive_bytes)

    if encryption_key:
        key_path = Path(f"{backup_path}.key")
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as key_file:
            key_file.write(f"{encryption_key}\n")
        print(f"Saved encryption key to {key_path}", file=sys.stderr)

    print(f"Saved backup to {backup_path} ({len(archive_bytes)} bytes)", file=sys.stderr)
    return backup_path


async def main() -> None:
    args = parse_args()
    try:
        backup_path = await backup_device(args)
    except BackupError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    print(backup_path)


if __name__ == "__main__":
    asyncio.run(main())
