#!/usr/bin/env python3
import argparse
import asyncio
import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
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
    DEFAULT_BACKUP_RPC_TIMEOUT,
    DEFAULT_BACKUP_WAIT_TIMEOUT,
    RPC_SHELLY_SET_AUTH_PATH,
    RPC_SYS_GET_CONFIG_PATH,
    RPC_SYS_GET_STATUS_PATH,
    RPC_SYS_RESTORE_BACKUP_PATH,
    RPC_SYS_UPLOAD_BACKUP_PATH,
    SHELLY_DISCOVERY_PATH,
)
from common.rpc import (
    DigestAuthManager,
    RpcCallResult,
    build_timeout,
    get_json_with_digest_retry,
    is_v2_or_newer_firmware,
    post_json_with_digest_retry,
)


class RestoreError(RuntimeError):
    """Raised when a device backup restoration cannot complete."""


@dataclass
class LocalBackupBundle:
    zip_path: Path
    archive_bytes: bytes
    manifest: dict[str, Any]
    encrypted: bool
    key_path: Path
    decryption_key: str | None
    has_auth: bool = False
    source_auth_realm: str | None = None
    source_auth_ha1: str | None = None


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Validate, upload, and restore a Shelly Gen2+ backup .zip archive to a target "
            "device using Sys.UploadBackup and Sys.RestoreBackup."
        )
    )
    p.add_argument(
        "host",
        help="IP address or *.local mDNS hostname of the target Shelly device (e.g. 192.168.1.50 or shelly.local)",
    )
    p.add_argument(
        "backup_zip",
        help="Path to the backup .zip archive to restore (key file <backup_zip>.key is inferred when encrypted)",
    )
    add_auth_args(p)
    add_timeout_args(p, default_timeout=DEFAULT_BACKUP_RPC_TIMEOUT, include_split_timeouts=True)
    p.add_argument(
        "--reboot-initial-wait",
        type=float,
        default=DEFAULT_BACKUP_INITIAL_WAIT,
        help=f"Seconds to wait after Sys.RestoreBackup before polling device status (default: {DEFAULT_BACKUP_INITIAL_WAIT})",
    )
    p.add_argument(
        "--reboot-poll-interval",
        type=float,
        default=DEFAULT_BACKUP_POLL_INTERVAL,
        help=f"Seconds between post-restore status polls (default: {DEFAULT_BACKUP_POLL_INTERVAL})",
    )
    p.add_argument(
        "--reboot-wait-timeout",
        type=float,
        default=DEFAULT_BACKUP_WAIT_TIMEOUT,
        help=f"Max seconds to wait for device reboot after restore (default: {DEFAULT_BACKUP_WAIT_TIMEOUT})",
    )
    p.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_BACKUP_CHUNK_SIZE,
        help=f"Max raw bytes to send per Sys.UploadBackup call (default: {DEFAULT_BACKUP_CHUNK_SIZE})",
    )
    add_verbose_arg(p)

    args = p.parse_args()
    if args.chunk_size <= 0:
        p.error("--chunk-size must be a positive integer")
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
        raise RestoreError("Device host/IP cannot be empty")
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


def infer_key_file_path(zip_path: Path) -> Path:
    return Path(f"{zip_path}.key")


def inspect_local_backup(zip_path: Path) -> LocalBackupBundle:
    if not zip_path.exists():
        raise RestoreError(f"Backup ZIP file not found: {zip_path}")
    if not zip_path.is_file():
        raise RestoreError(f"Backup path is not a regular file: {zip_path}")

    archive_bytes = zip_path.read_bytes()
    if not archive_bytes:
        raise RestoreError(f"Backup ZIP file is empty: {zip_path}")

    if not zipfile.is_zipfile(zip_path):
        raise RestoreError(f"File is not a valid ZIP archive: {zip_path}")

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if not infos:
                raise RestoreError(f"Backup ZIP archive contains no files: {zip_path}")

            names = {info.filename for info in infos}
            if "manifest.json" not in names:
                raise RestoreError(
                    f"Archive '{zip_path}' is missing 'manifest.json' and does not appear to be a Shelly backup"
                )

            try:
                manifest_raw = zf.read("manifest.json")
                manifest = json.loads(manifest_raw.decode("utf-8"))
            except (KeyError, UnicodeDecodeError, ValueError, RuntimeError) as e:
                raise RestoreError(f"Failed to read 'manifest.json' from '{zip_path}': {e}") from e

            if not isinstance(manifest, dict):
                raise RestoreError(f"Invalid 'manifest.json' structure in '{zip_path}'")

            # Determine whether the backup requires a decryption key using both:
            # 1) manifest.json 'encrypt' boolean
            # 2) ZIP member general-purpose bit flag 0x1 (encrypted entry bit)
            manifest_encrypt = bool(manifest.get("encrypt", False))
            entries_have_encrypt_flag = any(
                (info.flag_bits & 0x1) != 0 for info in infos if info.filename != "manifest.json"
            )
            encrypted = manifest_encrypt or entries_have_encrypt_flag
            has_auth = any(info.filename == "passwd256" and info.file_size > 0 for info in infos)
            source_auth_realm: str | None = None
            source_auth_ha1: str | None = None

            if not encrypted:
                bad_entry = zf.testzip()
                if bad_entry is not None:
                    raise RestoreError(f"Corrupted entry '{bad_entry}' in backup archive '{zip_path}'")
                if has_auth:
                    try:
                        passwd_text = zf.read("passwd256").decode("utf-8").strip()
                        parts = passwd_text.split(":")
                        if len(parts) >= 3 and parts[1] and parts[2]:
                            source_auth_realm = parts[1]
                            source_auth_ha1 = parts[2]
                    except (KeyError, UnicodeDecodeError, RuntimeError):
                        pass
    except zipfile.BadZipFile as e:
        raise RestoreError(f"Corrupted ZIP archive '{zip_path}': {e}") from e

    key_path = infer_key_file_path(zip_path)
    decryption_key: str | None = None

    if encrypted:
        if not key_path.exists():
            raise RestoreError(
                f"Backup archive '{zip_path}' is encrypted, so decryption key file '{key_path}' "
                "must exist, but it was not found"
            )
        if not key_path.is_file():
            raise RestoreError(f"Expected key file '{key_path}' is not a regular file")
        try:
            decryption_key = key_path.read_text(encoding="utf-8").strip()
        except OSError as e:
            raise RestoreError(f"Failed to read decryption key file '{key_path}': {e}") from e
        if not decryption_key:
            raise RestoreError(
                f"Backup archive '{zip_path}' is encrypted, but key file '{key_path}' is empty"
            )
    elif key_path.exists():
        print(
            f"Note: Backup '{zip_path}' is unencrypted; ignoring existing '{key_path}'",
            file=sys.stderr,
        )

    return LocalBackupBundle(
        zip_path=zip_path,
        archive_bytes=archive_bytes,
        manifest=manifest,
        encrypted=encrypted,
        key_path=key_path,
        decryption_key=decryption_key,
        has_auth=has_auth,
        source_auth_realm=source_auth_realm,
        source_auth_ha1=source_auth_ha1,
    )


def _parse_semver_tuple(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    match = re.match(r"\s*(\d+)\.(\d+)(?:\.(\d+))?", version)
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    return (major, minor, patch)


def verify_backup_compatibility(
    manifest: dict[str, Any],
    target_info: dict[str, Any],
    *,
    stage: str = "pre-upload",
) -> None:
    if "gen" not in target_info and "type" in target_info:
        raise RestoreError("Gen1 Shelly devices do not support Sys.UploadBackup / Sys.RestoreBackup")

    backup_model = str(manifest.get("model") or "").strip()
    target_model = str(target_info.get("model") or "").strip()
    backup_app = str(manifest.get("app_name") or "").strip()
    target_app = str(target_info.get("app") or "").strip()
    backup_fw = str(manifest.get("fw_ver") or "").strip()
    target_fw = str(target_info.get("ver") or "").strip()

    if backup_model and target_model and backup_model != target_model:
        raise RestoreError(
            f"Incompatible device model ({stage}): backup is for model '{backup_model}' "
            f"(app='{backup_app or 'unknown'}'), but target device is model '{target_model}' "
            f"(app='{target_app or 'unknown'}')"
        )

    if backup_app and target_app and backup_app != target_app:
        raise RestoreError(
            f"Incompatible firmware application ({stage}): backup is from app '{backup_app}', "
            f"but target device runs app '{target_app}'"
        )

    backup_ver_tuple = _parse_semver_tuple(backup_fw)
    target_ver_tuple = _parse_semver_tuple(target_fw)
    if backup_ver_tuple is not None and target_ver_tuple is not None:
        if target_ver_tuple < backup_ver_tuple:
            raise RestoreError(
                f"Incompatible firmware version ({stage}): backup was created on firmware "
                f"'{backup_fw}', which is newer than target device firmware '{target_fw}'. "
                "Update the target device firmware before restoring."
            )
        if stage == "pre-upload" and target_ver_tuple > backup_ver_tuple:
            print(
                f"Note: Backup firmware version ({backup_fw}) is older than target firmware ({target_fw}); "
                "continuing with compatible forward restore.",
                file=sys.stderr,
            )


async def _fetch_target_shelly_info(
    client: httpx.AsyncClient,
    host: str,
    username: str,
    password: str | None,
    *,
    verbose: bool,
    auth_manager: DigestAuthManager | None,
) -> dict[str, Any]:
    url = f"http://{host}{SHELLY_DISCOVERY_PATH}"
    res = await get_json_with_digest_retry(
        client,
        url,
        username,
        password,
        verbose=verbose,
        device_id=host,
        auth_manager=auth_manager,
    )
    if res.error:
        raise RestoreError(f"Failed to query {url}: {_extract_rpc_error_detail(res)}")
    if not isinstance(res.payload, dict):
        raise RestoreError(f"Unexpected response from {url}")
    return res.payload


async def _upload_backup_archive(
    client: httpx.AsyncClient,
    *,
    host: str,
    archive_bytes: bytes,
    chunk_size: int,
    username: str,
    password: str | None,
    verbose: bool,
    use_nonce_opt: bool,
    auth_manager: DigestAuthManager | None,
) -> dict[str, Any]:
    url = f"http://{host}{RPC_SYS_UPLOAD_BACKUP_PATH}"
    total_len = len(archive_bytes)
    max_session_attempts = 2

    for session_attempt in range(1, max_session_attempts + 1):
        offset = 0
        transient_failure: RpcCallResult | None = None

        while offset < total_len:
            raw_chunk = archive_bytes[offset : offset + chunk_size]
            next_offset = offset + len(raw_chunk)
            is_final = next_offset >= total_len
            payload = {
                "offset": offset,
                "data": base64.b64encode(raw_chunk).decode("ascii"),
                "final": is_final,
            }

            res = await post_json_with_digest_retry(
                client,
                url,
                payload,
                username,
                password,
                verbose=verbose,
                device_id=host,
                use_nonce_reuse_optimization=use_nonce_opt,
                auth_manager=auth_manager,
            )
            if res.error:
                if res.status_code == 404:
                    raise RestoreError(
                        f"Sys.UploadBackup is not supported on target device: {_extract_rpc_error_detail(res)}"
                    )
                if res.status_code in {400, 401, 403, 412}:
                    raise RestoreError(
                        f"Sys.UploadBackup rejected at offset={offset}: {_extract_rpc_error_detail(res)}"
                    )
                transient_failure = res
                break

            if verbose:
                print(
                    f"Uploaded chunk: {len(raw_chunk)} bytes (offset={offset}, "
                    f"sent={next_offset}/{total_len}, final={is_final})",
                    file=sys.stderr,
                )

            if is_final:
                if not isinstance(res.payload, dict) or not isinstance(res.payload.get("manifest"), dict):
                    raise RestoreError(
                        f"Sys.UploadBackup final chunk did not return a manifest object: {res.payload!r}"
                    )
                return res.payload["manifest"]

            offset = next_offset

        assert transient_failure is not None
        if session_attempt < max_session_attempts:
            print(
                f"Upload interrupted ({_extract_rpc_error_detail(transient_failure)}); "
                "restarting Sys.UploadBackup session from offset=0...",
                file=sys.stderr,
            )
            await asyncio.sleep(2.0)
        else:
            raise RestoreError(
                f"Sys.UploadBackup failed: {_extract_rpc_error_detail(transient_failure)}"
            )

    raise RestoreError("Sys.UploadBackup failed unexpectedly")


async def _wait_for_post_restore_online(
    client: httpx.AsyncClient,
    *,
    host: str,
    username: str,
    password: str | None,
    verbose: bool,
    use_nonce_opt: bool,
    auth_manager: DigestAuthManager | None,
    prev_uptime: int | float | None,
    initial_wait: float,
    poll_interval: float,
    wait_timeout: float,
) -> dict[str, Any]:
    if initial_wait > 0:
        if verbose:
            print(f"Waiting {initial_wait:.1f}s for device to wipe, restore, and reboot...", file=sys.stderr)
        await asyncio.sleep(initial_wait)

    deadline = time.monotonic() + wait_timeout
    shelly_url = f"http://{host}{SHELLY_DISCOVERY_PATH}"
    status_url = f"http://{host}{RPC_SYS_GET_STATUS_PATH}"
    last_error = ""

    while time.monotonic() < deadline:
        shelly_res = await get_json_with_digest_retry(
            client,
            shelly_url,
            username,
            password,
            verbose=verbose,
            device_id=host,
            auth_manager=auth_manager,
        )
        if shelly_res.error or not isinstance(shelly_res.payload, dict):
            last_error = _extract_rpc_error_detail(shelly_res) if shelly_res.error else "invalid /shelly response"
            if verbose:
                print(f"Device not back online yet ({last_error}); retrying...", file=sys.stderr)
            await asyncio.sleep(poll_interval)
            continue

        status_res = await get_json_with_digest_retry(
            client,
            status_url,
            username,
            password,
            verbose=verbose,
            device_id=host,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        if status_res.error:
            # If the restored backup has a different password than the pre-restore device,
            # /shelly is still accessible (unauthenticated) while Sys.GetStatus returns 401.
            if status_res.status_code == 401:
                print(
                    "Note: Device is back online, but restored credentials differ from supplied password.",
                    file=sys.stderr,
                )
                return shelly_res.payload

            last_error = _extract_rpc_error_detail(status_res)
            if verbose:
                print(f"Sys.GetStatus not ready yet ({last_error}); retrying...", file=sys.stderr)
            await asyncio.sleep(poll_interval)
            continue

        status_payload = status_res.payload if isinstance(status_res.payload, dict) else {}
        uptime = status_payload.get("uptime")
        if (
            isinstance(prev_uptime, (int, float))
            and prev_uptime > 20
            and isinstance(uptime, (int, float))
            and uptime >= prev_uptime
        ):
            last_error = f"device uptime ({uptime}s) has not reset from pre-restore ({prev_uptime}s) yet"
            if verbose:
                print(f"{last_error}; retrying...", file=sys.stderr)
            await asyncio.sleep(poll_interval)
            continue

        return shelly_res.payload

    detail = f" ({last_error})" if last_error else ""
    raise RestoreError(f"Timed out after {wait_timeout:.0f}s waiting for device after restore{detail}")


async def _reconcile_post_restore_auth_domain(
    client: httpx.AsyncClient,
    *,
    host: str,
    post_info: dict[str, Any],
    username: str,
    password: str | None,
    verbose: bool,
    use_nonce_opt: bool,
    auth_manager: DigestAuthManager | None,
) -> tuple[dict[str, Any], bool]:
    device_id = str(post_info.get("id") or "").strip()
    auth_en = bool(post_info.get("auth_en", False))
    auth_domain = str(post_info.get("auth_domain") or "").strip()

    if not auth_en or not device_id or not auth_domain or auth_domain == device_id:
        return post_info, False

    print(
        f"Detected cross-device auth_domain mismatch (auth_domain='{auth_domain}' != id='{device_id}'); "
        "re-keying authentication realm via Shelly.SetAuth...",
        file=sys.stderr,
    )

    if not password:
        raise RestoreError(
            f"Restored device has auth_domain='{auth_domain}' != id='{device_id}', "
            "but no --password or SHELLY_PWD is available to re-key Shelly.SetAuth"
        )

    # Shelly.SetAuth requires user='admin' and realm=<target device id>
    ha1 = hashlib.sha256(f"admin:{device_id}:{password}".encode("utf-8")).hexdigest()
    set_auth_res = await post_json_with_digest_retry(
        client,
        f"http://{host}{RPC_SHELLY_SET_AUTH_PATH}",
        {"user": "admin", "realm": device_id, "ha1": ha1},
        username,
        password,
        verbose=verbose,
        device_id=host,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    if set_auth_res.error:
        if set_auth_res.status_code == 401:
            raise RestoreError(
                f"Restored backup has auth_domain='{auth_domain}' != id='{device_id}', and "
                "supplied --password / SHELLY_PWD was rejected when calling Shelly.SetAuth"
            )
        raise RestoreError(f"Shelly.SetAuth failed while updating auth_domain: {_extract_rpc_error_detail(set_auth_res)}")

    if auth_manager:
        auth_manager.reset(host)

    refreshed_info = await _fetch_target_shelly_info(
        client,
        host,
        username,
        password,
        verbose=verbose,
        auth_manager=auth_manager,
    )
    updated_domain = str(refreshed_info.get("auth_domain") or "").strip()
    if updated_domain != device_id:
        raise RestoreError(
            f"Shelly.SetAuth completed, but /shelly still reports auth_domain='{updated_domain}' "
            f"(expected '{device_id}')"
        )

    verify_res = await get_json_with_digest_retry(
        client,
        f"http://{host}{RPC_SYS_GET_STATUS_PATH}",
        username,
        password,
        verbose=verbose,
        device_id=host,
        use_nonce_reuse_optimization=use_nonce_opt,
        auth_manager=auth_manager,
    )
    if verify_res.error:
        raise RestoreError(
            f"Failed to verify authenticated RPC access after Shelly.SetAuth: {_extract_rpc_error_detail(verify_res)}"
        )

    print(f"Updated auth_domain to match target device id '{device_id}'", file=sys.stderr)
    return refreshed_info, True


async def restore_device(args: argparse.Namespace) -> dict[str, Any]:
    host = _normalize_host(args.host)
    zip_path = Path(args.backup_zip)

    # 1) Local archive + inferred key file validation before touching the network
    bundle = inspect_local_backup(zip_path)
    manifest_name = str(bundle.manifest.get("device_name") or "").strip()
    manifest_model = str(bundle.manifest.get("model") or "unknown").strip()
    manifest_app = str(bundle.manifest.get("app_name") or "unknown").strip()
    manifest_fw = str(bundle.manifest.get("fw_ver") or "unknown").strip()

    enc_desc = f"encrypted (key: {bundle.key_path})" if bundle.encrypted else "unencrypted"
    print(
        f"Validated local backup '{bundle.zip_path}' ({len(bundle.archive_bytes)} bytes, {enc_desc}; "
        f"source name='{manifest_name}', model={manifest_model}, app={manifest_app}, fw={manifest_fw})",
        file=sys.stderr,
    )

    timeout = build_timeout(args.timeout, connect=args.connect_timeout, read=args.read_timeout)
    auth_manager = DigestAuthManager(args.username, args.password) if args.password else None

    async with httpx.AsyncClient(timeout=timeout) as client:
        # 2) Query target device and verify hardware/app/firmware compatibility
        print(f"Connecting to target device {host}...", file=sys.stderr)
        target_info = await _fetch_target_shelly_info(
            client,
            host,
            args.username,
            args.password,
            verbose=args.verbose,
            auth_manager=auth_manager,
        )
        verify_backup_compatibility(bundle.manifest, target_info, stage="pre-upload")

        target_id = str(target_info.get("id") or "").strip()
        target_version = str(target_info.get("ver") or "").strip()
        target_name_before = str(target_info.get("name") or target_id).strip()
        use_nonce_opt = is_v2_or_newer_firmware(target_version)

        if bundle.has_auth:
            if not args.password:
                raise RestoreError(
                    "Backup archive has authentication enabled ('passwd256' present); "
                    "provide --password or set SHELLY_PWD so post-restore access and "
                    "cross-device auth_domain re-keying can succeed"
                )
            if (
                bundle.source_auth_realm
                and bundle.source_auth_ha1
                and target_id
                and bundle.source_auth_realm != target_id
            ):
                expected_source_ha1 = hashlib.sha256(
                    f"admin:{bundle.source_auth_realm}:{args.password}".encode("utf-8")
                ).hexdigest()
                if expected_source_ha1.lower() != bundle.source_auth_ha1.lower():
                    raise RestoreError(
                        f"Cross-device restore detected (source='{bundle.source_auth_realm}', "
                        f"target='{target_id}'), and supplied password does not match the backup's "
                        "authentication credentials; aborting to prevent Web UI lockout"
                    )

        print(
            f"Target device '{target_name_before}' is compatible "
            f"(model={target_info.get('model')}, app={target_info.get('app')}, fw={target_version})",
            file=sys.stderr,
        )

        # 3) Verify authentication and capture pre-restore uptime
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
            raise RestoreError(f"Sys.GetStatus failed: {_extract_rpc_error_detail(pre_status_res)}")
        pre_status = pre_status_res.payload if isinstance(pre_status_res.payload, dict) else {}
        prev_uptime = pre_status.get("uptime")

        # 4) Upload backup archive in chunks via Sys.UploadBackup
        print(f"Uploading backup archive via Sys.UploadBackup ({len(bundle.archive_bytes)} bytes)...", file=sys.stderr)
        uploaded_manifest = await _upload_backup_archive(
            client,
            host=host,
            archive_bytes=bundle.archive_bytes,
            chunk_size=args.chunk_size,
            username=args.username,
            password=args.password,
            verbose=args.verbose,
            use_nonce_opt=use_nonce_opt,
            auth_manager=auth_manager,
        )

        # Re-verify compatibility and encryption requirements against the device-extracted manifest
        verify_backup_compatibility(uploaded_manifest, target_info, stage="post-upload")
        server_requires_key = bool(uploaded_manifest.get("encrypt", False))
        if server_requires_key and not bundle.decryption_key:
            raise RestoreError(
                f"Device reported uploaded archive as encrypted, but key file '{bundle.key_path}' was not loaded"
            )

        # 5) Trigger Sys.RestoreBackup (device wipes filesystem, extracts archive, and reboots immediately)
        restore_params: dict[str, Any] = {}
        if server_requires_key or bundle.encrypted:
            restore_params["key"] = bundle.decryption_key

        print("Triggering Sys.RestoreBackup (device will reboot immediately)...", file=sys.stderr)
        restore_res = await post_json_with_digest_retry(
            client,
            f"http://{host}{RPC_SYS_RESTORE_BACKUP_PATH}",
            restore_params,
            args.username,
            args.password,
            verbose=args.verbose,
            device_id=host,
            use_nonce_reuse_optimization=use_nonce_opt,
            auth_manager=auth_manager,
        )
        if restore_res.error:
            # Sys.RestoreBackup reboots the device immediately; tolerate an abrupt socket close
            # during response read if no HTTP error status was returned, otherwise fail fast.
            if restore_res.status_code is None and isinstance(
                restore_res.exception, (httpx.RemoteProtocolError, httpx.ReadError)
            ):
                if args.verbose:
                    print(
                        "Connection closed by device during Sys.RestoreBackup (expected immediate reboot).",
                        file=sys.stderr,
                    )
            else:
                raise RestoreError(f"Sys.RestoreBackup failed: {_extract_rpc_error_detail(restore_res)}")

        if auth_manager:
            auth_manager.reset(host)

        # 6) Wait for device reboot and confirm post-restore state
        print("Waiting for device to complete restoration and come back online...", file=sys.stderr)
        post_info = await _wait_for_post_restore_online(
            client,
            host=host,
            username=args.username,
            password=args.password,
            verbose=args.verbose,
            use_nonce_opt=use_nonce_opt,
            auth_manager=auth_manager,
            prev_uptime=prev_uptime,
            initial_wait=args.reboot_initial_wait,
            poll_interval=args.reboot_poll_interval,
            wait_timeout=args.reboot_wait_timeout,
        )

        # 7) Reconcile auth_domain if backup came from a different physical device ID
        post_info, auth_rekeyed = await _reconcile_post_restore_auth_domain(
            client,
            host=host,
            post_info=post_info,
            username=args.username,
            password=args.password,
            verbose=args.verbose,
            use_nonce_opt=use_nonce_opt,
            auth_manager=auth_manager,
        )

        restored_name = post_info.get("name")
        if not isinstance(restored_name, str) or not restored_name.strip():
            cfg_res = await get_json_with_digest_retry(
                client,
                f"http://{host}{RPC_SYS_GET_CONFIG_PATH}",
                args.username,
                args.password,
                verbose=args.verbose,
                device_id=host,
                use_nonce_reuse_optimization=use_nonce_opt,
                auth_manager=auth_manager,
            )
            if not cfg_res.error and isinstance(cfg_res.payload, dict):
                dev_cfg = cfg_res.payload.get("device")
                if isinstance(dev_cfg, dict) and isinstance(dev_cfg.get("name"), str):
                    restored_name = dev_cfg.get("name")

    display_name = restored_name if isinstance(restored_name, str) and restored_name else str(post_info.get("id") or "")
    print(
        f"Restore complete on {host}: name='{display_name}', "
        f"model={post_info.get('model')}, fw={post_info.get('ver')}",
        file=sys.stderr,
    )
    return {
        "host": host,
        "backup_zip": str(bundle.zip_path),
        "restored_name": display_name,
        "model": post_info.get("model"),
        "fw_ver": post_info.get("ver"),
        "auth_rekeyed": auth_rekeyed,
    }


async def main() -> None:
    args = parse_args()
    try:
        summary = await restore_device(args)
    except RestoreError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"{summary['host']}: restored {summary['backup_zip']} (name={summary['restored_name']!r})")


if __name__ == "__main__":
    asyncio.run(main())
