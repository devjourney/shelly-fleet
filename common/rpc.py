from collections.abc import Iterable
from dataclasses import dataclass
import json
import re
from typing import Any, Optional

import httpx

from common.constants import (
    RPC_SHELLY_LIST_METHODS_PATH,
    RPC_SHELLY_LIST_TIMEZONES_PATH,
    SHELLY_AUTH_USER,
)
from common.output import vlog


@dataclass
class RpcCallResult:
    payload: Optional[Any] = None
    error: str = ""
    auth_required: bool = False
    status_code: Optional[int] = None
    response_text: str = ""
    exception: Optional[httpx.HTTPError] = None


class DigestAuthManager:
    """Caches DigestAuth instances per device so nonce/nc state can be reused."""

    def __init__(self, password: str):
        self.password = password
        self._by_device: dict[str, httpx.DigestAuth] = {}

    def get_or_create(self, device_id: str) -> httpx.DigestAuth:
        auth = self._by_device.get(device_id)
        if auth is None:
            auth = httpx.DigestAuth(SHELLY_AUTH_USER, self.password)
            self._by_device[device_id] = auth
        return auth

    def reset(self, device_id: str) -> None:
        self._by_device.pop(device_id, None)


def is_v2_or_newer_firmware(version: str | None) -> bool:
    if not version:
        return False
    match = re.search(r"(\d+)\.(\d+)", version)
    if not match:
        return False
    major = int(match.group(1))
    return major >= 2


def build_timeout(default: float, connect: float | None = None, read: float | None = None) -> httpx.Timeout:
    connect_timeout = connect if connect is not None else default
    read_timeout = read if read is not None else default
    return httpx.Timeout(default, connect=connect_timeout, read=read_timeout)


def _short_text(value: str, limit: int = 180) -> str:
    text = " ".join(value.split())
    return text if len(text) <= limit else f"{text[:limit]}..."


def _format_http_error(e: httpx.HTTPError, verbose: bool) -> str:
    if verbose:
        return f"{type(e).__name__}: {e!r}"
    msg = str(e).strip()
    return f"{type(e).__name__}: {msg}" if msg else type(e).__name__


def _format_http_status_error(response: httpx.Response, verbose: bool) -> str:
    if verbose:
        www_auth = response.headers.get("www-authenticate", "")
        body = _short_text(response.text)
        return f"HTTP {response.status_code}; www-authenticate={www_auth!r}; body={body!r}"
    return f"HTTP {response.status_code}"


def extract_rpc_error_detail(result: RpcCallResult) -> str:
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


async def _request_json_with_digest_retry(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    password: str | None,
    *,
    json_body: Any = None,
    verbose: bool = False,
    log_request: bool = True,
    device_id: str | None = None,
    use_nonce_reuse_optimization: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> RpcCallResult:
    target_id = device_id or url
    auth_required = False
    req_kwargs: dict[str, Any] = {}
    if json_body is not None:
        req_kwargs["json"] = json_body

    do_vlog = verbose and log_request

    if use_nonce_reuse_optimization and password and auth_manager:
        try:
            response = await client.request(
                method,
                url,
                auth=auth_manager.get_or_create(target_id),
                **req_kwargs,
            )
        except httpx.HTTPError as e:
            err = f"request failed: {_format_http_error(e, verbose)}"
            vlog(do_vlog, f"{method} {url} -> {err}")
            return RpcCallResult(error=err, exception=e)

        auth_required = response.status_code != 401 and (
            any(h.status_code == 401 for h in response.history)
            or "authorization" in response.request.headers
        )

        if response.status_code == 401:
            auth_required = True
            vlog(do_vlog, f"{method} {url} -> HTTP 401 (resetting cached digest nonce and retrying)")
            auth_manager.reset(target_id)
            try:
                response = await client.request(
                    method,
                    url,
                    auth=auth_manager.get_or_create(target_id),
                    **req_kwargs,
                )
            except httpx.HTTPError as e:
                err = f"authenticated request failed: {_format_http_error(e, verbose)}"
                vlog(do_vlog, f"{method} {url} -> {err}")
                return RpcCallResult(
                    error=err,
                    auth_required=True,
                    exception=e,
                )

        if response.status_code != 200:
            err = _format_http_status_error(response, verbose)
            vlog(do_vlog, f"{method} {url} -> {err}")
            return RpcCallResult(
                error=err,
                auth_required=auth_required,
                status_code=response.status_code,
                response_text=response.text,
            )

        try:
            payload = response.json()
        except ValueError:
            vlog(do_vlog, f"{method} {url} -> invalid JSON response")
            return RpcCallResult(error="invalid JSON response", auth_required=auth_required, status_code=200)

        auth_note = " (digest auth)" if auth_required else ""
        vlog(do_vlog, f"{method} {url} -> HTTP 200{auth_note}")
        return RpcCallResult(payload=payload, auth_required=auth_required, status_code=200)

    try:
        response = await client.request(method, url, **req_kwargs)
    except httpx.HTTPError as e:
        err = f"request failed: {_format_http_error(e, verbose)}"
        vlog(do_vlog, f"{method} {url} -> {err}")
        return RpcCallResult(error=err, exception=e)

    if response.status_code == 401:
        auth_required = True
        if not password:
            err = "authentication required but no --password or SHELLY_PWD provided"
            vlog(do_vlog, f"{method} {url} -> HTTP 401 ({err})")
            return RpcCallResult(
                error=err,
                auth_required=True,
                status_code=401,
            )
        try:
            if auth_manager and device_id:
                auth = auth_manager.get_or_create(target_id)
            else:
                auth = httpx.DigestAuth(SHELLY_AUTH_USER, password)
            response = await client.request(method, url, auth=auth, **req_kwargs)
        except httpx.HTTPError as e:
            err = f"authenticated request failed: {_format_http_error(e, verbose)}"
            vlog(do_vlog, f"{method} {url} -> {err}")
            return RpcCallResult(
                error=err,
                auth_required=True,
                exception=e,
            )

    if response.status_code != 200:
        err = _format_http_status_error(response, verbose)
        vlog(do_vlog, f"{method} {url} -> {err}")
        return RpcCallResult(
            error=err,
            auth_required=auth_required,
            status_code=response.status_code,
            response_text=response.text,
        )

    try:
        payload = response.json()
    except ValueError:
        vlog(do_vlog, f"{method} {url} -> invalid JSON response")
        return RpcCallResult(error="invalid JSON response", auth_required=auth_required, status_code=200)

    auth_note = " (digest auth)" if auth_required else ""
    vlog(do_vlog, f"{method} {url} -> HTTP 200{auth_note}")
    return RpcCallResult(payload=payload, auth_required=auth_required, status_code=200)


async def get_json_with_digest_retry(
    client: httpx.AsyncClient,
    url: str,
    password: str | None,
    *,
    verbose: bool = False,
    log_request: bool = True,
    device_id: str | None = None,
    use_nonce_reuse_optimization: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> RpcCallResult:
    return await _request_json_with_digest_retry(
        client,
        "GET",
        url,
        password,
        verbose=verbose,
        log_request=log_request,
        device_id=device_id,
        use_nonce_reuse_optimization=use_nonce_reuse_optimization,
        auth_manager=auth_manager,
    )


async def post_json_with_digest_retry(
    client: httpx.AsyncClient,
    url: str,
    json_body: Any,
    password: str | None,
    *,
    verbose: bool = False,
    log_request: bool = True,
    device_id: str | None = None,
    use_nonce_reuse_optimization: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> RpcCallResult:
    return await _request_json_with_digest_retry(
        client,
        "POST",
        url,
        password,
        json_body=json_body,
        verbose=verbose,
        log_request=log_request,
        device_id=device_id,
        use_nonce_reuse_optimization=use_nonce_reuse_optimization,
        auth_manager=auth_manager,
    )


async def fetch_supported_methods(
    client: httpx.AsyncClient,
    ip: str,
    password: str | None,
    *,
    generation: str | None = None,
    verbose: bool = False,
    use_nonce_reuse_optimization: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> tuple[set[str] | None, bool, str]:
    """Return (supported_methods, auth_required, error) via Shelly.ListMethods."""
    if generation and generation.strip().lower() == "gen1":
        return set(), False, ""

    res = await get_json_with_digest_retry(
        client,
        f"http://{ip}{RPC_SHELLY_LIST_METHODS_PATH}",
        password,
        verbose=verbose,
        device_id=ip,
        use_nonce_reuse_optimization=use_nonce_reuse_optimization,
        auth_manager=auth_manager,
    )
    if res.error:
        # Fallback if generation was not in CSV and a Gen1 device lacks /rpc/Shelly.ListMethods.
        if res.status_code == 404:
            return set(), res.auth_required, ""
        return None, res.auth_required, f"Shelly.ListMethods: {res.error}"

    if not isinstance(res.payload, dict) or not isinstance(res.payload.get("methods"), list):
        return None, res.auth_required, "Shelly.ListMethods: unexpected JSON response"

    methods = {m for m in res.payload["methods"] if isinstance(m, str)}
    return methods, res.auth_required, ""


def has_rpc_method(methods: Iterable[str], method_name: str) -> bool:
    """Case-insensitive check against Shelly.ListMethods (e.g. 'Wifi.GetConfig' vs 'WiFi.GetConfig')."""
    target = method_name.lower()
    return any(m.lower() == target for m in methods)


async def fetch_supported_timezones(
    client: httpx.AsyncClient,
    ip: str,
    password: str | None,
    *,
    verbose: bool = False,
    use_nonce_reuse_optimization: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> tuple[list[str] | None, bool, str]:
    """Fetch the full paginated timezone list via Shelly.ListTimezones."""
    timezones: list[str] = []
    seen: set[str] = set()
    offset = 0
    pages = 0
    max_pages = 50
    auth_required_seen = False

    while pages < max_pages:
        pages += 1
        url = (
            f"http://{ip}{RPC_SHELLY_LIST_TIMEZONES_PATH}"
            if offset == 0
            else f"http://{ip}{RPC_SHELLY_LIST_TIMEZONES_PATH}?offset={offset}"
        )
        res = await get_json_with_digest_retry(
            client,
            url,
            password,
            verbose=verbose,
            log_request=(pages == 1),
            device_id=ip,
            use_nonce_reuse_optimization=use_nonce_reuse_optimization,
            auth_manager=auth_manager,
        )
        auth_required_seen = auth_required_seen or res.auth_required
        if res.error:
            return None, auth_required_seen, f"Shelly.ListTimezones: {res.error}"

        if not isinstance(res.payload, dict) or not isinstance(res.payload.get("timezones"), list):
            return None, auth_required_seen, "Shelly.ListTimezones: unexpected JSON response"

        raw_chunk = res.payload["timezones"]
        chunk = [item for item in raw_chunk if isinstance(item, str)]
        for tz_name in chunk:
            if tz_name not in seen:
                seen.add(tz_name)
                timezones.append(tz_name)

        resp_offset = res.payload.get("offset")
        base_offset = resp_offset if isinstance(resp_offset, int) and resp_offset >= offset else offset
        next_offset = base_offset + len(raw_chunk)
        total = res.payload.get("total")

        if not raw_chunk or next_offset <= offset:
            break
        if isinstance(total, int) and next_offset >= total:
            break
        offset = next_offset

    vlog(verbose, f"Fetched {len(timezones)} supported timezone(s) across {pages} page(s) from {ip}")
    return timezones, auth_required_seen, ""
