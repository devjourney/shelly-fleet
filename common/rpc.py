from dataclasses import dataclass
import re
from typing import Any, Optional

import httpx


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

    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password
        self._by_device: dict[str, httpx.DigestAuth] = {}

    def get_or_create(self, device_id: str) -> httpx.DigestAuth:
        auth = self._by_device.get(device_id)
        if auth is None:
            auth = httpx.DigestAuth(self.username, self.password)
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
    return f"{type(e).__name__}: {e!r}" if verbose else str(e)


def _format_http_status_error(response: httpx.Response, verbose: bool) -> str:
    if verbose:
        www_auth = response.headers.get("www-authenticate", "")
        body = _short_text(response.text)
        return f"HTTP {response.status_code}; www-authenticate={www_auth!r}; body={body!r}"
    return f"HTTP {response.status_code}"


async def _request_json_with_digest_retry(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    username: str,
    password: str | None,
    *,
    json_body: Any = None,
    verbose: bool = False,
    device_id: str | None = None,
    use_nonce_reuse_optimization: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> RpcCallResult:
    target_id = device_id or url
    auth_required = False
    req_kwargs: dict[str, Any] = {}
    if json_body is not None:
        req_kwargs["json"] = json_body

    if use_nonce_reuse_optimization and password and auth_manager:
        try:
            response = await client.request(
                method,
                url,
                auth=auth_manager.get_or_create(target_id),
                **req_kwargs,
            )
        except httpx.HTTPError as e:
            return RpcCallResult(error=f"request failed: {_format_http_error(e, verbose)}", exception=e)

        auth_required = response.status_code != 401 and any(h.status_code == 401 for h in response.history)

        if response.status_code == 401:
            auth_required = True
            auth_manager.reset(target_id)
            try:
                response = await client.request(
                    method,
                    url,
                    auth=auth_manager.get_or_create(target_id),
                    **req_kwargs,
                )
            except httpx.HTTPError as e:
                return RpcCallResult(
                    error=f"authenticated request failed: {_format_http_error(e, verbose)}",
                    auth_required=True,
                    exception=e,
                )

        if response.status_code != 200:
            return RpcCallResult(
                error=_format_http_status_error(response, verbose),
                auth_required=auth_required,
                status_code=response.status_code,
                response_text=response.text,
            )

        try:
            payload = response.json()
        except ValueError:
            return RpcCallResult(error="invalid JSON response", auth_required=auth_required, status_code=200)

        return RpcCallResult(payload=payload, auth_required=auth_required, status_code=200)

    try:
        response = await client.request(method, url, **req_kwargs)
    except httpx.HTTPError as e:
        return RpcCallResult(error=f"request failed: {_format_http_error(e, verbose)}", exception=e)

    if response.status_code == 401:
        auth_required = True
        if not password:
            return RpcCallResult(
                error="authentication required but no --password or SHELLY_PWD provided",
                auth_required=True,
                status_code=401,
            )
        try:
            if auth_manager and device_id:
                auth = auth_manager.get_or_create(target_id)
            else:
                auth = httpx.DigestAuth(username, password)
            response = await client.request(method, url, auth=auth, **req_kwargs)
        except httpx.HTTPError as e:
            return RpcCallResult(
                error=f"authenticated request failed: {_format_http_error(e, verbose)}",
                auth_required=True,
                exception=e,
            )

    if response.status_code != 200:
        return RpcCallResult(
            error=_format_http_status_error(response, verbose),
            auth_required=auth_required,
            status_code=response.status_code,
            response_text=response.text,
        )

    try:
        payload = response.json()
    except ValueError:
        return RpcCallResult(error="invalid JSON response", auth_required=auth_required, status_code=200)

    return RpcCallResult(payload=payload, auth_required=auth_required, status_code=200)


async def get_json_with_digest_retry(
    client: httpx.AsyncClient,
    url: str,
    username: str,
    password: str | None,
    *,
    verbose: bool = False,
    device_id: str | None = None,
    use_nonce_reuse_optimization: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> RpcCallResult:
    return await _request_json_with_digest_retry(
        client,
        "GET",
        url,
        username,
        password,
        verbose=verbose,
        device_id=device_id,
        use_nonce_reuse_optimization=use_nonce_reuse_optimization,
        auth_manager=auth_manager,
    )


async def post_json_with_digest_retry(
    client: httpx.AsyncClient,
    url: str,
    json_body: Any,
    username: str,
    password: str | None,
    *,
    verbose: bool = False,
    device_id: str | None = None,
    use_nonce_reuse_optimization: bool = False,
    auth_manager: DigestAuthManager | None = None,
) -> RpcCallResult:
    return await _request_json_with_digest_retry(
        client,
        "POST",
        url,
        username,
        password,
        json_body=json_body,
        verbose=verbose,
        device_id=device_id,
        use_nonce_reuse_optimization=use_nonce_reuse_optimization,
        auth_manager=auth_manager,
    )
