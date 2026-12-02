import importlib
import logging
import random
import time
from collections.abc import Callable, Mapping
from math import isfinite
from urllib.parse import urlsplit

import httpx2
from pydantic import JsonValue, ValidationError

from ._diagnostics import APIDiagnostic, DiagnosticCode, format_diagnostic, sanitize_target_url
from ._http_policy import HTTPResponse, is_tls_failure, retry_after, transport_category, transport_reason
from ._retry import RetryConfig, expand_selector
from .exceptions import APIConfigError, APIError


def _compose_url(base_url: str | None, endpoint_path: str) -> str | None:
    """Validate and compose the configured request URL.

    Args:
        base_url (str | None): HTTP or HTTPS base URL, or ``None`` when unconfigured.
        endpoint_path (str): Absolute endpoint path to append to the base URL.

    Returns:
        str | None: Composed request URL, or ``None`` when no base URL is configured.

    Raises:
        ValueError: If the endpoint path or base URL is invalid.
        TypeError: If a URL argument has an invalid type.
        httpx2.InvalidURL: If HTTPX2 cannot parse the base URL.
    """
    path = urlsplit(endpoint_path)
    if (
        not endpoint_path.startswith("/")
        or endpoint_path.startswith("//")
        or path.scheme
        or path.netloc
        or path.query
        or path.fragment
        or "?" in endpoint_path
        or "#" in endpoint_path
        or "\\" in endpoint_path
        or any(ord(character) < 32 or 127 <= ord(character) <= 159 for character in endpoint_path)
    ):
        raise ValueError("Invalid endpoint path")

    if base_url is None:
        return None

    url = httpx2.URL(base_url)
    if (
        url.scheme not in {"http", "https"}
        or not url.host
        or url.userinfo
        or url.query
        or url.fragment
        or "?" in base_url
        or "#" in base_url
        or "\\" in base_url
    ):
        raise ValueError("Invalid base URL")

    return str(url).rstrip("/") + endpoint_path


class HTTPClient:
    """Send JSON POST requests with opt-in cooperative retries and safe call-local metadata.

    HTTPX2's environment proxy and CA settings are honored.

    Args:
        base_url (str | None): HTTP or HTTPS base URL to append the endpoint path to. If ``None``, construction
            succeeds but requests fail with APIError until a URL is configured through a new client.
        endpoint_path (str): Absolute endpoint path without a scheme, host, query, fragment, or backslash.
        timeout (float): Finite, positive timeout in seconds for HTTP operations.
        api_key_provider (str | None): Dotted import path to a zero-argument callable returning an API key. The
            callable is imported during construction and invoked for every request. Defaults to ``None``, which
            sends no Authorization header.
        retry (RetryConfig | Mapping[str, JsonValue] | None): Retry configuration for the client. Can be an instance of
            RetryConfig, or a mapping compatible with RetryConfig.model_validate. Defaults to None.

    Raises:
        APIConfigError: If the timeout, endpoint path, base URL, provider import, or provider callability is invalid.
            External failure details are redacted.
    """

    def __init__(
        self,
        *,
        base_url: str | None,
        endpoint_path: str,
        timeout: float,
        api_key_provider: str | None = None,
        retry: RetryConfig | Mapping[str, JsonValue] | None = None,
    ) -> None:
        self._endpoint: str | None = None
        self._target_url: str | None = None
        code: DiagnosticCode = "invalid_url"

        try:
            _compose_url(None, endpoint_path)
            self._endpoint = endpoint_path
            safe_base = sanitize_target_url(base_url)
            if safe_base is not None:
                self._target_url = safe_base.rstrip("/") + endpoint_path

            code = "invalid_timeout"
            if not isfinite(timeout) or timeout <= 0:
                raise ValueError

            code = "invalid_url"
            self._url = _compose_url(base_url, endpoint_path)

            code = "invalid_retry_config"
            self._retry = RetryConfig() if retry is None else RetryConfig.model_validate(retry)

        except (ValueError, TypeError, httpx2.InvalidURL, ValidationError):
            raise APIConfigError(
                diagnostic=APIDiagnostic(
                    category="configuration",
                    code=code,
                    endpoint=self._endpoint,
                    target_url=self._target_url,
                    attempts=0,
                )
            ) from None

        self._retry_status_codes: frozenset[int] = frozenset[int]().union(
            *map(expand_selector, self._retry.status_codes)
        )

        self._timeout = timeout
        self._api_key_provider = self._load_provider(api_key_provider)

    def _load_provider(self, path: str | None) -> Callable[[], str] | None:
        if path is None:
            return None

        try:
            module_path, _, name = path.rpartition(".")
            if not module_path or not name:
                raise APIConfigError()

            provider: Callable[[], str] = getattr(importlib.import_module(module_path), name)
            if not callable(provider):
                raise APIConfigError()

            return provider

        except Exception:
            raise APIConfigError(
                diagnostic=APIDiagnostic(
                    category="configuration",
                    code="invalid_provider",
                    endpoint=self._endpoint,
                    target_url=self._target_url,
                    attempts=0,
                )
            ) from None

    def request(self, body: str) -> HTTPResponse:
        """Send one request and redact external callback and HTTP failure details.

        Args:
            body (str): Serialized JSON request body to send without further serialization.

        Returns:
            HTTPResponse: The response object containing status code, body, endpoint, and attempts.

        Raises:
            APIError: If no base URL is configured, credential resolution fails or returns an invalid key, header
                preparation fails, the network request fails, or the response has an unsuccessful HTTP status.
                External failure details are redacted.
        """
        diagnostic = APIDiagnostic(
            category="input", code="missing_endpoint", endpoint=self._endpoint, target_url=self._target_url, attempts=0
        )
        if self._url is None:
            raise APIError(diagnostic=diagnostic) from None

        policy = self._retry
        enabled = policy.max_retries > 0
        start = time.monotonic() if enabled else 0.0
        attempts = 0
        backoff = min(policy.initial_delay, policy.max_delay)
        diagnostic = APIDiagnostic(
            category="transport",
            code="transport_failure",
            endpoint=self._endpoint,
            target_url=self._target_url,
            attempts=0,
        )

        for _ in range(policy.max_retries + 1):
            headers = self._headers(attempts)
            remaining = policy.max_elapsed_time - (time.monotonic() - start) if enabled else self._timeout
            if remaining <= 0:
                raise APIError(diagnostic=diagnostic.model_copy(update={"termination": "time_budget"})) from None

            result = self._attempt(
                self._url,
                body,
                headers,
                attempts + 1,
                min(self._timeout, remaining) if enabled else self._timeout,
            )

            if isinstance(result, HTTPResponse):
                return result

            diagnostic, server_wait = result
            attempts = diagnostic.attempts
            if attempts > policy.max_retries:
                break

            backoff = self._schedule_retry(diagnostic, server_wait, backoff, start)

        raise APIError(diagnostic=diagnostic.model_copy(update={"termination": "attempt_limit"})) from None

    def _attempt(
        self, url: str, content: str, headers: dict[str, str], attempts: int, timeout: float
    ) -> HTTPResponse | tuple[APIDiagnostic, str | None]:
        server_wait = None
        diagnostic = APIDiagnostic(
            category="transport",
            code="transport_failure",
            endpoint=self._endpoint,
            target_url=self._target_url,
            attempts=attempts,
        )

        try:
            response = httpx2.post(url, content=content, headers=headers, timeout=timeout, follow_redirects=False)
            diagnostic = APIDiagnostic(
                category="http",
                code="http_status",
                endpoint=self._endpoint,
                target_url=self._target_url,
                status_code=response.status_code,
                attempts=attempts,
            )
            response.raise_for_status()
            return HTTPResponse(
                body=response.content,
                status_code=response.status_code,
                endpoint=self._endpoint,
                target_url=self._target_url,
                attempts=attempts,
            )

        except httpx2.HTTPStatusError as error:
            selected = error.response.status_code in self._retry_status_codes
            server_wait = error.response.headers.get("retry-after")

        except Exception as error:
            # Transport boundary redacts arbitrary errors, but only explicitly typed categories replay.
            category = transport_category(error)
            diagnostic = APIDiagnostic(
                category="transport",
                code="transport_failure",
                endpoint=self._endpoint,
                transport_error=category,
                target_url=self._target_url,
                reason=transport_reason(error),
                attempts=attempts,
            )
            selected = category is not None and category in self._retry.transport_errors and not is_tls_failure(error)

        if self._retry.max_retries == 0 or not selected:
            raise APIError(diagnostic=diagnostic) from None
        return diagnostic, server_wait

    def _schedule_retry(
        self, diagnostic: APIDiagnostic, server_wait: str | None, backoff: float, start: float
    ) -> float:
        policy = self._retry

        delay = random.uniform(0, backoff) if policy.jitter else backoff
        minimum = retry_after(server_wait, policy.max_delay) if policy.respect_retry_after else None
        if minimum is not None:
            if minimum > policy.max_delay:
                raise APIError(diagnostic=diagnostic.model_copy(update={"termination": "retry_after_limit"})) from None
            delay = max(delay, minimum)

        remaining = policy.max_elapsed_time - (time.monotonic() - start)
        if delay >= remaining:
            raise APIError(diagnostic=diagnostic.model_copy(update={"termination": "time_budget"})) from None

        logging.getLogger(__name__).debug(
            "API retry: %s retry_number=%s delay=%s",
            format_diagnostic(diagnostic),
            diagnostic.attempts,
            delay,
            extra={**diagnostic.model_dump(exclude_none=True), "retry_number": diagnostic.attempts, "delay": delay},
        )

        time.sleep(delay)
        if time.monotonic() - start >= policy.max_elapsed_time:
            raise APIError(diagnostic=diagnostic.model_copy(update={"termination": "time_budget"})) from None

        if backoff == 0:
            return 0
        return (
            policy.max_delay
            if backoff >= policy.max_delay / policy.backoff_multiplier
            else backoff * policy.backoff_multiplier
        )

    def _headers(self, attempts: int) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key_provider is None:
            return headers

        diagnostic = APIDiagnostic(
            category="credentials",
            code="provider_failed",
            target_url=self._target_url,
            endpoint=self._endpoint,
            attempts=attempts,
        )
        try:
            key = self._api_key_provider()
        except Exception:
            raise APIError(diagnostic=diagnostic) from None

        if not isinstance(key, str) or not key.strip() or "\r" in key or "\n" in key or not key.isascii():
            raise APIError(diagnostic=diagnostic.model_copy(update={"code": "invalid_credential"})) from None

        headers["Authorization"] = f"Bearer {key}"
        return headers
