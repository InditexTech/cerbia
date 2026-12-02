import errno
import logging
import shutil
import socket
import ssl
import subprocess
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import Mock

import httpcore2
import httpx2
import pytest
from cerbia.core.apis import APIConfigError, APIError, RetryConfig
from cerbia.core.apis._http import HTTPClient
from pydantic import ValidationError

pytestmark = pytest.mark.unit


def client(retry: RetryConfig | None = None, provider: str | None = None) -> HTTPClient:
    return HTTPClient(
        base_url="https://api.test", endpoint_path="/v1/decisions", timeout=123, api_key_provider=provider, retry=retry
    )


def response(status: int, **headers: str) -> httpx2.Response:
    return httpx2.Response(
        status,
        headers=[(name.encode(), value.encode("utf-8")) for name, value in headers.items()],
        content=b"{}",
        request=httpx2.Request("POST", "https://api.test"),
    )


@pytest.fixture
def timing(monkeypatch: pytest.MonkeyPatch) -> tuple[Mock, Mock]:
    clock = Mock(return_value=0.0)
    sleep = Mock()
    monkeypatch.setattr("time.monotonic", clock)
    monkeypatch.setattr("time.sleep", sleep)
    monkeypatch.setattr("random.uniform", lambda low, high: high / 2)
    return clock, sleep


@pytest.fixture
def limit_timing(timing, monkeypatch):
    monkeypatch.setattr("time.time", lambda: 0.0)
    return timing


def limit_response(status=503, retry_after=None):
    headers = {} if retry_after is None else {"retry-after": retry_after.encode("utf-8")}
    return httpx2.Response(status, headers=headers, request=httpx2.Request("POST", "https://api.test"))


def limit_client(**kwargs):
    return HTTPClient(
        base_url="https://api.test",
        endpoint_path="/v1/systemone",
        timeout=123,
        retry=RetryConfig(max_retries=2, status_codes=(503,), jitter=False, **kwargs),
    )


def test_auth_rotation_when_each_request_calls_imported_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given
    requests: list[httpx2.Request] = []
    calls: list[int] = []

    def provider() -> str:
        calls.append(1)
        return f"secret-{len(calls)}"

    monkeypatch.setattr("uuid.uuid4", provider)
    monkeypatch.setattr(
        httpx2.HTTPTransport,
        "handle_request",
        lambda self, request: requests.append(request) or httpx2.Response(200, content=b"{}"),
    )
    http = HTTPClient(
        base_url="https://assessment.test", endpoint_path="/custom/evaluate", timeout=2, api_key_provider="uuid.uuid4"
    )
    assert calls == []
    monkeypatch.setattr("uuid.uuid4", lambda: pytest.fail("must resolve only once"))
    # When
    http.request("{}")
    http.request("{}")
    # Then
    assert calls == [1, 1]
    assert [request.headers["Authorization"] for request in requests] == ["Bearer secret-1", "Bearer secret-2"]
    assert requests[0].url.path == "/custom/evaluate"
    assert requests[0].method == "POST"
    assert requests[0].content == b"{}"
    assert requests[0].extensions["timeout"] == {"connect": 2, "read": 2, "write": 2, "pool": 2}
    assert "secret" not in repr(http)


def test_diagnostic_log_when_generic_endpoint_fails_then_recovers(
    timing, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Given
    caplog.set_level(logging.DEBUG, logger="cerbia")
    base_url = "https://api.test/private-root"
    body = '{"content":"payload-secret"}'
    monkeypatch.setattr("uuid.uuid4", lambda: "credential-secret")
    monkeypatch.setattr(httpx2, "post", Mock(side_effect=[response(503), response(200)]))
    http = HTTPClient(
        base_url=base_url,
        endpoint_path="/v2/custom-check",
        timeout=2,
        api_key_provider="uuid.uuid4",
        retry=RetryConfig(max_retries=1, status_codes=(503,), initial_delay=0, jitter=False),
    )
    # When
    result = http.request(body)
    # Then
    assert (result.status_code, result.endpoint, result.attempts) == (200, "/v2/custom-check", 2)
    assert "endpoint=/v2/custom-check" in caplog.text
    assert result.target_url == base_url + "/v2/custom-check"
    assert "target_url=" + result.target_url in caplog.text
    assert "payload-secret" not in caplog.text
    assert "credential-secret" not in caplog.text
    timing[1].assert_called_once_with(0)


def test_terminal_traceback_includes_attempt_limit_metadata_without_sensitive_data(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Given
    caplog.set_level(logging.DEBUG, logger="cerbia")
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(503, content=b"PRIVATE-CANARY")

    wire = httpx2.Client(transport=httpx2.MockTransport(respond))
    monkeypatch.setattr(httpx2, "post", wire.post)
    http = client(RetryConfig(max_retries=3, status_codes=(503,), initial_delay=0, jitter=False))
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    formatted = "".join(traceback.format_exception(caught.value))
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.status_code, diagnostic.attempts, diagnostic.termination) == (503, 4, "attempt_limit")
    assert len(requests) == 4
    assert formatted.splitlines()[-1].endswith(str(caught.value))
    assert "status_code=503" in formatted
    assert "attempts=4" in formatted
    assert "termination=attempt_limit" in formatted
    assert "PRIVATE-CANARY" not in formatted
    assert not [record for record in caplog.records if record.levelno >= 40]
    assert len(caplog.records) == 3
    assert all(record.getMessage().startswith("API retry: API failure: category=http") for record in caplog.records)
    assert "PRIVATE-CANARY" not in caplog.text


@pytest.mark.parametrize("error_type", [RuntimeError])
def test_sanitized_error_when_provider_fails(error_type: type[Exception], monkeypatch: pytest.MonkeyPatch) -> None:
    # Given
    def provider() -> str:
        raise error_type("credential-secret")

    monkeypatch.setattr("uuid.uuid4", provider)
    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", lambda *args: pytest.fail("must not send"))
    http = HTTPClient(
        base_url="https://assessment.test", endpoint_path="/v1/decisions", timeout=2, api_key_provider="uuid.uuid4"
    )
    # When / Then
    with pytest.raises(APIError) as error:
        http.request("{}")
    assert str(error.value).startswith("API request failed — API failure: ")
    assert error.value.__suppress_context__
    assert "credential-secret" not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize("result", [None, "", " \t\r\n"])
def test_sanitized_error_when_provider_result_invalid(result: object, monkeypatch: pytest.MonkeyPatch) -> None:
    # Given
    monkeypatch.setattr("uuid.uuid4", lambda: result)
    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", lambda *args: pytest.fail("must not send"))
    http = HTTPClient(
        base_url="https://assessment.test", endpoint_path="/v1/decisions", timeout=2, api_key_provider="uuid.uuid4"
    )
    # When / Then
    with pytest.raises(APIError) as error:
        http.request("{}")
    assert str(error.value).startswith("API request failed — API failure: ")
    assert error.value.__suppress_context__


@pytest.mark.parametrize(
    "path",
    [
        "",
        "key-literal",
        ".provider",
        "uuid.",
        "missing_secret.module.key",
        "uuid.missing_secret",
        "uuid.NAMESPACE_DNS",
        b"uuid.uuid4",
        42,
        lambda: "secret",
    ],
)
def test_sanitized_config_error_when_provider_path_invalid(path: str) -> None:
    # Given / When / Then
    with pytest.raises(APIConfigError) as error:
        HTTPClient(base_url=None, endpoint_path="/custom", timeout=2, api_key_provider=path)
    assert str(error.value).startswith("Invalid API configuration — API failure: ")
    assert error.value.__suppress_context__
    assert "secret" not in "".join(traceback.format_exception(error.value))


def test_sanitized_config_error_when_module_execution_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given
    def fail(name: str) -> None:
        raise RuntimeError("module-secret")

    monkeypatch.setattr("importlib.import_module", fail)
    # When / Then
    with pytest.raises(APIConfigError) as error:
        HTTPClient(base_url=None, endpoint_path="/custom", timeout=2, api_key_provider="credentials.provider")
    assert "module-secret" not in "".join(traceback.format_exception(error.value))


def test_token_preserved_when_provider_returns_surrounding_spaces(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given
    monkeypatch.setattr("uuid.uuid4", lambda: " secret ")
    requests: list[httpx2.Request] = []
    monkeypatch.setattr(
        httpx2.HTTPTransport,
        "handle_request",
        lambda self, request: requests.append(request) or httpx2.Response(200, content=b"{}"),
    )
    http = HTTPClient(
        base_url="https://assessment.test", endpoint_path="/v1/decisions", timeout=2, api_key_provider="uuid.uuid4"
    )
    # When
    http.request("{}")
    # Then
    assert requests[0].headers["Authorization"] == "Bearer  secret "


@pytest.mark.parametrize("key", ["secret\r\nInjected: value", "secret\n", "secret\r"])
def test_sanitized_error_when_http_rejects_credential_newlines(key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # Given: prevent network access if credential validation regresses.
    monkeypatch.setattr("uuid.uuid4", lambda: key)
    monkeypatch.setattr(
        "httpcore2._sync.connection_pool.ConnectionPool.handle_request", lambda *args: pytest.fail("must not send")
    )
    http = HTTPClient(
        base_url="https://assessment.test", endpoint_path="/v1/decisions", timeout=2, api_key_provider="uuid.uuid4"
    )
    # When / Then
    with pytest.raises(APIError) as error:
        http.request("{}")
    assert "secret" not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize("path", ["https://evil.test", "//evil.test", "/v1/x?key=secret", "/v1/x#secret", "", "x"])
def test_config_error_when_endpoint_path_unsafe(path: str) -> None:
    # Given / When / Then
    with pytest.raises(APIConfigError):
        HTTPClient(base_url="https://assessment.test", endpoint_path=path, timeout=2)


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_config_error_when_timeout_invalid(timeout: float) -> None:
    # Given / When / Then
    with pytest.raises(APIConfigError):
        HTTPClient(base_url=None, endpoint_path="/custom", timeout=timeout)


def test_error_when_endpoint_is_not_configured() -> None:
    # Given
    http = HTTPClient(base_url=None, endpoint_path="/v1/decisions", timeout=2)
    # When / Then
    with pytest.raises(APIError):
        http.request("{}")


def test_no_fallback_when_rotating_provider_later_fails(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Given
    keys = iter(["credential-secret", None])
    monkeypatch.setattr("uuid.uuid4", lambda: next(keys))
    requests: list[httpx2.Request] = []
    monkeypatch.setattr(
        httpx2.HTTPTransport,
        "handle_request",
        lambda self, request: requests.append(request) or httpx2.Response(200, content=b"{}"),
    )
    http = HTTPClient(
        base_url="https://assessment.test", endpoint_path="/v1/decisions", timeout=2, api_key_provider="uuid.uuid4"
    )
    http.request("{}")
    # When / Then
    with pytest.raises(APIError):
        http.request("{}")
    assert len(requests) == 1
    assert "credential-secret" not in caplog.text


@pytest.mark.parametrize("status", [307, 401, 429, 500])
def test_http_failure_never_retries_or_redirects(status: int, monkeypatch) -> None:
    requests = []

    def handle(self, request):
        requests.append(request)
        return httpx2.Response(status, text="response-secret", headers={"Location": "https://secret.test"})

    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", handle)
    client = HTTPClient(base_url="https://api.test", endpoint_path="/generic", timeout=2)

    body = "request-secret"
    with pytest.raises(APIError) as caught:
        client.request(body)

    assert len(requests) == 1
    assert caught.value.__cause__ is None
    assert "secret" not in "".join(traceback.format_exception(caught.value))


def test_transport_failure_is_sanitized_and_timeout_is_forwarded(monkeypatch) -> None:
    requests = []

    def handle(self, request):
        requests.append(request)
        raise httpx2.ReadTimeout("transport-secret")

    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", handle)
    client = HTTPClient(base_url="https://api.test", endpoint_path="/generic", timeout=2)

    body = "request-secret"
    with pytest.raises(APIError) as caught:
        client.request(body)

    assert len(requests) == 1
    assert requests[0].extensions["timeout"] == {"connect": 2, "read": 2, "write": 2, "pool": 2}
    assert "secret" not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize(
    "url", ["https://user:secret@api.test", "https://api.test?key=secret", "https://api.test#secret", "file:///secret"]
)
def test_http_boundary_rejects_unsafe_base_urls_without_disclosure(url: str) -> None:
    with pytest.raises(APIConfigError) as caught:
        HTTPClient(base_url=url, endpoint_path="/generic", timeout=2)
    assert "secret" not in str(caught.value)


def test_recovery_when_selected_statuses_refresh_credentials(timing, monkeypatch, caplog) -> None:
    # Given
    caplog.set_level(logging.DEBUG, logger="cerbia")
    post = Mock(side_effect=[response(503), response(429), response(200)])
    provider = Mock(side_effect=["one", "two", "three"])
    monkeypatch.setattr(httpx2, "post", post)
    monkeypatch.setattr("uuid.uuid4", provider)
    http = client(RetryConfig(max_retries=2, status_codes=(503, 429)), "uuid.uuid4")
    # When
    result = http.request('{"canary":"identical"}')
    # Then
    assert (result.body, result.status_code, result.endpoint, result.attempts) == (
        b"{}",
        200,
        "/v1/decisions",
        3,
    )
    assert [call.kwargs["content"] for call in post.call_args_list] == ['{"canary":"identical"}'] * 3
    assert [call.kwargs["headers"]["Authorization"] for call in post.call_args_list] == [
        "Bearer one",
        "Bearer two",
        "Bearer three",
    ]
    assert [call.args[0] for call in timing[1].call_args_list] == [0.25, 0.5]
    assert len(caplog.records) == 2
    assert all(record.levelname == "DEBUG" and not record.exc_info for record in caplog.records)
    assert "canary" not in caplog.text
    for field in ("attempts", "status_code"):
        with pytest.raises(ValidationError):
            setattr(result, field, 99)


@pytest.mark.parametrize(
    "error_type,category",
    [
        (httpx2.ConnectError, "connect_error"),
        (httpx2.ConnectTimeout, "connect_timeout"),
        (httpx2.ReadError, "read_error"),
        (httpx2.ReadTimeout, "read_timeout"),
        (httpx2.WriteError, "write_error"),
        (httpx2.WriteTimeout, "write_timeout"),
        (httpx2.PoolTimeout, "pool_timeout"),
        (httpx2.RemoteProtocolError, "remote_protocol_error"),
    ],
)
def test_recovery_when_transport_category_selected(error_type, category, timing, monkeypatch) -> None:
    # Given
    post = Mock(side_effect=[error_type("private"), response(200)])
    monkeypatch.setattr(httpx2, "post", post)
    http = client(RetryConfig.model_validate({"max_retries": 1, "transport_errors": [category]}))
    # When
    result = http.request("{}")
    # Then
    assert result.attempts == 2
    assert post.call_count == 2


@pytest.mark.parametrize("retry", [None, RetryConfig(max_retries=0, status_codes=(503,), max_elapsed_time=0.01)])
def test_legacy_timeout_when_retries_disabled(retry, timing, monkeypatch) -> None:
    # Given
    post = Mock(side_effect=httpx2.ConnectTimeout("private"))
    monkeypatch.setattr(httpx2, "post", post)
    http = client(retry)
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert post.call_count == 1
    assert post.call_args.kwargs["timeout"] == 123
    timing[0].assert_not_called()
    timing[1].assert_not_called()
    assert caught.value.diagnostic.attempts == 1
    assert caught.value.diagnostic.termination is None


@pytest.mark.parametrize(
    "error",
    [
        httpx2.LocalProtocolError("private"),
        httpx2.ProxyError("private"),
        httpx2.UnsupportedProtocol("private"),
        httpx2.CloseError("private"),
        ValueError("private"),
        RuntimeError("private"),
    ],
)
def test_no_retry_when_error_is_not_selected_transport(error, timing, monkeypatch) -> None:
    # Given
    post = Mock(side_effect=error)
    monkeypatch.setattr(httpx2, "post", post)
    http = client(RetryConfig(max_retries=2, status_codes=("all",)))
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert post.call_count == 1
    assert caught.value.diagnostic.transport_error is None
    assert caught.value.diagnostic.termination is None
    timing[1].assert_not_called()


@pytest.mark.parametrize("tls_type", [ssl.SSLError, ssl.CertificateError])
def test_no_retry_when_tls_cause_is_typed(tls_type, timing, monkeypatch) -> None:
    # Given: traverse both cause and context, even with a cycle and misleading text.
    outer = httpx2.ConnectError("not a TLS message")
    middle = RuntimeError("private")
    outer.__cause__ = middle
    middle.__context__ = tls_type("private")
    middle.__cause__ = outer
    post = Mock(side_effect=outer)
    monkeypatch.setattr(httpx2, "post", post)
    http = client(RetryConfig(max_retries=3))
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert post.call_count == 1
    assert caught.value.diagnostic.category == "transport"
    assert caught.value.diagnostic.transport_error == "connect_error"
    timing[1].assert_not_called()


def test_latest_metadata_when_transport_drops_prior_status(timing, monkeypatch) -> None:
    # Given
    post = Mock(side_effect=[response(503), httpx2.ReadTimeout("private")])
    monkeypatch.setattr(httpx2, "post", post)
    http = client(RetryConfig(max_retries=1, status_codes=(503,), transport_errors=("read_timeout",)))
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert caught.value.diagnostic.model_dump(exclude_none=True) == {
        "category": "transport",
        "code": "transport_failure",
        "endpoint": "/v1/decisions",
        "target_url": "https://api.test/v1/decisions",
        "transport_error": "read_timeout",
        "attempts": 2,
        "termination": "attempt_limit",
    }


@pytest.mark.parametrize("failed", [True, False])
def test_count_when_provider_fails_after_retry(failed, timing, monkeypatch) -> None:
    # Given
    provider = Mock(side_effect=["key", RuntimeError("private") if failed else "bad\nkey"])
    post = Mock(return_value=response(503))
    monkeypatch.setattr("uuid.uuid4", provider)
    monkeypatch.setattr(httpx2, "post", post)
    http = client(RetryConfig(max_retries=2, status_codes=(503,)), "uuid.uuid4")
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    diagnostic = caught.value.diagnostic
    assert (diagnostic.category, diagnostic.code, diagnostic.attempts) == (
        "credentials",
        "provider_failed" if failed else "invalid_credential",
        1,
    )
    assert diagnostic.status_code is None
    assert diagnostic.target_url == "https://api.test/v1/decisions"
    assert post.call_count == 1


def test_fresh_attempts_when_client_is_reused(timing, monkeypatch) -> None:
    # Given
    monkeypatch.setattr(httpx2, "post", Mock(side_effect=[response(200), response(200)]))
    http = client()
    http.request("{}")
    # When
    result = http.request("{}")
    # Then
    assert result.attempts == 1


@pytest.mark.parametrize("config", [{"max_retries": True}, {"status_codes": ["2xx"]}, {"extra": "private"}])
def test_invalid_retry_when_http_boundary_accepts_mapping(config, monkeypatch) -> None:
    # Given
    monkeypatch.setattr(httpx2, "post", Mock(side_effect=AssertionError("must not post")))
    # When
    with pytest.raises(APIConfigError) as caught:
        client(config)
    # Then
    assert caught.value.diagnostic.code == "invalid_retry_config"
    assert caught.value.diagnostic.attempts == 0


@pytest.mark.parametrize("interruption", [KeyboardInterrupt, SystemExit])
def test_interruption_when_sleep_aborts_call(interruption, timing, monkeypatch) -> None:
    # Given
    post = Mock(side_effect=[response(503), response(200)])
    monkeypatch.setattr(httpx2, "post", post)
    timing[1].side_effect = interruption
    http = client(RetryConfig(max_retries=1, status_codes=(503,)))
    with pytest.raises(interruption):
        http.request("{}")
    # When: the next invocation is a fresh call, not a resumed replay.
    result = http.request("{}")
    # Then
    assert result.attempts == 1
    assert post.call_count == 2


def test_selected_retry_when_error_text_claims_tls(timing, monkeypatch) -> None:
    # Given: wording must not change typed transport selection.
    monkeypatch.setattr(
        httpx2, "post", Mock(side_effect=[httpx2.ConnectError("SSL CERTIFICATE_VERIFY_FAILED"), response(200)])
    )
    # When
    result = client(RetryConfig(max_retries=1)).request("{}")
    # Then
    assert result.attempts == 2


def test_zero_attempts_when_local_header_rejected(timing, monkeypatch) -> None:
    # Given
    post = Mock()
    monkeypatch.setattr(httpx2, "post", post)
    monkeypatch.setattr("uuid.uuid4", lambda: "bad\r\nheader")
    http = client(RetryConfig(max_retries=1), "uuid.uuid4")
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert caught.value.diagnostic.code == "invalid_credential"
    assert caught.value.diagnostic.attempts == 0
    post.assert_not_called()


def test_sanitized_transport_error_when_body_cannot_encode(timing, monkeypatch) -> None:
    # Given
    requests: list[httpx2.Request] = []
    transport = httpx2.MockTransport(lambda request: requests.append(request) or httpx2.Response(200, content=b"{}"))
    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", lambda self, request: transport.handle_request(request))
    http = client(RetryConfig(max_retries=1))
    # When
    with pytest.raises(APIError) as caught:
        http.request("\ud800")
    # Then
    assert caught.value.diagnostic.category == "transport"
    assert caught.value.diagnostic.code == "transport_failure"
    assert caught.value.diagnostic.attempts == 1
    assert "surrogates not allowed" not in "".join(traceback.format_exception(caught.value))
    assert requests == []


@pytest.mark.parametrize("value", ["11", "9" * 5000, "0" * 5000 + "11", "999999999999999999999999"])
def test_no_replay_when_server_wait_exceeds_cap(value, limit_timing, monkeypatch) -> None:
    # Given
    post = Mock(return_value=limit_response(retry_after=value))
    monkeypatch.setattr(httpx2, "post", post)
    http = limit_client()
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert post.call_count == 1
    assert caught.value.diagnostic.termination == "retry_after_limit"
    assert caught.value.diagnostic.target_url == "https://api.test/v1/systemone"
    assert caught.value.diagnostic.status_code == 503
    limit_timing[1].assert_not_called()


@pytest.mark.parametrize(
    "value,expected",
    [
        ("10", 10),
        (" \t00010\t ", 10),
        ("0" * 5000, 0.5),
        ("0001", 1),
        ("+1", 0.5),
        ("-1", 0.5),
        ("1.2", 0.5),
        ("１２", 0.5),
        ("broken date", 0.5),
        ("Thu, 01 Jan 1970 00:00:01 GMT", 1),
        ("Thursday, 01-Jan-70 00:00:01 GMT", 1),
        ("Thu Jan  1 00:00:01 1970", 1),
        (" \tThu, 01 Jan 1970 00:00:01 GMT\t ", 1),
        ("Thu, 01 Jan 1970 00:00:01 GMT, Thu, 01 Jan 1970 00:00:09 GMT", 1),
        ("Thu, 01 Jan 1970 00:00:01 GMT arbitrary", 1),
        ("Wed, 31 Dec 1969 23:59:59 GMT", 0.5),
        ("Thu, 01 Jan 999999999999999 00:00:01 GMT", 0.5),
    ],
)
def test_delay_when_retry_after_parsed_safely(value, expected, limit_timing, monkeypatch) -> None:
    # Given
    post = Mock(side_effect=[limit_response(retry_after=value), limit_response(200)])
    monkeypatch.setattr(httpx2, "post", post)
    # When
    result = limit_client().request("{}")
    # Then
    assert result.attempts == 2
    limit_timing[1].assert_called_once_with(expected)


@pytest.mark.parametrize(
    "clocks,termination,count",
    [
        ([0, 60], "time_budget", 0),
        ([0, 0, 60], "time_budget", 1),
        ([0, 0, 59.5], "time_budget", 1),
        ([0, 0, 0, 60], "time_budget", 1),
    ],
)
def test_budget_when_exhausted_at_each_boundary(clocks, termination, count, limit_timing, monkeypatch) -> None:
    # Given
    limit_timing[0].side_effect = clocks
    post = Mock(return_value=limit_response())
    monkeypatch.setattr(httpx2, "post", post)
    http = limit_client()
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert post.call_count == count
    assert caught.value.diagnostic.attempts == count
    assert caught.value.diagnostic.termination == termination
    assert caught.value.diagnostic.code == ("transport_failure" if count == 0 else "http_status")
    assert caught.value.diagnostic.target_url == "https://api.test/v1/systemone"


def test_budget_when_provider_consumes_first_attempt_time(limit_timing, monkeypatch) -> None:
    # Given
    limit_timing[0].side_effect = [0, 60]
    monkeypatch.setattr("uuid.uuid4", lambda: "key")
    post = Mock()
    monkeypatch.setattr(httpx2, "post", post)
    http = HTTPClient(
        base_url="https://api.test",
        endpoint_path="/v1/decisions",
        timeout=123,
        api_key_provider="uuid.uuid4",
        retry=RetryConfig(max_retries=1),
    )
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    post.assert_not_called()
    assert caught.value.diagnostic.attempts == 0


def test_timeout_when_remaining_budget_is_smaller(limit_timing, monkeypatch) -> None:
    # Given
    limit_timing[0].side_effect = [0, 50]
    post = Mock(return_value=limit_response(200))
    monkeypatch.setattr(httpx2, "post", post)
    # When
    limit_client().request("{}")
    # Then
    assert post.call_args.kwargs["timeout"] == 10


def test_limit_precedes_delay_when_final_attempt_fails(limit_timing, monkeypatch) -> None:
    # Given
    post = Mock(return_value=limit_response(retry_after="9" * 5000))
    monkeypatch.setattr(httpx2, "post", post)
    http = HTTPClient(
        base_url="https://api.test",
        endpoint_path="/v1/decisions",
        timeout=123,
        retry=RetryConfig(max_retries=1, status_codes=(503,), respect_retry_after=False),
    )
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert post.call_count == 2
    assert caught.value.diagnostic.termination == "attempt_limit"
    assert limit_timing[1].call_count == 1


@pytest.mark.parametrize("status", [307, 401, 429])
def test_no_replay_when_status_is_not_selected(status, limit_timing, monkeypatch) -> None:
    # Given
    post = Mock(return_value=limit_response(status))
    monkeypatch.setattr(httpx2, "post", post)
    http = limit_client()
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert post.call_count == 1
    assert caught.value.diagnostic.termination is None
    limit_timing[1].assert_not_called()


@pytest.mark.parametrize(
    "initial,multiplier,cap,expected",
    [(0, 1e308, 10, [0, 0]), (1, 1e308, 10, [1, 10]), (1e308, 1e308, 10, [10, 10]), (0.5, 2, 0, [0, 0])],
)
def test_saturation_when_backoff_would_overflow(initial, multiplier, cap, expected, limit_timing, monkeypatch) -> None:
    # Given
    monkeypatch.setattr(httpx2, "post", Mock(side_effect=[limit_response(), limit_response(), limit_response(200)]))
    # When
    result = limit_client(initial_delay=initial, backoff_multiplier=multiplier, max_delay=cap).request("{}")
    # Then
    assert result.attempts == 3
    assert [call.args[0] for call in limit_timing[1].call_args_list] == expected


def test_no_replay_when_server_minimum_equals_remaining_budget(limit_timing, monkeypatch) -> None:
    # Given
    post = Mock(return_value=limit_response(retry_after="10"))
    monkeypatch.setattr(httpx2, "post", post)
    http = limit_client(max_elapsed_time=10)
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert caught.value.diagnostic.termination == "time_budget"
    assert post.call_count == 1
    limit_timing[1].assert_not_called()


@pytest.mark.parametrize("cap,wait,termination", [(0.5, "1", "retry_after_limit"), (0, "0", None)])
def test_numeric_cap_when_fractional_or_zero(cap, wait, termination, limit_timing, monkeypatch) -> None:
    # Given
    monkeypatch.setattr(httpx2, "post", Mock(side_effect=[limit_response(retry_after=wait), limit_response(200)]))
    http = limit_client(max_delay=cap)
    # When / Then
    if termination:
        with pytest.raises(APIError) as caught:
            http.request("{}")
        assert caught.value.diagnostic.termination == termination
        limit_timing[1].assert_not_called()
    else:
        assert http.request("{}").attempts == 2
        limit_timing[1].assert_called_once_with(0)


@pytest.mark.parametrize(
    "selectors,status,count",
    [
        ((), 503, 1),
        (("all",), 307, 1),
        (("all",), 400, 3),
        (("all",), 599, 3),
        (("xxx",), 599, 3),
        (("x01",), 501, 3),
        (("x01",), 502, 1),
        (("4x0",), 410, 3),
        (("4x0",), 411, 1),
        ((400, "400", "40x"), 409, 3),
        ((400, "400", "40x"), 410, 1),
        ((599,), 599, 3),
    ],
)
def test_selection_when_compiled_policy_controls_replay(selectors, status, count, limit_timing, monkeypatch) -> None:
    # Given
    post = Mock(return_value=limit_response(status))
    monkeypatch.setattr(httpx2, "post", post)
    http = HTTPClient(
        base_url="https://api.test",
        endpoint_path="/v1/decisions",
        timeout=123,
        retry=RetryConfig(max_retries=2, status_codes=selectors, jitter=False),
    )
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert post.call_count == count
    assert caught.value.diagnostic.attempts == count
    assert limit_timing[1].call_count == count - 1


@pytest.mark.parametrize(
    "retry",
    [
        {"max_retries": 1, "status_codes": ["x01"], "initial_delay": 0},
        RetryConfig(max_retries=1, status_codes=("x01",), initial_delay=0),
        RetryConfig(max_retries=1, initial_delay=0).model_copy(update={"status_codes": ["x01"]}),
    ],
)
def test_recovery_when_mock_transport_matches_configured_selectors(retry, timing, monkeypatch) -> None:
    # Given: keep the real HTTPX2 post/response path, replacing only its wire transport.
    requests: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        status = 501 if len(requests) == 1 else 200
        return httpx2.Response(status, content=b"{}")

    transport = httpx2.MockTransport(handle)
    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", lambda self, request: transport.handle_request(request))
    http = client(retry)
    # When
    body = '{"text":"café"}'
    recovered = http.request(body)
    reused = http.request(body)
    # Then
    assert (recovered.status_code, recovered.attempts) == (200, 2)
    assert (reused.status_code, reused.attempts) == (200, 1)
    assert [request.content for request in requests] == [body.encode("utf-8")] * 3
    timing[1].assert_called_once_with(0)


@pytest.mark.parametrize(
    "value",
    [
        "1, Thu, 01 Jan 1970 00:00:09 GMT",
        "1,2",
        "Thu, 01 Jan 10000 00:00:01 GMT",
    ],
)
def test_jitter_fallback_when_retry_after_is_invalid(value, limit_timing, monkeypatch, caplog) -> None:
    # Given: invalid headers use backoff without disclosing their contents.
    post = Mock(side_effect=[limit_response(retry_after=value), limit_response(200)])
    monkeypatch.setattr(httpx2, "post", post)
    http = HTTPClient(
        base_url="https://api.test",
        endpoint_path="/v1/decisions",
        timeout=123,
        retry=RetryConfig(max_retries=1, status_codes=(503,)),
    )
    # When
    result = http.request("{}")
    # Then
    assert result.attempts == post.call_count == 2
    limit_timing[1].assert_called_once_with(0.25)
    assert value not in caplog.text


@pytest.mark.parametrize("trusted", [False, True])
def test_tls_verification_when_local_ca_is_trusted_only_via_environment(
    trusted: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Given: a fresh local CA that cannot already be in the system trust store.
    if shutil.which("openssl") is None:
        pytest.skip("openssl is required to generate the local TLS certificate")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
        capture_output=True,
        timeout=10,
    )
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    if trusted:
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: str) -> None:
            return

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        post = Mock(wraps=httpx2.post)
        monkeypatch.setattr(httpx2, "post", post)
        sleep = Mock(side_effect=AssertionError("TLS failure must never retry"))
        monkeypatch.setattr("time.sleep", sleep)
        client = HTTPClient(
            base_url=f"https://127.0.0.1:{server.server_port}",
            endpoint_path="/evaluate",
            timeout=2,
            retry=RetryConfig(max_retries=2),
        )
        try:
            # When / Then: the real HTTP client rejects unknown CAs but honors SSL_CERT_FILE.
            if trusted:
                assert client.request('{"text":"local only"}').body == b'{"text":"local only"}'
            else:
                with pytest.raises(APIError) as error:
                    client.request("{}")
                assert error.value.diagnostic is not None
                assert error.value.diagnostic.transport_error == "connect_error"
                assert error.value.diagnostic.attempts == 1
                assert error.value.diagnostic.termination is None
                assert error.value.__suppress_context__
            assert post.call_count == 1
            sleep.assert_not_called()
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504, 522, 524])
def test_default_http_selection_when_retries_are_enabled(status, timing, monkeypatch) -> None:
    # Given
    post = Mock(side_effect=[response(status), response(200)])
    monkeypatch.setattr(httpx2, "post", post)
    # When
    result = client(RetryConfig(max_retries=1)).request("{}")
    # Then
    assert result.attempts == post.call_count == 2


@pytest.mark.parametrize(
    "retry,status,count",
    [
        ({"max_retries": 1, "status_codes": []}, 503, 1),
        (RetryConfig(max_retries=1, status_codes=()), 503, 1),
        (RetryConfig(max_retries=1, status_codes=(401,)), 401, 2),
        (RetryConfig(max_retries=1, status_codes=(401,)), 503, 1),
    ],
)
def test_explicit_http_selection_when_defaults_are_overridden(retry, status, count, timing, monkeypatch) -> None:
    # Given
    post = Mock(return_value=response(status))
    monkeypatch.setattr(httpx2, "post", post)
    http = client(retry)
    # When
    with pytest.raises(APIError):
        http.request("{}")
    # Then
    assert post.call_count == count


@pytest.mark.parametrize(
    "url,expected",
    [
        (
            "https://USER-CANARY:PASS-CANARY@api.test:8443/root?QUERY-CANARY#FRAGMENT-CANARY",
            "https://api.test:8443/root/generic",
        ),
        ("https://api.test:bad/PRIVATE-CANARY", None),
    ],
)
def test_config_target_when_unsafe_base_url_is_rejected(url, expected) -> None:
    # Given / When
    with pytest.raises(APIConfigError) as caught:
        HTTPClient(base_url=url, endpoint_path="/generic", timeout=2)
    # Then
    assert caught.value.diagnostic.target_url == expected
    assert "CANARY" not in str(caught.value)


@pytest.mark.parametrize("path", ["/check?QUERY-CANARY", "/check#FRAGMENT-CANARY", "/check\nPRIVATE-CANARY"])
def test_config_target_when_endpoint_is_unsafe(path) -> None:
    # Given / When
    with pytest.raises(APIConfigError) as caught:
        HTTPClient(base_url="https://api.test", endpoint_path=path, timeout=2)
    # Then
    assert caught.value.diagnostic.target_url is None
    assert "CANARY" not in str(caught.value)


@pytest.mark.parametrize(
    "cause,reason",
    [
        (socket.gaierror(socket.EAI_NONAME, "DNS-CANARY"), "DNS resolution failed"),
        (OSError(errno.ECONNREFUSED, "SOCKET-CANARY"), "Connection refused"),
        (OSError(errno.ENETUNREACH, "SOCKET-CANARY"), "Network unreachable"),
        (OSError(errno.EHOSTUNREACH, "SOCKET-CANARY"), "Host unreachable"),
        (OSError(errno.ECONNRESET, "SOCKET-CANARY"), "Connection reset"),
        (OSError(errno.EIO, "SOCKET-CANARY"), None),
    ],
)
def test_typed_reason_when_installed_core_backend_wraps_socket_error(cause, reason, timing, monkeypatch) -> None:
    # Given: exercise installed socket -> httpcore2 -> HTTPX2 wrapping, no network or waits.
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    monkeypatch.setattr(socket, "create_connection", Mock(side_effect=cause))
    http = client(RetryConfig(max_retries=1))
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic.reason == reason
    assert (diagnostic.transport_error, diagnostic.attempts) == ("connect_error", 2)
    assert diagnostic.target_url == "https://api.test/v1/decisions"
    assert "CANARY" not in str(caught.value)


@pytest.mark.parametrize(
    "cause,expected",
    [
        (OSError(errno.ECONNRESET, "PRIVATE-CANARY"), "Connection reset"),
        (socket.gaierror(socket.EAI_NONAME, "PRIVATE-CANARY"), "DNS resolution failed"),
        (ssl.SSLError(errno.ECONNREFUSED, "PRIVATE-CANARY"), None),
        (RuntimeError("Connection refused PRIVATE-CANARY"), None),
    ],
)
def test_reason_when_read_error_has_wrapped_context_cycle(cause, expected, monkeypatch) -> None:
    # Given: read errors stay unselected by default, regardless of diagnostic detail.
    outer = httpx2.ReadError("PRIVATE-CANARY")
    middle = RuntimeError("PRIVATE-CANARY")
    outer.__cause__ = middle
    middle.__context__ = cause
    middle.__cause__ = outer

    def fail(*args, **kwargs):
        raise outer

    monkeypatch.setattr(httpx2, "post", fail)
    monkeypatch.setattr("time.sleep", lambda *args: pytest.fail("must not retry read errors"))
    http = HTTPClient(base_url="https://api.test", endpoint_path="/check", timeout=2, retry=RetryConfig(max_retries=1))
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert caught.value.diagnostic.reason == expected
    assert (caught.value.diagnostic.transport_error, caught.value.diagnostic.attempts) == ("read_error", 1)
    assert "CANARY" not in str(caught.value)


def test_generic_reason_when_cause_graph_has_conflicting_socket_details(monkeypatch) -> None:
    # Given
    outer = httpx2.ConnectError("PRIVATE-CANARY")
    outer.__cause__ = OSError(errno.ECONNREFUSED, "PRIVATE-CANARY")
    outer.__context__ = OSError(errno.ECONNRESET, "PRIVATE-CANARY")

    def fail(*args, **kwargs):
        raise outer

    monkeypatch.setattr(httpx2, "post", fail)
    http = HTTPClient(base_url="https://api.test", endpoint_path="/check", timeout=2)
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert caught.value.diagnostic.reason is None


@pytest.mark.parametrize("selected,count", [(False, 1), (True, 2)])
def test_read_reset_reason_when_installed_stream_and_transport_wrap_socket(selected, count, monkeypatch):
    # Given: real installed read mapping and HTTPX2 transport mapping, no socket I/O.
    from httpcore2._backends.sync import SyncStream

    sock = Mock()
    sock.recv.side_effect = OSError(errno.ECONNRESET, "SOCKET-CANARY")
    stream = SyncStream(sock)

    def fail(*args, **kwargs):
        stream.read(1)

    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    monkeypatch.setattr(httpcore2.ConnectionPool, "handle_request", fail)
    monkeypatch.setattr("time.sleep", lambda delay: None)
    http = HTTPClient(
        base_url="https://api.test",
        endpoint_path="/check",
        timeout=2,
        retry=RetryConfig(max_retries=1, transport_errors=("read_error",) if selected else ()),
    )
    # When
    with pytest.raises(APIError) as caught:
        http.request("{}")
    # Then
    assert caught.value.diagnostic.reason == "Connection reset"
    assert (caught.value.diagnostic.transport_error, caught.value.diagnostic.attempts) == ("read_error", count)
    assert sock.recv.call_count == count
    assert "CANARY" not in str(caught.value)
