import errno
import socket
import ssl
from unittest.mock import Mock

import httpcore2
import httpx2
import pytest
from cerbia.core.apis import APIError, RetryConfig
from cerbia.core.apis._http import HTTPClient
from cerbia.core.apis._http_policy import HTTPResponse, retry_after


@pytest.mark.parametrize(
    "value,cap,expected",
    [
        (None, 10, None),
        ("0001", 10, 1.0),
        ("Thu, 01 Jan 1970 00:00:09 GMT", 10, 9.0),
        ("broken date", 10, None),
        ("9" * 5000, 10, float("inf")),
        ("0" * 5000 + "1", 10, 1.0),
        ("11", 10, float("inf")),
        ("1", 0.5, float("inf")),
        ("50000", 60000, 50000.0),
        ("Thu, 01 Jan 1970 13:53:20 GMT", 60000, 50000.0),
    ],
)
def test_server_minimum_when_header_is_parsed(value, cap, expected, monkeypatch: pytest.MonkeyPatch) -> None:
    # Given: a fixed clock also exposes urllib3's default six-hour cap.
    monkeypatch.setattr("time.time", lambda: 0.0)
    # When
    actual = retry_after(value, cap)
    # Then
    assert actual == expected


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


def test_target_is_sanitized_when_http_response_is_constructed() -> None:
    # Given / When
    raw = HTTPResponse(
        body=b"",
        status_code=200,
        endpoint="/check",
        attempts=1,
        target_url="https://USER-CANARY:PASS-CANARY@api.test:8443/check?QUERY-CANARY#FRAGMENT-CANARY",
    )
    # Then
    assert raw.target_url == "https://api.test:8443/check"
    assert "CANARY" not in repr(raw)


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
