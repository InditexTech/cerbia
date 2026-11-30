import errno
import socket
import ssl
from collections.abc import Iterator
from math import ceil
from typing import Final

import httpx2
from urllib3.exceptions import InvalidHeader
from urllib3.util.retry import Retry

from ._base import APIModel
from ._diagnostics import TargetURL, TransportError, ValidationReason

_TRANSPORT_TYPES: Final[tuple[tuple[type[httpx2.HTTPError], TransportError], ...]] = (
    (httpx2.ConnectError, "connect_error"),
    (httpx2.ConnectTimeout, "connect_timeout"),
    (httpx2.ReadError, "read_error"),
    (httpx2.ReadTimeout, "read_timeout"),
    (httpx2.WriteError, "write_error"),
    (httpx2.WriteTimeout, "write_timeout"),
    (httpx2.PoolTimeout, "pool_timeout"),
    (httpx2.RemoteProtocolError, "remote_protocol_error"),
)


class HTTPResponse(APIModel):
    """Own immutable metadata for one completed HTTP call, not client-global state.

    Attributes:
        body (bytes): The response body.
        status_code (int): The HTTP status code.
        endpoint (str | None): The endpoint that was called.
        attempts (int): The number of attempts made for this request.
        target_url (str | None): Sanitized scheme, host, explicit port and path.
    """

    body: bytes
    status_code: int
    endpoint: str | None
    attempts: int
    target_url: TargetURL = None


def transport_category(error: Exception) -> TransportError | None:
    """Use only explicitly supported HTTPX2 classes, never exception text.

    Args:
        error (Exception): The exception to categorize.

    Returns:
        TransportError | None: The corresponding transport error category, or None if unsupported.
    """
    return next((category for error_type, category in _TRANSPORT_TYPES if isinstance(error, error_type)), None)


def _exception_chain(error: BaseException) -> Iterator[BaseException]:
    pending = [error]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue

        seen.add(id(current))

        yield current

        pending.extend(item for item in (current.__cause__, current.__context__) if item is not None)


def is_tls_failure(error: BaseException) -> bool:
    """Inspect typed cause/context graphs including HTTPX2/httpcore2 wrapping cycles.

    Args:
        error (BaseException): The exception to inspect.

    Returns:
        bool: True if the error is related to TLS, False otherwise.
    """
    return any(isinstance(current, (ssl.SSLError, ssl.CertificateError)) for current in _exception_chain(error))


def transport_reason(error: Exception) -> ValidationReason | None:
    """Describe unambiguous typed socket causes without changing retry categories.

    Args:
        error (Exception): The transport boundary failure.

    Returns:
        ValidationReason | None: Fixed safe detail, or None for TLS, timeouts or unavailable/ambiguous causes.
    """
    if not isinstance(error, httpx2.NetworkError) or is_tls_failure(error):
        return None

    reasons: set[ValidationReason] = set()
    for current in _exception_chain(error):
        match current:
            case socket.gaierror():
                reasons.add("DNS resolution failed")
            case OSError(errno=errno.ECONNREFUSED):
                reasons.add("Connection refused")
            case OSError(errno=errno.ENETUNREACH):
                reasons.add("Network unreachable")
            case OSError(errno=errno.EHOSTUNREACH):
                reasons.add("Host unreachable")
            case OSError(errno=errno.ECONNRESET):
                reasons.add("Connection reset")

    return next(iter(reasons)) if len(reasons) == 1 else None


def retry_after(value: str | None, cap: float) -> float | None:
    """Return a safe server minimum; infinity denotes a valid wait exceeding the cap.

    Args:
        value (str | None): The value of the Retry-After header.
        cap (float): The maximum allowed wait time.

    Returns:
        float | None: The number of seconds to wait, or None if the header is invalid.
    """
    if value is None:
        return None

    header = value.strip()
    if header.isascii() and header.isdecimal():
        header = header.lstrip("0") or "0"
        if len(header) > len(str(ceil(cap))):
            return float("inf")

    try:
        seconds = Retry(total=False, retry_after_max=ceil(cap) + 1).parse_retry_after(header)
    except (InvalidHeader, ValueError, OverflowError):
        return None

    return float(seconds) if seconds <= cap else float("inf")
