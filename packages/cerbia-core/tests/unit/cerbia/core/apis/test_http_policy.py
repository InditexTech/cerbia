import pytest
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
