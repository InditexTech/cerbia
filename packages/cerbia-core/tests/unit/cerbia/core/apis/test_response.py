import json
from typing import Literal

import pytest
from cerbia.core.apis import APIError
from cerbia.core.apis._http_policy import HTTPResponse
from cerbia.core.apis._response import parse_response, response_validation_error
from cerbia.core.apis.decisions import DecisionsResponse
from cerbia.core.apis.exceptions import ResponseValidationError
from cerbia.core.apis.systemone import SystemOneResponse
from pydantic import JsonValue, ValidationError

from .protocol_support import CANARY, payload

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(CANARY.encode(), id="invalid-json"),
        pytest.param(b'{"model":"PRIVATE-CANARY","model":"m"}', id="duplicate-key"),
        pytest.param(b"\xffPRIVATE-CANARY", id="invalid-utf8"),
        pytest.param(b"[" * 100000 + b"0" + b"]" * 100000, id="decoder-depth"),
    ],
)
def test_parse_response_rejects_invalid_json_with_completed_http_metadata(body: bytes) -> None:
    # Given
    raw = HTTPResponse(
        body=body,
        endpoint="/v1/decisions",
        status_code=201,
        attempts=2,
        target_url="https://api.test:8443/root/v1/decisions",
    )
    # When
    with pytest.raises(APIError, match="^API request failed") as caught:
        parse_response(raw, DecisionsResponse)
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.category, diagnostic.code, diagnostic.reason) == ("json", "invalid_json", None)
    assert (diagnostic.endpoint, diagnostic.status_code, diagnostic.attempts) == ("/v1/decisions", 201, 2)
    assert diagnostic.target_url == "https://api.test:8443/root/v1/decisions"
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__
    assert CANARY not in str(caught.value)


def test_parse_response_rejects_schema_with_completed_http_metadata() -> None:
    # Given
    body = payload("decisions")
    body["usage"] = {"private": CANARY}
    raw = HTTPResponse(
        body=json.dumps(body).encode(),
        endpoint="/v1/decisions",
        status_code=201,
        attempts=2,
        target_url="https://api.test:8443/root/v1/decisions",
    )
    # When
    with pytest.raises(APIError, match="^API request failed") as caught:
        parse_response(raw, DecisionsResponse)
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.category, diagnostic.code, diagnostic.reason) == ("schema", "invalid_response_schema", None)
    assert diagnostic.target_url == "https://api.test:8443/root/v1/decisions"
    assert (diagnostic.endpoint, diagnostic.status_code, diagnostic.attempts) == ("/v1/decisions", 201, 2)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__
    assert CANARY not in str(caught.value)


@pytest.mark.parametrize(
    "response_type,body",
    [(DecisionsResponse, payload("decisions")), (SystemOneResponse, payload("systemone"))],
)
def test_parse_response_returns_requested_response_model(
    response_type: type[DecisionsResponse] | type[SystemOneResponse], body: dict[str, JsonValue]
) -> None:
    # Given
    raw = HTTPResponse(body=json.dumps(body).encode(), endpoint="/v1/assessment", status_code=200, attempts=1)
    # When
    response = parse_response(raw, response_type)
    # Then
    assert isinstance(response, response_type)
    assert response.model_dump(mode="json") == body


@pytest.mark.parametrize("code,category", [("inconsistent_response", "semantic"), ("assessment_refused", "refusal")])
def test_reason_does_not_select_category_when_semantic_error_is_converted(
    code: Literal["inconsistent_response", "assessment_refused"], category: str
) -> None:
    # Given: the same fixed reason must not override either code's classification.
    error = ResponseValidationError(code, reason="Inconsistent score")
    raw = HTTPResponse(
        body=b"",
        endpoint="/v1/systemone",
        status_code=201,
        attempts=2,
        target_url="https://api.test:8443/root/v1/systemone",
    )
    # When
    converted = response_validation_error(error, raw)
    # Then
    diagnostic = converted.diagnostic
    assert diagnostic is not None
    assert (diagnostic.category, diagnostic.code, diagnostic.reason) == (category, code, "Inconsistent score")
    assert diagnostic.target_url == "https://api.test:8443/root/v1/systemone"
    assert (diagnostic.endpoint, diagnostic.status_code, diagnostic.attempts) == ("/v1/systemone", 201, 2)
    assert str(converted).startswith("API request failed — API failure: category=")


def test_unsafe_reason_is_rejected_when_semantic_error_is_converted(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given
    error = ResponseValidationError()
    monkeypatch.setattr(error, "reason", CANARY)
    raw = HTTPResponse(body=b"", endpoint="/v1/decisions", status_code=200, attempts=1)
    # When
    with pytest.raises(ValidationError) as caught:
        response_validation_error(error, raw)
    # Then
    assert CANARY not in str(caught.value)
