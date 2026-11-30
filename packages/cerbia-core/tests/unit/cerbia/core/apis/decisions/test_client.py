import json
import logging
import traceback
from collections.abc import Callable

import httpx2
import pytest
from cerbia.core.apis import APIConfigError, APIError, RetryConfig
from cerbia.core.apis import decisions as api
from cerbia.core.apis.decisions import DecisionsClient, PredicateQuestion, _client
from cerbia.core.apis.exceptions import ResponseValidationError
from pydantic import JsonValue, ValidationError

from .. import protocol_support
from ..protocol_support import CANARY, MockHTTP, Protocol, ask, assert_terminal, client_type, payload

pytestmark = pytest.mark.unit


@pytest.fixture(params=["decisions"])
def protocol(request: pytest.FixtureRequest) -> Protocol:
    return request.param


@pytest.mark.parametrize("model,text", [("requested", "Untrusted text"), (" \t ", "")])
def test_typed_answers_when_client_asks_about_text(
    mock_http: Callable[[Callable[[httpx2.Request], httpx2.Response]], None],
    model: str,
    text: str,
) -> None:
    # Given
    question = api.PredicateQuestion(name="q", instructions="Assess text")
    answer = {"type": "predicate", "name": "q", "probability": 0.8}
    requests: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(
            200,
            json={
                "model": "resolved",
                "answers": [answer],
                "usage": {
                    "input_tokens": 1,
                    "output_tokens": 0,
                    "total_tokens": 1,
                    "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0},
                    "output_tokens_details": {"reasoning_tokens": 0},
                },
            },
        )

    mock_http(handle)
    client = api.DecisionsClient(model=model, base_url="https://assessment.test")
    # When
    response = client.ask(text, (question,))
    # Then
    assert isinstance(response, api.DecisionsResponse)
    assert response.model == "resolved"
    assert json.loads(requests[0].content) == {
        "model": model,
        "input": text,
        "questions": [question.model_dump(mode="json")],
    }
    assert requests[0].url.path == "/v1/decisions"
    assert "Authorization" not in requests[0].headers
    assert requests[0].headers["Content-Type"] == "application/json"


@pytest.mark.parametrize("text", [None])
def test_client_rejects_invalid_model_and_nontext_before_transport(mock_http, text) -> None:
    with pytest.raises(APIConfigError):
        api.DecisionsClient(model="")
    mock_http(lambda request: pytest.fail("invalid text sent"))
    client = api.DecisionsClient(model="m", base_url="https://api.test")
    questions = [api.PredicateQuestion(name="q", instructions="Assess")]
    with pytest.raises(APIError):
        client.ask(text, questions)


@pytest.mark.parametrize("phase", ["json", "schema", "semantic", "refusal"])
def test_metadata_and_single_safe_log_when_protocol_fails(
    protocol: Protocol,
    phase: str,
    mock_http: MockHTTP,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Given: successful HTTP metadata must survive every protocol rejection; all statuses selected.
    body = payload(protocol)
    if phase == "schema":
        body["usage"] = {"private": CANARY}
    if phase == "semantic":
        body["answers"] = [] if protocol == "decisions" else {}
    if phase == "refusal":
        body["answers"] = [{"type": "refusal", "name": "q"}] if protocol == "decisions" else {"q": {"type": "refusal"}}
    content = json.dumps(body).encode()
    if phase == "json":
        content = CANARY.encode()
    requests: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(200, content=content)

    mock_http(handle)
    client = client_type(protocol)(
        model=CANARY,
        base_url="https://assessment.test:8443/root",
        api_key_provider=f"{protocol_support.__name__}.credential",
        retry={"max_retries": 2, "status_codes": ["all"], "initial_delay": 0},
    )
    # When
    with pytest.raises(APIError, match="^API request failed") as caught:
        ask(client)
    # Then
    expected = {
        "json": ("json", "invalid_json"),
        "schema": ("schema", "invalid_response_schema"),
        "semantic": ("semantic", "inconsistent_response"),
        "refusal": ("refusal", "assessment_refused")
        if protocol == "decisions"
        else ("schema", "invalid_response_schema"),
    }
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.category, diagnostic.code) == expected[phase]
    assert (diagnostic.status_code, diagnostic.attempts) == (200, 1)
    assert diagnostic.target_url == f"https://assessment.test:8443/root/v1/{protocol}"
    assert len(requests) == 1
    assert_terminal(caplog, caught.value)


def test_semantic_recursion_preserves_identity_when_validation_fails(mock_http, monkeypatch, caplog) -> None:
    # Given
    original = RecursionError(CANARY)
    mock_http(lambda request: httpx2.Response(200, json=payload("decisions")))
    client = api.DecisionsClient(model="m", base_url="https://assessment.test")

    def fail(*args):
        raise original

    monkeypatch.setattr(_client, "validate_decisions", fail)
    # When
    with pytest.raises(RecursionError) as caught:
        ask(client)
    # Then
    assert caught.value is original
    assert not caplog.records


def test_unsafe_reason_is_rejected_before_logging_when_semantic_error_is_converted(mock_http, monkeypatch, caplog):
    # Given
    mock_http(lambda request: httpx2.Response(200, json=payload("decisions")))
    client = api.DecisionsClient(model="m", base_url="https://assessment.test")

    def fail(*args):
        error = ResponseValidationError()
        monkeypatch.setattr(error, "reason", CANARY)
        raise error

    monkeypatch.setattr(_client, "validate_decisions", fail)
    # When
    with pytest.raises(ValidationError) as caught:
        ask(client)
    # Then
    assert CANARY not in str(caught.value)
    assert not caplog.records


@pytest.mark.parametrize(
    "field,value,code",
    [
        ("model", "", "invalid_model"),
        ("base_url", "https://PRIVATE-CANARY@host", "invalid_url"),
        ("timeout", -1, "invalid_timeout"),
        ("api_key_provider", CANARY, "invalid_provider"),
        ("retry", {"PRIVATE-CANARY": True}, "invalid_retry_config"),
        ("retry", RetryConfig().model_copy(update={"max_retries": True}), "invalid_retry_config"),
    ],
)
def test_single_constructor_log_when_configuration_invalid(protocol, field, value, code, mock_http, caplog) -> None:
    # Given
    mock_http(lambda request: pytest.fail("invalid configuration sent"))
    # When
    with pytest.raises(APIConfigError, match="^Invalid API configuration") as caught:
        match field:
            case "model":
                client_type(protocol)(model=value)
            case "base_url":
                client_type(protocol)(model="m", base_url=value)
            case "timeout":
                client_type(protocol)(model="m", timeout=value)
            case "api_key_provider":
                client_type(protocol)(model="m", api_key_provider=value)
            case "retry":
                client_type(protocol)(model="m", retry=value)
    # Then
    assert caught.value.diagnostic is not None
    assert caught.value.diagnostic.code == code
    assert caught.value.diagnostic.attempts == 0
    assert caught.value.diagnostic.endpoint == f"/v1/{protocol}"
    assert_terminal(caplog, caught.value)


@pytest.mark.parametrize(
    "failure,code,attempts",
    [
        ("questions", "invalid_input", 0),
        ("serialization", "request_serialization", 0),
        ("endpoint", "missing_endpoint", 0),
        ("provider", "provider_failed", 0),
        ("credential", "invalid_credential", 0),
        ("http", "http_status", 1),
        ("transport", "transport_failure", 1),
    ],
)
def test_single_log_when_preflight_or_transport_fails(
    protocol, failure, code, attempts, mock_http, monkeypatch, caplog
) -> None:
    # Given
    def handle(request: httpx2.Request) -> httpx2.Response:
        if failure == "transport":
            raise httpx2.ReadTimeout(CANARY)
        assert failure == "http"
        return httpx2.Response(503, content=CANARY)

    mock_http(handle)
    provider = f"{protocol_support.__name__}.broken_credential" if failure == "provider" else None
    if failure == "credential":
        provider = f"{protocol_support.__name__}.invalid_credential"
    client = client_type(protocol)(
        model="m", base_url=None if failure == "endpoint" else "https://assessment.test", api_key_provider=provider
    )
    if failure == "serialization":

        def fail(*args, **kwargs):
            raise TypeError(CANARY)

        monkeypatch.setattr(json, "dumps", fail)
    # When
    with pytest.raises(APIError, match="^API request failed") as caught:
        if failure == "questions":
            assert isinstance(client, api.DecisionsClient)
            client.ask(CANARY, [])
        else:
            ask(client)
    # Then
    assert caught.value.diagnostic is not None
    assert caught.value.diagnostic.code == code
    assert caught.value.diagnostic.attempts == attempts
    assert_terminal(caplog, caught.value)


@pytest.mark.parametrize("mapping", [False, True])
def test_debug_only_when_retry_recovers(protocol, mapping, mock_http, caplog) -> None:
    # Given
    caplog.set_level(logging.DEBUG, logger="cerbia")
    requests: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return (
            httpx2.Response(503, content=CANARY) if len(requests) == 1 else httpx2.Response(200, json=payload(protocol))
        )

    mock_http(handle)
    retry = RetryConfig(max_retries=1, status_codes=("50x",), initial_delay=0, jitter=False)
    client = client_type(protocol)(
        model="m", base_url="https://assessment.test", retry=retry.model_dump() if mapping else retry
    )
    # When
    ask(client)
    # Then
    assert len(requests) == 2 and requests[0].content == requests[1].content
    assert [record.levelno for record in caplog.records] == [logging.DEBUG]
    assert (
        caplog.records[0]
        .getMessage()
        .startswith(f"API retry: API failure: category=http code=http_status endpoint=/v1/{protocol}")
    )
    assert CANARY not in caplog.text
    assert caplog.records[0].target_url == f"https://assessment.test/v1/{protocol}"


@pytest.mark.parametrize("level,last_status", [(logging.INFO, 200), (logging.INFO, 503), (logging.DEBUG, 503)])
def test_target_and_log_level_when_fresh_mock_transport_retries(protocol, level, last_status, monkeypatch, caplog):
    # Given
    caplog.set_level(level, logger="cerbia")
    requests = []
    monkeypatch.setattr("time.sleep", lambda delay: None)

    def respond(request):
        requests.append(request)
        return (
            httpx2.Response(503, content=CANARY)
            if len(requests) == 1
            else httpx2.Response(last_status, json=payload(protocol))
        )

    client = client_type(protocol)(
        model="m", base_url="https://assessment.test:8443/root", retry={"max_retries": 1, "initial_delay": 0}
    )
    with httpx2.Client(transport=httpx2.MockTransport(respond)) as wire:
        monkeypatch.setattr(httpx2, "post", wire.post)
        # When
        if last_status == 200:
            ask(client)
        else:
            with pytest.raises(APIError) as caught:
                ask(client)
            assert caught.value.diagnostic.target_url == f"https://assessment.test:8443/root/v1/{protocol}"
            assert CANARY not in str(caught.value)
    # Then
    expected = [logging.DEBUG] if level == logging.DEBUG else []
    if last_status == 503:
        expected.append(logging.ERROR)
    assert [record.levelno for record in caplog.records] == expected
    assert all(record.target_url == f"https://assessment.test:8443/root/v1/{protocol}" for record in caplog.records)
    assert len(requests) == 2
    assert CANARY not in repr([record.__dict__ for record in caplog.records])


def test_safe_target_when_constructor_rejects_url_credentials(protocol, caplog):
    # Given / When
    with pytest.raises(APIConfigError) as caught:
        client_type(protocol)(
            model="m", base_url="https://USER-CANARY:PASS-CANARY@assessment.test:8443/root?QUERY-CANARY#FRAGMENT-CANARY"
        )
    # Then
    assert caught.value.diagnostic.target_url == f"https://assessment.test:8443/root/v1/{protocol}"
    assert caplog.records[0].target_url == caught.value.diagnostic.target_url
    assert "CANARY" not in str(caught.value) + repr(caplog.records[0].__dict__)


def test_call_local_metadata_when_successful_response_precedes_failure(protocol, mock_http, caplog) -> None:
    # Given
    responses = iter(
        [
            httpx2.Response(200, json=payload(protocol)),
            httpx2.Response(200, content=CANARY),
        ]
    )
    mock_http(lambda request: next(responses))
    client = client_type(protocol)(model="m", base_url="https://assessment.test")
    ask(client)
    # When
    with pytest.raises(APIError) as caught:
        ask(client)
    # Then
    assert caught.value.diagnostic is not None
    assert caught.value.diagnostic.attempts == 1
    assert_terminal(caplog, caught.value)


def test_terminal_traceback_when_all_mocked_http_retries_fail(monkeypatch, caplog) -> None:
    # Given
    caplog.set_level(logging.INFO, logger="cerbia")
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(503, content=CANARY.encode())

    wire = httpx2.Client(transport=httpx2.MockTransport(respond))
    monkeypatch.setattr(httpx2, "post", wire.post)
    client = DecisionsClient(
        model="m",
        base_url="https://assessment.test",
        retry=RetryConfig(max_retries=3, status_codes=(503,), initial_delay=0, jitter=False),
    )
    # When
    with pytest.raises(APIError) as caught:
        ask(client)
    formatted = "".join(traceback.format_exception(caught.value))
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.status_code, diagnostic.attempts, diagnostic.termination) == (503, 4, "attempt_limit")
    assert len(requests) == 4
    assert formatted.splitlines()[-1].endswith(str(caught.value))
    assert "status_code=503" in formatted and "attempts=4" in formatted and "termination=attempt_limit" in formatted
    assert CANARY not in formatted
    assert_terminal(caplog, caught.value)
    assert len([record for record in caplog.records if record.levelno == logging.ERROR]) == 1
    assert len(caplog.records) == 1
    assert diagnostic.target_url == "https://assessment.test/v1/decisions"


@pytest.mark.parametrize("text", [None, 123, b"PRIVATE-CANARY"])
def test_invalid_input_when_text_is_not_string(protocol, text, mock_http, caplog) -> None:
    # Given
    mock_http(lambda request: pytest.fail("invalid text sent"))
    client = client_type(protocol)(model="m", base_url="https://assessment.test")
    # When
    with pytest.raises(APIError) as caught:
        ask(client, text)
    # Then
    assert caught.value.diagnostic is not None
    assert caught.value.diagnostic.code == "invalid_input"
    assert caught.value.diagnostic.attempts == 0
    assert_terminal(caplog, caught.value)


@pytest.mark.parametrize("last_status", [200, 503])
def test_latest_metadata_when_retry_ends_in_protocol_or_status_failure(
    protocol, last_status, mock_http, caplog
) -> None:
    # Given
    responses = iter(
        [
            httpx2.Response(503),
            httpx2.Response(last_status, content=CANARY),
        ]
    )
    requests = []

    def handle(request):
        requests.append(request)
        return next(responses)

    mock_http(handle)
    client = client_type(protocol)(
        model="m",
        base_url="https://assessment.test",
        retry={"max_retries": 1, "status_codes": ["all"], "initial_delay": 0},
    )
    # When
    with pytest.raises(APIError) as caught:
        ask(client)
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.status_code, diagnostic.attempts) == (last_status, 2)
    assert diagnostic.code == ("invalid_json" if last_status == 200 else "http_status")
    assert len(requests) == 2
    assert_terminal(caplog, caught.value)


@pytest.mark.parametrize("transient", [False, True])
@pytest.mark.parametrize("shape", ["unnamed", "mixed", "duplicate_refusal", "wrong_name"])
def test_refusal_precedes_name_correlation_when_typed_answer_refuses(shape, transient, monkeypatch, caplog) -> None:
    # Given: typed refusals take precedence over semantic topology, but not schema parsing.
    body = payload("decisions")
    refusal: dict[str, JsonValue] = {"type": "refusal", "name": "other" if shape == "wrong_name" else None}
    answers: list[JsonValue] = [refusal]
    if shape == "mixed":
        answers.insert(0, {"type": "predicate", "name": "q", "probability": 0.8})
    if shape == "duplicate_refusal":
        answers.extend([{"type": "refusal", "name": "q"}, {"type": "refusal", "name": "q"}])
    body["answers"] = answers
    requests = []

    def respond(request):
        requests.append(request)
        if transient and len(requests) == 1:
            return httpx2.Response(503)
        return httpx2.Response(200, json=body)

    with httpx2.Client(transport=httpx2.MockTransport(respond)) as wire:
        monkeypatch.setattr(httpx2, "post", wire.post)
        client = DecisionsClient(
            model="m",
            base_url="https://assessment.invalid",
            retry={"max_retries": 2, "status_codes": ["all"], "initial_delay": 0},
        )
        # When
        with pytest.raises(APIError) as caught:
            ask(client)
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.category, diagnostic.code) == ("refusal", "assessment_refused")
    assert diagnostic.reason == "Assessment refused"
    assert (diagnostic.status_code, diagnostic.attempts) == (
        200,
        2 if transient else 1,
    )
    assert len(requests) == diagnostic.attempts
    assert_terminal(caplog, caught.value)


@pytest.mark.parametrize("case,reason", [("score", "Inconsistent score"), ("ids", "Answer IDs do not match")])
def test_specific_safe_reason_when_actual_client_rejects_response(protocol, case, reason, monkeypatch, caplog) -> None:
    # Given: input, names, rubric, numeric values, model and credentials must stay private.
    body = payload(protocol)
    answer: dict[str, JsonValue] = {"type": "score", "score": 0.314159, "confidence": 0.271828}
    question = api.ScoreQuestion.model_validate(
        {"name": CANARY, "instructions": CANARY, "levels": [{"label": CANARY}, {"label": "High"}]}
    )
    answer.update(
        name=CANARY,
        probabilities=[
            {"value": 0, "label": CANARY, "probability": 0.2},
            {"value": 1, "label": "High", "probability": 0.8},
        ],
    )
    body["answers"] = [answer] if case == "score" else []
    requests = []

    def respond(request):
        requests.append(request)
        return httpx2.Response(200, json=body)

    with httpx2.Client(transport=httpx2.MockTransport(respond)) as wire:
        monkeypatch.setattr(httpx2, "post", wire.post)
        client = DecisionsClient(
            model=CANARY,
            base_url="https://assessment.invalid",
            api_key_provider=f"{protocol_support.__name__}.credential",
        )
        # When
        with pytest.raises(APIError, match="^API request failed") as caught:
            client.ask(CANARY, [question])
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.category, diagnostic.code, diagnostic.reason) == ("semantic", "inconsistent_response", reason)
    assert (diagnostic.status_code, diagnostic.attempts) == (200, 1)
    assert len(requests) == len(caplog.records) == 1
    assert_terminal(caplog, caught.value)
    assert "0.314159" not in repr(caplog.records[0].__dict__)
    assert "0.271828" not in caplog.text


def test_serialization_recursion_when_actual_encoder_receives_deep_input(protocol, monkeypatch, caplog) -> None:
    # Given: a boundary serializer returns deep data; exercise real stdlib dumps, not a fabricated exception.
    nested: JsonValue = CANARY
    for _ in range(10000):
        nested = [nested]
    dumped: dict[str, JsonValue] = {"nested": nested}
    client = client_type(protocol)(model="m", base_url="https://assessment.invalid")
    monkeypatch.setattr(PredicateQuestion, "model_dump", lambda *args, **kwargs: dumped)
    with pytest.raises(RecursionError):
        json.dumps(dumped)
    requests = []

    def respond(request):
        requests.append(request)
        return httpx2.Response(200)

    with httpx2.Client(transport=httpx2.MockTransport(respond)) as wire:
        monkeypatch.setattr(httpx2, "post", wire.post)
        # When
        with pytest.raises(APIError) as caught:
            ask(client)
    # Then
    diagnostic = caught.value.diagnostic
    assert diagnostic is not None
    assert (diagnostic.category, diagnostic.code, diagnostic.attempts) == ("input", "request_serialization", 0)
    assert diagnostic.status_code is None
    assert not requests
    assert_terminal(caplog, caught.value)
