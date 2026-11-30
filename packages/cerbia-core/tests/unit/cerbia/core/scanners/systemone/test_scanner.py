import httpx2
import pytest
from cerbia.core.apis.systemone import NoulQuestion, SystemOneResponse
from cerbia.core.exceptions import CerbIAConfigError, CerbIAError
from cerbia.core.models.scans import ScanOutcome
from cerbia.core.scanners import SystemOneScanner
from cerbia.core.types import Action, ContentType, Severity

pytestmark = pytest.mark.unit


def subject() -> SystemOneScanner:
    return SystemOneScanner({"q": NoulQuestion()}, "application_policy.evaluate_answers", "m")


def test_evaluator_receives_systemone_response_and_owns_risk(mocker) -> None:
    scanner = subject()
    response = mocker.Mock(spec=SystemOneResponse)
    ask = mocker.patch.object(scanner._api, "ask", return_value=response)
    outcome = ScanOutcome(risk_score=0.2, rationale="Application owned")
    evaluator = mocker.Mock(return_value=outcome)
    scanner._evaluator = evaluator

    assert scanner.scan("text") is outcome

    evaluator.assert_called_once_with(response)
    ask.assert_called_once_with("text", {"q": NoulQuestion()})


@pytest.mark.parametrize("path", ["literal", "application_policy.missing", "application_policy.__name__"])
def test_evaluator_configuration_rejects_invalid_import_or_callable(path: str) -> None:
    questions = {"q": NoulQuestion()}
    with pytest.raises(CerbIAConfigError):
        SystemOneScanner(questions, path, "m")


def test_evaluator_exception_keeps_cause_and_invalid_result_is_owned(mocker, monkeypatch) -> None:
    scanner = subject()
    mocker.patch.object(scanner._api, "ask", return_value=mocker.Mock())
    original = RuntimeError("private application")

    def fail(response):
        raise original

    scanner._evaluator = fail

    with pytest.raises(CerbIAError, match="System One evaluator raised") as caught:
        scanner.scan("text")
    assert caught.value.__cause__ is original
    monkeypatch.setattr(scanner, "_evaluator", lambda response: None)
    with pytest.raises(CerbIAError, match="Evaluator must return ScanOutcome"):
        scanner.scan("text")


@pytest.mark.parametrize(
    "questions",
    [
        {},
        {"": {"type": "noul"}},
        {1: {"type": "noul"}},
        [{"type": "predicate", "name": "q"}],
        {"q": {"type": "predicate"}},
    ],
)
def test_question_boundary_rejects_invalid_ids_shape_and_other_protocol(questions) -> None:
    with pytest.raises(CerbIAConfigError, match="Invalid System One scanner questions"):
        SystemOneScanner(questions, "application_policy.evaluate_answers", "m")


def test_legacy_fields_when_all_arguments_are_positional(monkeypatch, application_outcome) -> None:
    # Given / When
    scanner = SystemOneScanner(
        {"q": NoulQuestion()},
        "application_policy.evaluate_answers",
        "m",
        "https://assessment.test",
        7,
        None,
        Severity.LOW,
        Action.WARN,
        [ContentType.TEXT],
    )
    # Then
    assert (scanner.severity, scanner.action, scanner.content_types) == (Severity.LOW, Action.WARN, (ContentType.TEXT,))
    assert scanner._api._http._retry.max_retries == 0
    requests = []

    def handle(request):
        requests.append(request)
        return httpx2.Response(
            200,
            json={
                "model": "m",
                "answers": {"q": {"type": "noul", "noul": 0.8}},
                "usage": {"input_tokens": 1, "output_tokens": 0},
            },
        )

    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", lambda self, request: handle(request))
    assert scanner.scan("canary") is application_outcome
    assert len(requests) == 1


@pytest.mark.parametrize("mapping", [True, False])
def test_retry_forwarded_when_keyword_model_or_mapping(mapping: bool) -> None:
    from cerbia.core.apis import RetryConfig

    # Given
    retry = RetryConfig(max_retries=1, status_codes=("x01",), initial_delay=0)
    # When
    scanner = SystemOneScanner(
        {"q": NoulQuestion()},
        "application_policy.evaluate_answers",
        "m",
        retry=retry.model_dump() if mapping else retry,
    )
    # Then
    assert scanner._api._http._retry == retry
