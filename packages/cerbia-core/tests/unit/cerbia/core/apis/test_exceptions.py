import pytest
from cerbia.core.apis import APIConfigError, APIError
from cerbia.core.apis._diagnostics import APIDiagnostic
from cerbia.core.apis.exceptions import ResponseValidationError
from cerbia.core.exceptions import CerbIAConfigError, CerbIAError
from pydantic import ValidationError


@pytest.mark.parametrize(
    ("error_type", "message", "parent"),
    [(APIError, "API request failed", CerbIAError), (APIConfigError, "Invalid API configuration", CerbIAConfigError)],
)
def test_legacy_exception_contract_when_constructed_without_arguments(error_type, message, parent) -> None:
    # Given / When
    error = error_type()
    # Then
    assert str(error) == message
    assert isinstance(error, parent)
    assert isinstance(error, CerbIAError)
    assert not isinstance(APIConfigError(), APIError)


@pytest.mark.parametrize(
    "error_type,code", [(APIError, "inconsistent_response"), (APIConfigError, "assessment_refused")]
)
def test_attaches_diagnostic_when_error_has_safe_metadata(error_type, code) -> None:
    # Given
    diagnostic = APIDiagnostic(category="http", code="http_status", status_code=503, attempts=1)
    validation_error = ResponseValidationError(code, reason="Inconsistent score")
    # When
    error = error_type(diagnostic=diagnostic)
    # Then
    assert error.diagnostic is diagnostic
    assert error_type().diagnostic is None
    assert validation_error.code == code and validation_error.reason == str(validation_error) == "Inconsistent score"
    with pytest.raises(TypeError):
        error_type(diagnostic)


@pytest.mark.parametrize("error_type", [APIError, APIConfigError])
def test_includes_safe_diagnostic_when_error_is_rendered(error_type) -> None:
    # Given
    diagnostic = APIDiagnostic(
        category="http",
        code="http_status",
        endpoint="/v1/decisions",
        status_code=503,
        attempts=4,
        termination="attempt_limit",
        reason="Inconsistent score",
    )
    error = error_type(diagnostic=diagnostic)
    # When
    message = str(error)
    # Then
    expected_prefix = "API request failed" if error_type is APIError else "Invalid API configuration"
    assert message.startswith(f"{expected_prefix} — API failure: ")
    assert "category=http" in message
    assert "code=http_status" in message
    assert "endpoint=/v1/decisions" in message
    assert "status_code=503" in message
    assert "attempts=4" in message
    assert "termination=attempt_limit" in message
    assert "reason=Inconsistent score" in message
    assert "transport_error=" not in message


def test_revalidates_diagnostic_before_rendering_untrusted_copy() -> None:
    # Given
    diagnostic = APIDiagnostic(category="semantic", code="inconsistent_response", attempts=1)
    # When / Then
    with pytest.raises(ValidationError):
        APIError(diagnostic=diagnostic.model_copy(update={"reason": "PRIVATE-CANARY"}))


def test_omits_unavailable_metadata_when_error_is_rendered() -> None:
    # Given
    error = APIConfigError(diagnostic=APIDiagnostic(category="configuration", code="invalid_url", attempts=0))
    # When
    message = str(error)
    # Then
    assert "category=configuration" in message and "code=invalid_url" in message and "attempts=0" in message
    omitted_fields = ("endpoint", "status_code", "transport_error", "termination", "reason")
    assert all(f"{field}=" not in message for field in omitted_fields)
