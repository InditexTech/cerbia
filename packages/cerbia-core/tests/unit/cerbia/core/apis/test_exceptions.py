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
    assert error.diagnostic == diagnostic
    assert error_type().diagnostic is None
    assert validation_error.code == code
    assert validation_error.reason == "Inconsistent score"
    assert str(validation_error) == "Inconsistent score"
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


@pytest.mark.parametrize("error_type", [APIError, APIConfigError])
def test_revalidates_diagnostic_before_rendering_untrusted_copy(error_type) -> None:
    # Given
    diagnostic = APIDiagnostic(category="semantic", code="inconsistent_response", attempts=1)
    copied = diagnostic.model_copy(update={"reason": "PRIVATE-CANARY"})
    # When / Then
    with pytest.raises(ValidationError) as caught:
        error_type(diagnostic=copied)
    assert "PRIVATE-CANARY" not in str(caught.value)


@pytest.mark.parametrize("error_type", [APIError, APIConfigError])
def test_stores_sanitized_diagnostic_when_unvalidated_url_copy_is_provided(error_type) -> None:
    # Given: model_copy deliberately bypasses URL validation.
    diagnostic = APIDiagnostic(category="http", code="http_status", status_code=503, attempts=1)
    copied = diagnostic.model_copy(
        update={"target_url": "https://USER-CANARY:PASS-CANARY@api.test:8443/root/check?QUERY-CANARY#FRAGMENT-CANARY"}
    )
    # When
    error = error_type(diagnostic=copied)
    # Then
    assert error.diagnostic is not None
    assert error.diagnostic == diagnostic.model_copy(update={"target_url": "https://api.test:8443/root/check"})
    assert "CANARY" not in repr(error.diagnostic.model_dump())
    assert "target_url=https://api.test:8443/root/check" in str(error)
    assert "CANARY" not in str(error)


def test_omits_unavailable_metadata_when_error_is_rendered() -> None:
    # Given
    error = APIConfigError(diagnostic=APIDiagnostic(category="configuration", code="invalid_url", attempts=0))
    # When
    message = str(error)
    # Then
    assert "category=configuration" in message
    assert "code=invalid_url" in message
    assert "attempts=0" in message
    omitted_fields = ("endpoint", "status_code", "transport_error", "termination", "reason")
    assert all(f"{field}=" not in message for field in omitted_fields)
