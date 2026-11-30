import logging

import pytest
from cerbia.core.apis import APIConfigError, APIError
from cerbia.core.apis._diagnostics import APIDiagnostic, format_diagnostic, sanitize_target_url
from cerbia.core.apis.exceptions import log_api_failure
from pydantic import ValidationError


def test_formats_fixed_metadata_when_rendering_diagnostic() -> None:
    # Given
    diagnostic = APIDiagnostic(
        category="http", code="http_status", endpoint="/v1/decisions", status_code=503, attempts=1
    )
    # When
    message = format_diagnostic(diagnostic)
    # Then
    assert message == "API failure: category=http code=http_status endpoint=/v1/decisions status_code=503 attempts=1"


@pytest.mark.parametrize(
    ("category", "code"),
    [
        ("configuration", "invalid_url"),
        ("configuration", "invalid_timeout"),
        ("configuration", "invalid_provider"),
        ("configuration", "invalid_model"),
        ("configuration", "invalid_retry_config"),
        ("credentials", "provider_failed"),
        ("credentials", "invalid_credential"),
        ("input", "missing_endpoint"),
        ("input", "invalid_input"),
        ("input", "request_serialization"),
        ("http", "http_status"),
        ("transport", "transport_failure"),
        ("json", "invalid_json"),
        ("schema", "invalid_response_schema"),
        ("semantic", "inconsistent_response"),
        ("refusal", "assessment_refused"),
    ],
)
def test_fixed_failure_codes_when_each_phase_is_diagnosed(category, code) -> None:
    # Given / When
    diagnostic = APIDiagnostic.model_validate({"category": category, "code": code, "attempts": 0})
    # Then
    assert diagnostic.category == category
    assert diagnostic.code == code


def test_includes_none_for_unavailable_metadata_when_serializing() -> None:
    # Given / When
    diagnostic = APIDiagnostic(category="input", code="invalid_input", attempts=0)
    # Then
    assert diagnostic.model_dump() == {
        "category": "input",
        "code": "invalid_input",
        "endpoint": None,
        "target_url": None,
        "status_code": None,
        "transport_error": None,
        "attempts": 0,
        "termination": None,
        "reason": None,
    }
    with pytest.raises(ValidationError):
        diagnostic.attempts = 2


@pytest.mark.parametrize(
    "data",
    [
        {"category": "canary"},
        {"code": "canary"},
        {"status_code": 99},
        {"status_code": 600},
        {"status_code": True},
        {"status_code": "503"},
        {"attempts": -1},
        {"attempts": True},
        {"termination": "canary"},
        {"transport_error": "ssl_error"},
        {"body": "payload-canary"},
        {"headers": {"Authorization": "credential-canary"}},
        {"reason": "PRIVATE-CANARY\nInconsistent score"},
    ],
)
def test_rejects_diagnostic_when_metadata_is_outside_contract(data) -> None:
    # Given / When / Then
    with pytest.raises(ValidationError):
        APIDiagnostic.model_validate({"category": "http", "code": "http_status", "attempts": 1, **data})


def test_formats_safe_reason_when_available() -> None:
    # Given
    diagnostic = APIDiagnostic.model_validate(
        {"category": "semantic", "code": "inconsistent_response", "attempts": 1, "reason": "Inconsistent score"}
    )
    # When / Then
    assert "reason=Inconsistent score" in format_diagnostic(diagnostic)


@pytest.mark.parametrize("reason", ["PRIVATE-CANARY", "Inconsistent score\nPRIVATE-CANARY", 123])
def test_rejects_unsafe_reason_when_revalidating_or_formatting_copy(reason) -> None:
    # Given: model_copy deliberately does not validate updates.
    diagnostic = APIDiagnostic(category="semantic", code="inconsistent_response", attempts=1)
    copied = diagnostic.model_copy(update={"reason": reason})
    # When / Then
    for validate in (APIDiagnostic.model_validate, format_diagnostic):
        with pytest.raises(ValidationError) as caught:
            validate(copied)
        assert "PRIVATE-CANARY" not in str(caught.value)


@pytest.mark.parametrize(
    "url,expected",
    [
        (
            "https://USER-CANARY:PASS-CANARY@api.test:8443/root/check?QUERY-CANARY#FRAGMENT-CANARY",
            "https://api.test:8443/root/check",
        ),
        ("https://api.test:443/root/check", "https://api.test:443/root/check"),
        ("http://[::1]:8080/café", "http://[::1]:8080/caf%C3%A9"),
        ("https://api.test/root%0Acheck", "https://api.test/root%0Acheck"),
        ("https://api.test/root\nPRIVATE-CANARY", None),
        ("https://api.test\x1b[31m/root", None),
        ("https://api.test:bad/PRIVATE-CANARY", None),
        ("//api.test/PRIVATE-CANARY", None),
        ("file:///PRIVATE-CANARY", None),
    ],
)
def test_target_is_sanitized_when_diagnostic_is_constructed_or_copied(url, expected) -> None:
    # Given / When
    diagnostic = APIDiagnostic(category="http", code="http_status", attempts=1, target_url=url)
    copied = diagnostic.model_copy(update={"target_url": url})
    # Then
    assert diagnostic.target_url == expected
    assert APIDiagnostic.model_validate(copied).target_url == expected
    assert "CANARY" not in format_diagnostic(copied)


@pytest.mark.parametrize("value", [None, 123, True, b"https://api.test/check", ["https://api.test/check"]])
def test_target_is_omitted_when_sanitizer_receives_nonstring(value) -> None:
    # Given / When
    target = sanitize_target_url(value)
    # Then
    assert target is None


@pytest.mark.parametrize("error_type", [APIError, APIConfigError])
def test_log_fields_are_sanitized_when_unvalidated_copy_is_attached(caplog, error_type) -> None:
    # Given: model_copy bypasses construction validation.
    diagnostic = APIDiagnostic(category="http", code="http_status", attempts=1).model_copy(
        update={"target_url": "https://USER-CANARY:PASS-CANARY@api.test/check?QUERY-CANARY#FRAGMENT-CANARY"}
    )
    error = error_type(diagnostic=diagnostic)
    # When
    log_api_failure(logging.getLogger("cerbia.test"), error)
    # Then
    assert caplog.records[0].target_url == "https://api.test/check"
    assert "CANARY" not in caplog.text
    assert "CANARY" not in repr(caplog.records[0].__dict__)
