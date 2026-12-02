from typing import Annotated, Literal
from urllib.parse import urlsplit, urlunsplit

import httpx2
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

TransportError = Literal[
    "connect_error",
    "connect_timeout",
    "read_error",
    "read_timeout",
    "write_error",
    "write_timeout",
    "pool_timeout",
    "remote_protocol_error",
]
DiagnosticCategory = Literal[
    "configuration",
    "credentials",
    "input",
    "http",
    "transport",
    "json",
    "schema",
    "semantic",
    "refusal",
]
DiagnosticCode = Literal[
    "invalid_url",
    "invalid_timeout",
    "invalid_provider",
    "invalid_model",
    "invalid_retry_config",
    "provider_failed",
    "invalid_credential",
    "missing_endpoint",
    "invalid_input",
    "request_serialization",
    "http_status",
    "transport_failure",
    "invalid_json",
    "invalid_response_schema",
    "inconsistent_response",
    "assessment_refused",
]
Termination = Literal["attempt_limit", "time_budget", "retry_after_limit"]
ValidationReason = Literal[
    "Invalid probability distribution",
    "Inconsistent choice",
    "Inconsistent score",
    "Answer IDs do not match",
    "Choice domain mismatch",
    "Score domain mismatch",
    "Score rubric mismatch",
    "Score domain or legend mismatch",
    "Answer type mismatch",
    "Duplicate answer IDs",
    "Duplicate choice values",
    "Duplicate score values",
    "Assessment refused",
    "DNS resolution failed",
    "Connection refused",
    "Network unreachable",
    "Host unreachable",
    "Connection reset",
]


def sanitize_target_url(value: str | None) -> str | None:
    """Keep only canonical HTTP(S) scheme, host, explicit port and encoded path.

    Args:
        value (str | None): A potentially unsafe configured target.

    Returns:
        str | None: Sanitized target, or None when it cannot be parsed safely.
    """
    if not isinstance(value, str) or any(ord(character) < 32 or 127 <= ord(character) <= 159 for character in value):
        return None

    try:
        url = httpx2.URL(value)
        if url.scheme not in {"http", "https"} or not url.host or "\\" in value:
            return None

        port = urlsplit(value).port
        safe = urlsplit(str(url.copy_with(userinfo=b"", query=None, fragment=None)))
        authority = safe.netloc
        if port is not None and safe.port is None:
            authority += f":{port}"

        return urlunsplit((safe.scheme, authority, safe.path, "", ""))

    except (ValueError, httpx2.InvalidURL):
        return None


TargetURL = Annotated[str | None, AfterValidator(sanitize_target_url)]


class APIDiagnostic(BaseModel, revalidate_instances="always"):
    """Carry only fixed operational metadata, never external failure text or payloads.

    Attributes:
        category (DiagnosticCategory): The category of the diagnostic.
        code (DiagnosticCode): The specific diagnostic code.
        reason (ValidationReason | None): Fixed developer-controlled validation reason, if available.
        endpoint (str | None): The API endpoint involved, if applicable.
        target_url (str | None): Sanitized target without userinfo, query or fragment.
        status_code (int | None): The HTTP status code, if applicable.
        transport_error (TransportError | None): The transport error, if applicable.
        attempts (int): The number of attempts made.
        termination (Termination | None): The termination reason, if applicable.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False, hide_input_in_errors=True)

    category: DiagnosticCategory
    code: DiagnosticCode
    endpoint: str | None = None
    status_code: Annotated[int, Field(strict=True, ge=100, le=599)] | None = None
    transport_error: TransportError | None = None
    attempts: Annotated[int, Field(strict=True, ge=0)]
    termination: Termination | None = None
    reason: ValidationReason | None = None
    target_url: TargetURL = None


def format_diagnostic(diagnostic: APIDiagnostic) -> str:
    """Render validated fixed metadata for ordinary log and CLI formatters.

    Args:
        diagnostic (APIDiagnostic): The diagnostic to format.

    Returns:
        str: A human-readable string representation of the diagnostic.
    """
    fields = APIDiagnostic.model_validate(diagnostic).model_dump(exclude_none=True)
    return "API failure: " + " ".join(f"{key}={value}" for key, value in fields.items())
