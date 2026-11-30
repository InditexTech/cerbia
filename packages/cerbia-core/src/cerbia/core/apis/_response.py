import json
from typing import assert_never

from pydantic import JsonValue

from ._base import APIModel, unique_json_pairs
from ._diagnostics import APIDiagnostic, DiagnosticCategory
from ._http_policy import HTTPResponse
from .exceptions import APIError, ResponseValidationError


def parse_response[T: APIModel](raw: HTTPResponse, response_type: type[T]) -> T:
    """Parse JSON and a response schema without retrying or interpreting protocol semantics.

    Args:
        raw (HTTPResponse): The raw HTTP response to parse.
        response_type (type[T]): The expected response model type.

    Returns:
        T: The parsed response model instance.
    """
    try:
        decoded: JsonValue = json.loads(raw.body, object_pairs_hook=unique_json_pairs)
    except (ValueError, TypeError, RecursionError):
        raise APIError(
            diagnostic=APIDiagnostic(
                category="json",
                code="invalid_json",
                endpoint=raw.endpoint,
                target_url=raw.target_url,
                status_code=raw.status_code,
                attempts=raw.attempts,
            )
        ) from None
    try:
        return response_type.model_validate(decoded)
    except (ValueError, TypeError):
        raise APIError(
            diagnostic=APIDiagnostic(
                category="schema",
                code="invalid_response_schema",
                endpoint=raw.endpoint,
                target_url=raw.target_url,
                status_code=raw.status_code,
                attempts=raw.attempts,
            )
        ) from None


def response_validation_error(error: ResponseValidationError, raw: HTTPResponse) -> APIError:
    """Convert a typed semantic failure using fixed classification and completed HTTP metadata.

    Args:
        error (ResponseValidationError): The semantic validation error to convert.
        raw (HTTPResponse): The raw HTTP response associated with the error.

    Returns:
        APIError: The converted API error with fixed diagnostic metadata.
    """
    category: DiagnosticCategory
    match error.code:
        case "assessment_refused":
            category = "refusal"
        case "inconsistent_response":
            category = "semantic"
        case unreachable:
            assert_never(unreachable)
    return APIError(
        diagnostic=APIDiagnostic(
            category=category,
            code=error.code,
            reason=error.reason,
            endpoint=raw.endpoint,
            target_url=raw.target_url,
            status_code=raw.status_code,
            attempts=raw.attempts,
        )
    )
