import json
import logging
from collections.abc import Mapping, Sequence
from typing import Final

from pydantic import JsonValue, TypeAdapter

from .._base import unique
from .._diagnostics import APIDiagnostic, sanitize_target_url
from .._http import HTTPClient
from .._response import parse_response, response_validation_error
from .._retry import RetryConfig
from ..exceptions import APIConfigError, APIError, ResponseValidationError, log_api_failure
from ._questions import DecisionQuestion
from ._responses import DecisionsResponse
from ._validation import validate_decisions

_ENDPOINT: Final[str] = "/v1/decisions"


class DecisionsClient:
    """Send Decisions text requests and parse typed protocol responses.

    Args:
        model (str): Nonempty model identifier sent with each request.
        base_url (str | None): HTTP(S) base URL, including any path prefix. The fixed
            ``/v1/decisions`` endpoint is appended after removing trailing slashes.
            If omitted, requests fail with APIError.
        timeout (float): Positive finite request timeout in seconds. Defaults to 30.0.
        api_key_provider (str | None): Optional dotted import path to a zero-argument callable returning
            a bearer token. If omitted, no authorization header is added.
        retry (RetryConfig | Mapping[str, JsonValue] | None): Opt-in retry policy; disabled by default.

    Attributes:
        _model (str): Validated model identifier.
        _http (HTTPClient): Transport configured for the fixed Decisions endpoint.

    Raises:
        APIConfigError: If the model, base URL, timeout, or credential-provider configuration is invalid.
    """

    def __init__(
        self,
        *,
        model: str,
        base_url: str | None = None,
        timeout: float = 30.0,
        api_key_provider: str | None = None,
        retry: RetryConfig | Mapping[str, JsonValue] | None = None,
    ) -> None:
        try:
            if not isinstance(model, str) or len(model) == 0:
                safe_base = sanitize_target_url(base_url)
                raise APIConfigError(
                    diagnostic=APIDiagnostic(
                        category="configuration",
                        code="invalid_model",
                        endpoint=_ENDPOINT,
                        target_url=(safe_base.rstrip("/") + _ENDPOINT) if safe_base is not None else None,
                        attempts=0,
                    )
                ) from None
            self._model = model
            self._http = HTTPClient(
                base_url=base_url,
                endpoint_path=_ENDPOINT,
                timeout=timeout,
                api_key_provider=api_key_provider,
                retry=retry,
            )
        except APIConfigError as error:
            log_api_failure(logging.getLogger(__name__), error)
            raise error from None

    def ask(self, text: str, questions: Sequence[DecisionQuestion]) -> DecisionsResponse:
        """Send text and fixed questions once and validate the response against them.

        Args:
            text (str): Text to assess.
            questions (Sequence[DecisionQuestion]): One to 400 questions with unique names.

        Returns:
            DecisionsResponse: Typed response with matching answer names, types, and domains.

        Raises:
            APIError: If input is invalid, the endpoint is unconfigured, credential resolution or HTTP fails,
                or the response is malformed, inconsistent, or contains a refusal.
        """
        try:
            parsed, serialized = self._serialize_request(text, questions)
            raw = self._http.request(serialized)
            response = parse_response(raw, DecisionsResponse)
            try:
                validate_decisions(parsed, response)
            except ResponseValidationError as error:
                raise response_validation_error(error, raw) from None
            except (ValueError, TypeError):
                raise APIError(
                    diagnostic=APIDiagnostic(
                        category="semantic",
                        code="inconsistent_response",
                        endpoint=raw.endpoint,
                        target_url=raw.target_url,
                        status_code=raw.status_code,
                        attempts=raw.attempts,
                    )
                ) from None
            return response
        except APIError as error:
            log_api_failure(logging.getLogger(__name__), error)
            raise error from None

    def _serialize_request(
        self, text: str, questions: Sequence[DecisionQuestion]
    ) -> tuple[tuple[DecisionQuestion, ...], str]:
        diagnostic = APIDiagnostic(
            category="input",
            code="invalid_input",
            endpoint=_ENDPOINT,
            target_url=self._http._target_url,
            attempts=0,
        )
        if not isinstance(text, str):
            raise APIError(diagnostic=diagnostic) from None
        try:
            parsed = TypeAdapter(tuple[DecisionQuestion, ...]).validate_python(questions)
            if not 1 <= len(parsed) <= 400:
                raise APIError(diagnostic=diagnostic) from None
            unique(question.name for question in parsed)
        except (ValueError, TypeError):
            raise APIError(diagnostic=diagnostic) from None
        try:
            body = {
                "model": self._model,
                "input": text,
                "questions": [q.model_dump(mode="json", exclude_none=True) for q in parsed],
            }
            serialized = json.dumps(body, allow_nan=False)
        except (ValueError, TypeError, RecursionError):
            raise APIError(diagnostic=diagnostic.model_copy(update={"code": "request_serialization"})) from None
        return parsed, serialized
