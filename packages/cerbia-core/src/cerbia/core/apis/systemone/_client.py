import json
import logging
from collections.abc import Mapping
from typing import Final

from pydantic import JsonValue, TypeAdapter

from .._base import Identifier
from .._diagnostics import APIDiagnostic, sanitize_target_url
from .._http import HTTPClient
from .._response import parse_response, response_validation_error
from .._retry import RetryConfig
from ..exceptions import APIConfigError, APIError, ResponseValidationError, log_api_failure
from ._questions import SystemOneQuestion
from ._responses import SystemOneResponse
from ._validation import validate_systemone

_ENDPOINT: Final[str] = "/v1/systemone"


class SystemOneClient:
    """Send System One text requests and parse typed responses without scanner policy.

    Args:
        model (str): Non-empty model identifier sent with each request.
        base_url (str | None): HTTP(S) base URL to which the fixed ``/v1/systemone`` path is appended.
            Defaults to ``None``, which allows construction but prevents requests.
        timeout (float): Finite, positive HTTP timeout in seconds. Defaults to ``30.0``.
        api_key_provider (str | None): Optional dotted import path to a zero-argument callable returning a bearer key.
            Defaults to ``None``, which sends no authorization header.
        retry (RetryConfig | Mapping[str, JsonValue] | None): Opt-in retry policy; disabled by default.

    Raises:
        APIConfigError: If the model, base URL, timeout, or credential-provider import or callability is invalid.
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

    def ask(self, text: str, questions: Mapping[str, SystemOneQuestion]) -> SystemOneResponse:
        """Send text and fixed questions once, rejecting malformed or inconsistent responses.

        Args:
            text (str): Text sent as the request's ``state`` without coercion.
            questions (Mapping[str, SystemOneQuestion]): Non-empty mapping of non-empty question IDs to typed questions.

        Returns:
            SystemOneResponse: Parsed response matching every requested question ID, answer type, and domain.

        Raises:
            APIError: If input validation or serialization fails, the base URL is missing, credentials fail at runtime,
                or the HTTP request fails. Also raised for malformed responses, including duplicate JSON keys, missing
                or extra answers, mismatched answer types or domains, invalid distributions, or inconsistent scores.
        """
        try:
            keyed, serialized = self._serialize_request(text, questions)
            raw = self._http.request(serialized)
            response = parse_response(raw, SystemOneResponse)
            try:
                validate_systemone(keyed, response)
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
        self, text: str, questions: Mapping[str, SystemOneQuestion]
    ) -> tuple[dict[str, SystemOneQuestion], str]:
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
            keyed = TypeAdapter(dict[Identifier, SystemOneQuestion]).validate_python(questions)
            if not keyed:
                raise APIError(diagnostic=diagnostic) from None
        except (ValueError, TypeError):
            raise APIError(diagnostic=diagnostic) from None
        try:
            body = {
                "model": self._model,
                "state": text,
                "questions": {
                    key: {**q.model_dump(mode="json", exclude_unset=True), "type": q.type} for key, q in keyed.items()
                },
            }
            serialized = json.dumps(body, allow_nan=False)
        except (ValueError, TypeError, RecursionError):
            raise APIError(diagnostic=diagnostic.model_copy(update={"code": "request_serialization"})) from None
        return keyed, serialized
