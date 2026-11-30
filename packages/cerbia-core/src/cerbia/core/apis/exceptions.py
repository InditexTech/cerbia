import logging
from typing import Literal

from ..exceptions import CerbIAConfigError, CerbIAError
from ._diagnostics import APIDiagnostic, ValidationReason, format_diagnostic


class ResponseValidationError(ValueError):
    """Identify an inconsistent or refused assessment without upstream error text.

    Args:
        code (Literal["inconsistent_response", "assessment_refused"]): Fixed failure classification.
        reason (ValidationReason | None): Fixed developer-controlled validation reason, if available.

    Attributes:
        code (Literal["inconsistent_response", "assessment_refused"]): Fixed failure classification.
        reason (ValidationReason | None): Fixed developer-controlled validation reason, if available.
    """

    def __init__(
        self,
        code: Literal["inconsistent_response", "assessment_refused"] = "inconsistent_response",
        *,
        reason: ValidationReason | None = None,
    ) -> None:
        self.code = code
        self.reason = reason
        super().__init__(reason if reason is not None else code)


class APIError(CerbIAError):
    """Report an API request or response failure with a fixed message that redacts external details.

    Args:
        diagnostic (APIDiagnostic | None): Optional diagnostic information for the API error.

    Attributes:
        diagnostic (APIDiagnostic | None): Optional diagnostic information for the API error.
    """

    def __init__(self, *, diagnostic: APIDiagnostic | None = None) -> None:
        self.diagnostic = APIDiagnostic.model_validate(diagnostic) if diagnostic is not None else None
        message = "API request failed"
        if self.diagnostic is not None:
            message += f" — {format_diagnostic(self.diagnostic)}"
        super().__init__(message)


class APIConfigError(CerbIAConfigError):
    """Report invalid API client configuration with a fixed message that redacts external details.

    Args:
        diagnostic (APIDiagnostic | None): Optional diagnostic information for the API error.

    Attributes:
        diagnostic (APIDiagnostic | None): Optional diagnostic information for the API error.
    """

    def __init__(self, *, diagnostic: APIDiagnostic | None = None) -> None:
        self.diagnostic = APIDiagnostic.model_validate(diagnostic) if diagnostic is not None else None
        message = "Invalid API configuration"
        if self.diagnostic is not None:
            message += f" — {format_diagnostic(self.diagnostic)}"
        super().__init__(message)


def log_api_failure(logger: logging.Logger, error: APIError | APIConfigError) -> None:
    """Log only validated diagnostic metadata at a client's terminal failure boundary.

    Args:
        logger (logging.Logger): The logger to use for logging the diagnostic.
        error (APIError | APIConfigError): The error containing the diagnostic to log.
    """
    if error.diagnostic is not None:
        diagnostic = APIDiagnostic.model_validate(error.diagnostic)
        logger.error(format_diagnostic(diagnostic), extra=diagnostic.model_dump(exclude_none=True))
