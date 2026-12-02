from cerbia.core.apis._diagnostics import APIDiagnostic
from cerbia.core.models.scans import ScanOutcome
from cerbia.core.types import Action, ContentType, Severity


class _ScannerStub:
    def __init__(
        self,
        scanner_id: str,
        outcome: ScanOutcome,
        *,
        severity: Severity = Severity.MEDIUM,
        action: Action = Action.PASS,
        content_types: tuple[ContentType, ...] | None = None,
    ) -> None:
        self.scanner_id = scanner_id
        self.scanner_name = scanner_id.replace("-", " ").title()
        self.outcome = outcome
        self.severity = severity
        self.action = action
        self.content_types = content_types
        self.calls: list[str] = []
        self.error: BaseException | None = None

    def scan(self, text: str) -> ScanOutcome:
        self.calls.append(text)
        if self.error is not None:
            raise self.error
        return self.outcome


def scanner(identifier: str, score: float = 0.0, action: Action = Action.BLOCK) -> _ScannerStub:
    return _ScannerStub(
        identifier, ScanOutcome(risk_score=score, rationale="Synthetic"), severity=Severity.CRITICAL, action=action
    )


def diagnostic() -> APIDiagnostic:
    return APIDiagnostic(
        category="http",
        code="http_status",
        endpoint="/v1/decisions",
        status_code=503,
        attempts=1,
    )
