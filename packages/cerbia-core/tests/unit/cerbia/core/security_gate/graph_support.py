from collections.abc import Callable, Sequence
from importlib import import_module
from importlib.util import find_spec
from weakref import ReferenceType, ref

from cerbia.core.config import GraphRouteConfig
from cerbia.core.models.scans import ScanOutcome
from cerbia.core.security_gate import BuiltGraphNode
from cerbia.core.types import Action, ContentType, Severity
from pydantic import JsonValue


class Leaf:
    scanner_name = "Graph leaf"
    content_types: tuple[ContentType, ...] | None = None

    def __init__(self, identifier: str, risk: float = 0.0) -> None:
        self.scanner_id = identifier
        self.risk = risk
        self.action = Action.BLOCK
        self.severity = Severity.CRITICAL
        self.calls: list[str] = []
        self.error: BaseException | None = None
        self.raw: list[ReferenceType[ScanOutcome]] = []
        self.before: Callable[[], None] | None = None

    def scan(self, text: str) -> ScanOutcome:
        self.calls.append(text)
        if self.before is not None:
            self.before()
        if self.error is not None:
            raise self.error
        outcome = ScanOutcome(risk_score=0.0 if text == "clean" else self.risk, rationale="Evidence")
        self.raw.append(ref(outcome))
        return outcome


class Aggregate:
    def __init__(self) -> None:
        self.inputs: list[list[float]] = []
        self.error: BaseException | None = None
        self.value: float | None = None

    def compute(self, scores: list[float]) -> float:
        self.inputs.append(list(scores))
        if self.error is not None:
            raise self.error
        return max(scores) if self.value is None else self.value


class TestNode(BuiltGraphNode):
    scanners: tuple[Leaf, ...]
    score_aggregator: Aggregate


def node(identifier: str, *routes: dict[str, JsonValue], risk: float = 0.4, threshold: float = 1.0) -> TestNode:
    return TestNode(
        id=identifier,
        scanners=(Leaf(identifier, risk),),
        score_aggregator=Aggregate(),
        threshold=threshold,
        routes=tuple(GraphRouteConfig.model_validate(route) for route in routes),
    )


def gate(nodes: Sequence[BuiltGraphNode], policy: str = "fail"):
    assert find_spec("cerbia.core.security_gate") is not None, "T7 GraphGate runtime must exist"
    return import_module("cerbia.core.security_gate").GraphGate("graph", "entry", nodes, policy)
