from collections.abc import Sequence
from typing import Annotated, Final

from pydantic import Field, TypeAdapter, ValidationError

from ...models.scans import Finding
from ...types import Action
from .errors import GraphExecutionError, GraphOperationalFault
from .nodes import BuiltGraphNode

_SCORE: Final[TypeAdapter[float]] = TypeAdapter(
    Annotated[float, Field(strict=True, ge=0.0, le=1.0, allow_inf_nan=False)]
)


def aggregate_node(node: BuiltGraphNode, findings: Sequence[Finding]) -> float | GraphOperationalFault:
    """Aggregate only this node's positive weighted BLOCK evidence, validating the plugin boundary.

    Args:
        node (BuiltGraphNode): The graph node for which to aggregate evidence.
        findings (Sequence[Finding]): The list of findings associated with the node.

    Returns:
        float | GraphOperationalFault: The aggregated score if successful,
            or a GraphOperationalFault if an error occurs.
    """
    if node.score_aggregator is None:
        return GraphOperationalFault(
            error=GraphExecutionError(node.id, "missing_evidence"), category="missing_evidence"
        )

    scores = [f.risk_score * f.severity.weight for f in findings if f.action == Action.BLOCK and f.risk_score > 0]
    if not scores:
        return 0.0

    try:
        score = node.score_aggregator.compute(scores)
    except Exception as error:
        return GraphOperationalFault(error=error, category="aggregator_error")

    try:
        return _SCORE.validate_python(score)
    except ValidationError as error:
        fault = GraphExecutionError(node.id, "invalid_aggregate")
        fault.__cause__ = error

        return GraphOperationalFault(error=fault, category="invalid_aggregate")
