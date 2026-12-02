from collections.abc import Mapping, Sequence
from typing import assert_never

from pydantic import BaseModel, ConfigDict

from ...models.graph import (
    AllCondition,
    AnyCondition,
    FindingConditionFilter,
    GraphCondition,
    LeafCondition,
    ScoreComparison,
)
from ...models.scans import Finding


class FindingSnapshot(BaseModel):
    """A lightweight snapshot of a finding, retaining only essential routing scalars.

    Attributes:
        scanner_id (str): The ID of the scanner that produced the finding.
        risk_score (float): The risk score associated with the finding.
    """

    model_config = ConfigDict(frozen=True)

    scanner_id: str
    risk_score: float


class NodeSnapshot(BaseModel):
    """A lightweight snapshot of a graph node, retaining only essential routing scalars.

    Attributes:
        score (float | None): The aggregated score of the node, if available.
        findings (tuple[FindingSnapshot, ...]): The tuple of finding snapshots associated with the node.
    """

    model_config = ConfigDict(frozen=True)

    score: float | None
    findings: tuple[FindingSnapshot, ...]


def snapshot_node(score: float | None, findings: Sequence[Finding]) -> NodeSnapshot:
    """Copy only routing scalars; never retain caller-owned findings or their payloads.

    Args:
        score (float | None): The aggregated score of the node, if available.
        findings (Sequence[Finding]): The list of findings associated with the node.

    Returns:
        NodeSnapshot: A snapshot of the node containing only essential routing scalars.
    """
    return NodeSnapshot(
        score=score,
        findings=tuple(FindingSnapshot(scanner_id=f.scanner_id, risk_score=f.risk_score) for f in findings),
    )


def _compare(score: float | None, comparison: ScoreComparison) -> bool:
    if score is None:
        return False

    return (
        (comparison.gt is None or score > comparison.gt)
        and (comparison.ge is None or score >= comparison.ge)
        and (comparison.lt is None or score < comparison.lt)
        and (comparison.le is None or score <= comparison.le)
    )


def _matches_finding(finding: FindingSnapshot, filters: FindingConditionFilter) -> bool:
    return (filters.scanner_id is None or finding.scanner_id == filters.scanner_id) and (
        filters.risk_score is None or _compare(finding.risk_score, filters.risk_score)
    )


def evaluate_condition(
    condition: GraphCondition,
    current_node: str,
    current: NodeSnapshot,
    history: Mapping[str, NodeSnapshot],
) -> bool:
    """Evaluate validated conditions using explicit current evidence and entry-local prior visits.

    The node ID, current snapshot and prior mapping are independent inputs: the
    current node need not have been inserted into history before route selection.

    Args:
        condition (GraphCondition): The condition to evaluate.
        current_node (str): The ID of the current node being evaluated.
        current (NodeSnapshot): The snapshot of the current node.
        history (Mapping[str, NodeSnapshot]): A mapping of node IDs to their snapshots representing prior visits.

    Returns:
        bool: True if the condition is satisfied, False otherwise.
    """
    match condition:
        case AllCondition(all=children):
            return all(evaluate_condition(child, current_node, current, history) for child in children)

        case AnyCondition(any=children):
            return any(evaluate_condition(child, current_node, current, history) for child in children)

        case LeafCondition():
            selected = (
                current if condition.node is None or condition.node == current_node else history.get(condition.node)
            )
            if condition.visited is not None:
                return (selected is not None) == condition.visited
            if selected is None:
                return False
            if condition.score is not None:
                return _compare(selected.score, condition.score)

            filters = condition.finding
            return filters is not None and any(_matches_finding(finding, filters) for finding in selected.findings)

        case unreachable:
            assert_never(unreachable)
