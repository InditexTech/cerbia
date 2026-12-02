from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Self, assert_never

from pydantic import BaseModel, ConfigDict, model_validator
from pydantic_core import PydanticCustomError

from ...exceptions import CerbIAConfigError
from ...models.config import GraphRouteConfig
from ...models.graph import AllCondition, AnyCondition, GraphCondition, LeafCondition, validate_graph_topology
from ...scanners.base import Scanner
from ...score_aggregators import ScoreAggregator
from ...types import Action, Severity, Threshold


class BuiltGraphNode(BaseModel):
    """Constructed scanner group with copied routing and scanner collections.

    Trusted component internals remain mutable; only graph structure is retained.

    Attributes:
        id (str): The unique identifier of the graph node.
        scanners (tuple[Scanner, ...]): The tuple of scanners associated with the node.
        score_aggregator (ScoreAggregator): The score aggregator used for the node.
        threshold (Threshold): The threshold configuration for the node.
        routes (tuple[GraphRouteConfig, ...]): The tuple of route configurations for the node.
    """

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    id: str
    scanners: tuple[Scanner, ...]
    score_aggregator: ScoreAggregator
    threshold: Threshold
    routes: tuple[GraphRouteConfig, ...] = ()

    @model_validator(mode="after")
    def _own_collections(self) -> Self:
        object.__setattr__(self, "scanners", tuple(self.scanners))
        object.__setattr__(
            self, "routes", tuple(GraphRouteConfig.model_validate(route.model_dump()) for route in self.routes)
        )
        return self


class ValidatedGraphNodes(BaseModel):
    """Immutable graph structure and actual scanner membership for runtime retention.

    Attributes:
        nodes (tuple[BuiltGraphNode, ...]): The tuple of built graph nodes.
        by_id (Mapping[str, BuiltGraphNode]): A mapping of node IDs to their corresponding built graph nodes.
        scanner_ids (Mapping[str, tuple[str, ...]]): A mapping of node IDs to the tuple of scanner IDs associated with
            each node.
    """

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    nodes: tuple[BuiltGraphNode, ...]
    by_id: Mapping[str, BuiltGraphNode]
    scanner_ids: Mapping[str, tuple[str, ...]]

    @model_validator(mode="after")
    def _own_mappings(self) -> Self:
        object.__setattr__(self, "by_id", MappingProxyType(dict(self.by_id)))
        object.__setattr__(self, "scanner_ids", MappingProxyType(dict(self.scanner_ids)))
        return self


def _validate_finding_references(
    condition: GraphCondition, current_node: str, scanner_ids: Mapping[str, tuple[str, ...]]
) -> None:
    match condition:
        case LeafCondition(node=selected, finding=finding):
            if finding is not None and finding.scanner_id is not None:
                owner = current_node if selected is None else selected
                if finding.scanner_id not in scanner_ids[owner]:
                    raise CerbIAConfigError(
                        f"Node {current_node!r} finding scanner ID {finding.scanner_id!r} "
                        f"does not belong to selected node {owner!r}"
                    )

        case AllCondition(all=children) | AnyCondition(any=children):
            for child in children:
                _validate_finding_references(child, current_node, scanner_ids)

        case unreachable:
            assert_never(unreachable)


def _validate_scanner_membership(node: BuiltGraphNode, seen: dict[str, str]) -> tuple[str, ...]:
    if not node.scanners:
        raise CerbIAConfigError(f"Node {node.id!r} requires at least one scanner")

    identifiers: list[str] = []
    for scanner in node.scanners:
        identifier = scanner.scanner_id
        if not isinstance(identifier, str) or not identifier.strip():
            raise CerbIAConfigError(f"Node {node.id!r} has an invalid scanner ID")

        if identifier in seen:
            raise CerbIAConfigError(
                f"Node {node.id!r} repeats scanner ID {identifier!r} from node {seen[identifier]!r}"
            )

        if scanner.action not in (Action.BLOCK, Action.WARN, Action.PASS):
            raise CerbIAConfigError(f"Node {node.id!r} scanner {identifier!r} has an invalid action")

        if scanner.severity not in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            raise CerbIAConfigError(f"Node {node.id!r} scanner {identifier!r} has an invalid severity")

        seen[identifier] = node.id
        identifiers.append(identifier)

    return tuple(identifiers)


def validate_built_nodes(entry_node: str, nodes: Sequence[BuiltGraphNode]) -> ValidatedGraphNodes:
    """Validate topology and actual component metadata before any scan.

    Membership is copied from actual IDs, never inferred from class paths.

    Args:
        entry_node (str): The ID of the entry node in the graph.
        nodes (Sequence[BuiltGraphNode]): The sequence of built graph nodes to validate.

    Returns:
        ValidatedGraphNodes: The validated graph nodes, indexed by ID and including scanner membership information.

    Raises:
        CerbIAConfigError: If topology, scanner metadata or finding ownership is invalid.
    """
    retained = tuple(nodes)
    try:
        validate_graph_topology(entry_node, retained)
    except PydanticCustomError as exc:
        raise CerbIAConfigError(str(exc)) from exc

    seen: dict[str, str] = {}
    membership: dict[str, tuple[str, ...]] = {}
    for node in retained:
        membership[node.id] = _validate_scanner_membership(node, seen)

    for node in retained:
        for route in node.routes:
            if route.when is not None:
                _validate_finding_references(route.when, node.id, membership)

    return ValidatedGraphNodes(nodes=retained, by_id={node.id: node for node in retained}, scanner_ids=membership)
