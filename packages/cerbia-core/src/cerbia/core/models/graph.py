from collections import deque
from collections.abc import Iterator, Sequence
from typing import TYPE_CHECKING, Annotated, Protocol, Self, assert_never

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator
from pydantic_core import PydanticCustomError

from ..types import Threshold

if TYPE_CHECKING:
    from .config import GraphRouteConfig

__all__ = [
    "AllCondition",
    "AnyCondition",
    "FindingConditionFilter",
    "GraphCondition",
    "LeafCondition",
    "ScoreComparison",
    "iter_condition_node_references",
]

type NodeReference = Annotated[str, Field(strict=True, min_length=1, pattern=r"\S")]


class _ConditionModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    @model_validator(mode="after")
    def reject_explicit_null(self) -> Self:
        """Distinguish omitted selectors from forbidden explicit null values."""
        for name in self.model_fields_set:
            if getattr(self, name) is None:
                raise PydanticCustomError("condition_null", "{field} must not be null", {"field": name})
        return self


class ScoreComparison(_ConditionModel):
    """One or two conjunctive unit-interval bounds, with at most one per side.

    Attributes:
        gt (Threshold | None): Greater-than bound.
        ge (Threshold | None): Greater-than-or-equal bound.
        lt (Threshold | None): Less-than bound.
        le (Threshold | None): Less-than-or-equal bound.
    """

    gt: Threshold | None = Field(default=None, exclude_if=lambda value: value is None)
    ge: Threshold | None = Field(default=None, exclude_if=lambda value: value is None)
    lt: Threshold | None = Field(default=None, exclude_if=lambda value: value is None)
    le: Threshold | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def validate_bounds(self) -> Self:
        """Reject empty, same-side or impossible bounds.

        Returns:
            Self: The validated instance.

        Raises:
            PydanticCustomError: If the bounds are empty, same-side, or impossible.
        """
        fields = self.model_fields_set
        if not fields or {"gt", "ge"} <= fields or {"lt", "le"} <= fields:
            raise PydanticCustomError(
                "comparison_operator", "comparison requires at least one bound and at most one of gt/ge and lt/le"
            )
        lower = self.gt if self.gt is not None else self.ge
        upper = self.lt if self.lt is not None else self.le
        if (
            lower is not None
            and upper is not None
            and (lower > upper or (lower == upper and (self.gt is not None or self.lt is not None)))
        ):
            raise PydanticCustomError("comparison_range", "comparison bounds must describe a nonempty range")
        return self


class FindingConditionFilter(_ConditionModel):
    """Nonempty filters that must match the same finding in the selected node.

    Attributes:
        scanner_id (str | None): The ID of the scanner to filter by.
        risk_score (ScoreComparison | None): The risk score comparison filter.
    """

    scanner_id: Annotated[str, Field(strict=True)] | None = Field(default=None, exclude_if=lambda value: value is None)
    risk_score: ScoreComparison | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def require_filter(self) -> Self:
        """Reject finding existence as a predicate with no filters.

        Returns:
            Self: The validated instance.

        Raises:
            PydanticCustomError: If no filters are specified.
        """
        if not self.model_fields_set:
            raise PydanticCustomError("finding_filter", "finding requires at least one filter")
        return self


class LeafCondition(_ConditionModel):
    """One score, finding or visited predicate; omitted node selects the current node.

    Attributes:
        node (NodeReference | None): The node reference for the condition.
        score (ScoreComparison | None): The score comparison filter.
        finding (FindingConditionFilter | None): The finding condition filter.
        visited (bool | None): The visited predicate.
    """

    node: NodeReference | None = Field(default=None, exclude_if=lambda value: value is None)
    score: ScoreComparison | None = Field(default=None, exclude_if=lambda value: value is None)
    finding: FindingConditionFilter | None = Field(default=None, exclude_if=lambda value: value is None)
    visited: Annotated[bool, Field(strict=True)] | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def require_one_selector(self) -> Self:
        """Reject missing or mixed leaf selectors.

        Returns:
            Self: The validated instance.

        Raises:
            PydanticCustomError: If no leaf selector is specified or if multiple selectors are specified.
        """
        if len(self.model_fields_set - {"node"}) != 1:
            raise PydanticCustomError("condition_selector", "leaf requires exactly one of score/finding/visited")
        return self


class AllCondition(_ConditionModel):
    """Ordered, nonempty conjunction of recursively validated conditions.

    Attributes:
        all (tuple[GraphCondition, ...]): The child conditions in the conjunction.
    """

    all: Annotated[
        tuple["GraphCondition", ...],
        Field(strict=True, min_length=1),
        BeforeValidator(lambda value: tuple(value) if isinstance(value, list) else value),
    ]


class AnyCondition(_ConditionModel):
    """Ordered, nonempty disjunction of recursively validated conditions.

    Attributes:
        any (tuple[GraphCondition, ...]): The child conditions in the disjunction.
    """

    any: Annotated[
        tuple["GraphCondition", ...],
        Field(strict=True, min_length=1),
        BeforeValidator(lambda value: tuple(value) if isinstance(value, list) else value),
    ]


type GraphCondition = LeafCondition | AllCondition | AnyCondition

AllCondition.model_rebuild()
AnyCondition.model_rebuild()


def iter_condition_node_references(condition: GraphCondition) -> Iterator[str]:
    """Yield explicit node references in depth-first order, including duplicates.

    Omitted/current selectors yield nothing. Traverse every branch without predicate
    evaluation so later graph validation can reject references on unselected paths.

    Args:
        condition (GraphCondition): The condition to iterate over.

    Yields:
        str: The node references found in the condition.
    """
    match condition:
        case LeafCondition(node=node):
            if node is not None:
                yield node
        case AllCondition(all=children) | AnyCondition(any=children):
            for child in children:
                yield from iter_condition_node_references(child)
        case unreachable:
            assert_never(unreachable)


class GraphTopologyNode(Protocol):
    """Routing shape shared by configured and constructed graph nodes."""

    @property
    def id(self) -> str:
        """Return the node identifier.

        Returns:
            str: The node identifier.
        """
        ...

    @property
    def routes(self) -> "Sequence[GraphRouteConfig]":
        """Return the ordered routes.

        Returns:
            Sequence[GraphRouteConfig]: The ordered routes.
        """
        ...


def validate_graph_routes(routes: Sequence["GraphRouteConfig"]) -> None:
    """Validate goto routes, allowing implicit terminal fallthrough.

    Args:
        routes (Sequence["GraphRouteConfig"]): The routes to validate.
    """
    for index, route in enumerate(routes):
        route.check_outcome()
        if route.when is None and index != len(routes) - 1:
            raise PydanticCustomError("graph_routes", "only the last route may be unconditional")


def _declared_edges(nodes: Sequence[GraphTopologyNode]) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    edges: dict[str, set[str]] = {node.id: set() for node in nodes}
    predecessors: dict[str, set[str]] = {node.id: set() for node in nodes}

    for node in nodes:
        for route in node.routes:
            target = route.goto
            if target is not None:
                if target not in edges:
                    raise PydanticCustomError("graph_target", "unknown goto target {target}", {"target": target})

                if target not in edges[node.id]:
                    edges[node.id].add(target)
                    predecessors[target].add(node.id)

    return edges, predecessors


def _index_topology_nodes(nodes: Sequence[GraphTopologyNode]) -> dict[str, GraphTopologyNode]:
    by_id: dict[str, GraphTopologyNode] = {}
    for node in nodes:
        if not node.id.strip():
            raise PydanticCustomError("graph_id", "node id must be nonblank")

        if node.id in by_id:
            raise PydanticCustomError("graph_id", "duplicate node id {node}", {"node": node.id})

        validate_graph_routes(node.routes)
        by_id[node.id] = node

    return by_id


def _topological_order(
    edges: dict[str, set[str]],
    predecessors: dict[str, set[str]],
) -> tuple[str, ...]:
    indegrees = {identifier: len(parents) for identifier, parents in predecessors.items()}
    ready = deque(identifier for identifier, degree in indegrees.items() if degree == 0)
    order: list[str] = []
    while ready:
        identifier = ready.popleft()
        order.append(identifier)
        for target in edges[identifier]:
            indegrees[target] -= 1
            if indegrees[target] == 0:
                ready.append(target)

    if len(order) != len(edges):
        raise PydanticCustomError("graph_cycle", "graph contains a cycle across declared routes")

    return tuple(order)


def _reachable_nodes(start: str, edges: dict[str, set[str]]) -> set[str]:
    visited = {start}
    pending = [start]
    while pending:
        for target in edges[pending.pop()]:
            if target not in visited:
                visited.add(target)
                pending.append(target)

    return visited


def _validate_condition_references(nodes: Sequence[GraphTopologyNode], predecessors: dict[str, set[str]]) -> None:
    for node in nodes:
        _validate_node_condition_references(node, predecessors)


def _validate_node_condition_references(node: GraphTopologyNode, predecessors: dict[str, set[str]]) -> None:
    ancestors: set[str] | None = None
    references = (
        reference
        for route in node.routes
        if route.when is not None
        for reference in iter_condition_node_references(route.when)
    )
    for reference in references:
        if reference == node.id:
            continue
        if ancestors is None:
            ancestors = _reachable_nodes(node.id, predecessors)
        if reference not in ancestors:
            raise PydanticCustomError(
                "graph_reference",
                "node {node} condition reference {reference} is not current or ancestor",
                {"node": node.id, "reference": reference},
            )


def validate_graph_topology(entry_node: str, nodes: Sequence[GraphTopologyNode]) -> tuple[str, ...]:
    """Validate every edge and nested reference; return iterative topological order.

    Ancestors are possible predecessors, not mandatory visits. Config parsing and
    direct gate construction share this graph-only seam, with no runtime imports.

    Args:
        entry_node: The identifier of the entry node in the graph.
        nodes: A sequence of graph topology nodes to validate.

    Returns:
        A tuple containing the iterative topological order of node identifiers.
    """
    by_id = _index_topology_nodes(nodes)
    if entry_node not in by_id:
        raise PydanticCustomError("graph_entry", "entry_node must name an existing node")

    edges, predecessors = _declared_edges(nodes)
    order = _topological_order(edges, predecessors)
    if len(_reachable_nodes(entry_node, edges)) != len(by_id):
        raise PydanticCustomError("graph_reachable", "every node must be reachable from entry_node")

    _validate_condition_references(nodes, predecessors)

    return order
