from collections.abc import Mapping, Sequence
from typing import Literal, assert_never

from pydantic import ValidationError

from ...exceptions import CerbIAConfigError
from ...models.results import GraphNodeResult
from ...models.scans import Finding
from ...scanners import Scanner
from ...types import ContentType, ScannerErrorPolicy
from .._execution import CompletedScan, FailedScan, UnsupportedScan, execute_scanner
from .._models import GateVerdict
from .errors import GraphExecutionError, GraphOperationalFault
from .nodes import BuiltGraphNode, validate_built_nodes
from .policy import aggregate_node
from .predicates import NodeSnapshot, evaluate_condition, snapshot_node


class GraphGate:
    """Follow one validated graph path with entry-local scalar history.

    Scanner and aggregator internals remain trusted and mutable. Graph structure is
    copied at construction; DAG validity does not bound plugin execution time.
    Plugin exceptions may retain local values through ordinary Python tracebacks.

    Attributes:
        name (str): The name of the graph gate.
        entry_node (str): The ID of the entry node in the graph.
        on_scanner_error (Literal[ScannerErrorPolicy.FAIL, ScannerErrorPolicy.BLOCK]): The policy for handling scanner
            errors.

    Args:
        name (str): The name of the graph gate.
        entry_node (str): The ID of the entry node in the graph.
        nodes (Sequence[BuiltGraphNode]): The sequence of built graph nodes to include in the gate.
        on_scanner_error (Literal[ScannerErrorPolicy.FAIL, ScannerErrorPolicy.BLOCK]): The policy for handling scanner
            errors.
    """

    def __init__(
        self,
        name: str,
        entry_node: str,
        nodes: Sequence[BuiltGraphNode],
        on_scanner_error: Literal[ScannerErrorPolicy.FAIL, ScannerErrorPolicy.BLOCK] = ScannerErrorPolicy.FAIL,
    ) -> None:
        if on_scanner_error not in (ScannerErrorPolicy.FAIL, ScannerErrorPolicy.BLOCK):
            raise CerbIAConfigError("Graph operational error policy must be fail or block")

        try:
            copied = tuple(
                BuiltGraphNode(
                    id=n.id,
                    scanners=n.scanners,
                    score_aggregator=n.score_aggregator,
                    threshold=n.threshold,
                    routes=n.routes,
                )
                for n in nodes
            )

        except ValidationError as error:
            raise CerbIAConfigError("Invalid graph node threshold or routes") from error

        retained = validate_built_nodes(entry_node, copied)
        self.name = name
        self.entry_node = entry_node
        self._structure = retained
        self.on_scanner_error: Literal[ScannerErrorPolicy.FAIL, ScannerErrorPolicy.BLOCK] = on_scanner_error

        self._routes = {n.id: tuple(r.model_dump_json() for r in n.routes) for n in self.nodes}

    @property
    def nodes(self) -> tuple[BuiltGraphNode, ...]:
        """Return the constructor-owned immutable node sequence.

        Returns:
            tuple[BuiltGraphNode, ...]: The immutable sequence of graph nodes.
        """
        return self._structure.nodes

    @property
    def by_id(self) -> Mapping[str, BuiltGraphNode]:
        """Return the read-only node lookup.

        Returns:
            Mapping[str, BuiltGraphNode]: The read-only mapping of node IDs to graph nodes.
        """
        return self._structure.by_id

    @property
    def scanner_ids(self) -> Mapping[str, tuple[str, ...]]:
        """Return validated, immutable scanner membership.

        Returns:
            Mapping[str, tuple[str, ...]]: The mapping of scanner IDs to the tuples of node IDs they belong to.
        """
        return self._structure.scanner_ids

    @property
    def scanners(self) -> tuple[Scanner, ...]:
        """Return eagerly constructed scanners in declaration order, including unvisited nodes.

        Returns:
            tuple[Scanner, ...]: The sequence of eagerly constructed scanners in declaration order.
        """
        return tuple(scanner for node in self.nodes for scanner in node.scanners)

    def scan(self, text: str, *, content_type: ContentType = ContentType.UNKNOWN) -> GateVerdict:
        """Check local safety before routing to additional validation.

        Args:
            text (str): The input text to scan.
            content_type (ContentType, optional): The content type of the input text. Defaults to ContentType.UNKNOWN.

        Returns:
            GateVerdict: The verdict of the gate after scanning the input text.
        """
        findings: list[Finding] = []
        history: dict[str, NodeSnapshot] = {}
        trace: list[GraphNodeResult] = []
        identifier = self.entry_node
        while True:
            node = self.by_id[identifier]
            own, fault = self._scan_node(node, text, content_type)
            findings.extend(own)

            visit, current, score = (
                (self._fault_visit(identifier, None, fault), None, None)
                if fault is not None
                else self._evaluate_node(node, own, history)
            )

            trace.append(visit)
            if visit.fault is not None:
                break

            if current is None or score is None:
                raise GraphExecutionError(identifier, "missing_evidence")
            history[identifier] = current

            match visit.result:
                case "goto":
                    if visit.goto is None:
                        raise GraphExecutionError(identifier, "routing_error")
                    identifier = visit.goto

                case "allow" | "block":
                    break

                case unreachable:
                    assert_never(unreachable)

        return GateVerdict(
            is_safe=visit.result == "allow",
            score=1.0 if score is None else score,
            rationale=(
                f"Graph operational fault: {visit.fault}"
                if visit.fault is not None
                else {
                    "block": "Graph node score exceeds threshold",
                    "allow": "Graph node passed with no matching route",
                }[visit.result]
            ),
            findings=findings,
            skipped_scanners=[],
            nodes=tuple(trace),
        )

    def _scan_node(
        self, node: BuiltGraphNode, text: str, content_type: ContentType
    ) -> tuple[list[Finding], GraphOperationalFault | None]:
        findings: list[Finding] = []
        for scanner in node.scanners:
            match execute_scanner(scanner, text, content_type):
                case CompletedScan() as completed:
                    completed.finding.node = node.id
                    findings.append(completed.finding)

                case FailedScan(error=error):
                    return findings, GraphOperationalFault(error=error, category="scanner_error")

                case UnsupportedScan():
                    return findings, GraphOperationalFault(
                        error=GraphExecutionError(node.id, "unsupported_content", scanner.scanner_id),
                        category="unsupported_content",
                    )
                case unreachable:
                    assert_never(unreachable)

        return findings, None

    def _evaluate_node(
        self, node: BuiltGraphNode, findings: Sequence[Finding], history: Mapping[str, NodeSnapshot]
    ) -> tuple[GraphNodeResult, NodeSnapshot | None, float | None]:
        match aggregate_node(node, findings):
            case GraphOperationalFault() as fault:
                return self._fault_visit(node.id, None, fault), None, None

            case float() | int() as score:
                current = snapshot_node(score, findings)
                if score > node.threshold:
                    visit = GraphNodeResult(id=node.id, result="block", score=score)
                else:
                    try:
                        visit = self._select_route(node, current, history)
                    except GraphExecutionError as error:
                        fault = GraphOperationalFault(error=error, category="routing_error")
                        visit = self._fault_visit(node.id, score, fault)

                return visit, current, score

            case unreachable:
                assert_never(unreachable)

    def _fault_visit(self, identifier: str, score: float | None, fault: GraphOperationalFault) -> GraphNodeResult:
        match self.on_scanner_error:
            case ScannerErrorPolicy.FAIL:
                raise fault.error

            case ScannerErrorPolicy.BLOCK:
                return GraphNodeResult(id=identifier, result="block", score=score, fault=fault.category)

            case unreachable:
                assert_never(unreachable)

    def _select_route(
        self, node: BuiltGraphNode, current: NodeSnapshot, history: Mapping[str, NodeSnapshot]
    ) -> GraphNodeResult:
        try:
            if tuple(route.model_dump_json() for route in node.routes) != self._routes[node.id]:
                raise GraphExecutionError(node.id, "routing_error")

            for index, route in enumerate(node.routes):
                if route.when is not None and not evaluate_condition(route.when, node.id, current, history):
                    continue

                if route.goto not in self.by_id or route.goto == node.id or route.goto in history:
                    raise GraphExecutionError(node.id, "routing_error")

                return GraphNodeResult(
                    id=node.id, result="goto", score=current.score, route_index=index, goto=route.goto
                )

        except GraphExecutionError:
            raise

        except Exception as error:
            raise GraphExecutionError(node.id, "routing_error") from error

        return GraphNodeResult(id=node.id, result="allow", score=current.score)
