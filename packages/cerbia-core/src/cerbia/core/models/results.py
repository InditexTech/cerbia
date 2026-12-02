from typing import Literal, Protocol, Self, assert_never

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator
from pydantic_core import PydanticCustomError

from .entries import Entry
from .scans import Finding, SkippedScanner

__all__ = [
    "EntryResult",
    "GraphNodeResult",
    "GraphResult",
    "ScanResult",
    "StageResult",
    "StagedResult",
    "validate_graph",
    "validate_stages",
]


class StageResult(BaseModel):
    """Public summary of a cascade stage.

    Attributes:
        id (str): Configured stage identifier.
        result (Literal["allow", "block", "defer", "not_reached"]): Stage routing decision or unreached status.
        score (float | None): Finite aggregate in [0.0, 1.0]. Required for allow and defer, absent for not_reached,
            and optional for block because an operational fault has no score. Omitted from serialization when None.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    result: Literal["allow", "block", "defer", "not_reached"]
    score: float | None = Field(
        default=None, strict=True, ge=0.0, le=1.0, allow_inf_nan=False, exclude_if=lambda value: value is None
    )

    @model_validator(mode="after")
    def check_score(self) -> Self:
        """Check that the score agrees with the stage status.

        Returns:
            Self: This validated stage summary.

        Raises:
            PydanticCustomError: If an unreached stage has a score or an allow/defer stage has none.
        """
        if self.result == "not_reached" and self.score is not None:
            raise PydanticCustomError("stage_score", "not_reached stage must omit score")

        if self.result in ("allow", "defer") and self.score is None:
            raise PydanticCustomError("stage_score", "allow/defer stage requires score")

        return self


class StagedResult(Protocol):
    """Structural fields required to validate cascade results."""

    is_safe: bool
    findings: list[Finding]
    skipped_scanners: list[SkippedScanner]
    stages: tuple[StageResult, ...] | None


def validate_stages(result: StagedResult, score: float) -> None:
    """Validate stage routing and ownership against the verdict.

    Args:
        result (StagedResult): Scan result or gate verdict containing stage summaries.
        score (float): Verdict score, including the operational block sentinel.

    Raises:
        PydanticCustomError: If stage order, terminal verdict, score, or finding ownership is inconsistent.
    """
    if result.stages is None:
        if any(finding.stage is not None for finding in result.findings):
            raise PydanticCustomError("stage_ownership", "simple findings must omit stage")
        return

    if not result.stages:
        raise PydanticCustomError("stage_empty", "cascade requires stages")
    if result.skipped_scanners:
        raise PydanticCustomError("stage_skipped", "cascade faults block or fail; skipped scanners have no stage owner")

    positions, terminal = _validate_stage_order(result.stages)

    if terminal is None or result.is_safe != (terminal.result == "allow"):
        raise PydanticCustomError("stage_terminal", "stage terminal result must match verdict")

    expected_score = 1.0 if terminal.score is None else terminal.score
    if score != expected_score:
        raise PydanticCustomError(
            "stage_score", "verdict score must match terminal stage or operational block sentinel"
        )

    _validate_finding_ownership(result.findings, result.stages, positions)


def _validate_stage_order(stages: tuple[StageResult, ...]) -> tuple[dict[str, int], StageResult | None]:
    positions: dict[str, int] = {}
    terminal: StageResult | None = None
    for index, stage in enumerate(stages):
        if stage.id in positions:
            raise PydanticCustomError("stage_identity", "duplicate stage id")
        positions[stage.id] = index

        if stage.result == "not_reached":
            if terminal is None:
                raise PydanticCustomError("stage_order", "not_reached stage requires a preceding terminal result")
            continue

        if terminal is not None:
            raise PydanticCustomError("stage_order", "executed stage follows terminal result")
        if stage.result != "defer":
            terminal = stage

    return positions, terminal


def _validate_finding_ownership(
    findings: list[Finding], stages: tuple[StageResult, ...], positions: dict[str, int]
) -> None:
    previous = -1
    scanners: set[str] = set()
    for finding in findings:
        if finding.stage is None or finding.stage not in positions:
            raise PydanticCustomError("stage_ownership", "finding requires an executed stage owner")

        position = positions[finding.stage]
        if position < previous or stages[position].result == "not_reached":
            raise PydanticCustomError("stage_ownership", "findings must follow executed stage order")
        if finding.scanner_id in scanners:
            raise PydanticCustomError("stage_ownership", "cascade must contain each scanner finding only once")

        scanners.add(finding.scanner_id)
        previous = position


class GraphNodeResult(BaseModel):
    """One visited graph node, with local score and an optional selected goto route.

    Optional fields are omitted individually; a scoreless fault is not a measured threat score.
    Route bounds and configured edges are validated by the graph configuration and runtime.

    Attributes:
        id (str): The node identifier.
        result (Literal["goto", "allow", "block"]): The visit result.
        score (float | None): The local score for the node.
        route_index (int | None): The selected route index, if applicable.
        goto (str | None): The selected goto target, if applicable.
        fault (Literal["scanner_error", "unsupported_content", "missing_evidence", "aggregator_error",
            "invalid_aggregate", "routing_error"] | None): The fault reason, if any.
    """

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    id: str = Field(pattern=r"\S")
    result: Literal["goto", "allow", "block"]
    score: float | None = Field(
        default=None, ge=0.0, le=1.0, allow_inf_nan=False, exclude_if=lambda value: value is None
    )
    route_index: int | None = Field(default=None, ge=0, exclude_if=lambda value: value is None)
    goto: str | None = Field(default=None, pattern=r"\S", exclude_if=lambda value: value is None)
    fault: (
        Literal[
            "scanner_error",
            "unsupported_content",
            "missing_evidence",
            "aggregator_error",
            "invalid_aggregate",
            "routing_error",
        ]
        | None
    ) = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def check_visit(self) -> Self:
        """Require measured visits, selected goto routes and route-free terminals.

        Args:
            self: The graph node result instance to validate.

        Returns:
            Self: The validated instance.

        Raises:
            PydanticCustomError: If the visit is inconsistent with the expected rules.
        """
        if self.fault is not None:
            if self.result != "block" or self.route_index is not None or self.goto is not None:
                raise PydanticCustomError("graph_fault", "fault visit must be block without route_index or goto")
            return self

        if self.score is None:
            raise PydanticCustomError("graph_visit", "normal visit requires score")

        match self.result:
            case "goto":
                if self.goto is None or self.route_index is None:
                    raise PydanticCustomError("graph_visit", "goto visit requires goto target and route_index")
            case "allow" | "block":
                if self.goto is not None or self.route_index is not None:
                    raise PydanticCustomError("graph_visit", "terminal visit must omit goto and route_index")
            case unreachable:
                assert_never(unreachable)

        return self


class GraphResult(Protocol):
    """Structural fields required to validate graph results.

    Attributes:
        is_safe (bool): Indicates if the graph result is considered safe.
        findings (list[Finding]): The list of findings associated with the graph result.
        skipped_scanners (list[SkippedScanner]): The list of skipped scanners.
        stages (tuple[StageResult, ...] | None): The stages of the graph result, if any.
        nodes (tuple[GraphNodeResult, ...] | None): The nodes in the graph result, if any.
    """

    is_safe: bool
    findings: list[Finding]
    skipped_scanners: list[SkippedScanner]
    stages: tuple[StageResult, ...] | None
    nodes: tuple[GraphNodeResult, ...] | None


def validate_graph(result: GraphResult, score: float) -> None:
    """Validate self-contained visit links, terminal scores, and finding ownership.

    Args:
        result (GraphResult): The graph result to validate.
        score (float): The expected terminal score.

    Raises:
        PydanticCustomError: If graph fields, routing, score, or ownership are inconsistent.
    """
    trace = result.nodes
    if trace is None:
        if any(finding.node is not None for finding in result.findings):
            raise PydanticCustomError("graph_nodes", "node ownership requires nodes")
        return

    if result.stages is not None:
        raise PydanticCustomError("graph_nodes", "nodes and stages are mutually exclusive")

    if not trace:
        raise PydanticCustomError("graph_nodes", "nodes requires visits")

    if result.skipped_scanners:
        raise PydanticCustomError("graph_skipped", "graph results must omit skipped scanners")

    positions = _validate_graph_path(trace)
    terminal = trace[-1]
    _validate_graph_terminal(result.is_safe, terminal, score)
    _validate_ownership(result.findings, positions)


def _validate_graph_path(trace: tuple[GraphNodeResult, ...]) -> dict[str, int]:
    positions: dict[str, int] = {}
    for index, visit in enumerate(trace):
        if visit.id in positions:
            raise PydanticCustomError("graph_identity", "graph visits require unique ids")

        positions[visit.id] = index
        if index < len(trace) - 1 and (visit.result != "goto" or visit.goto != trace[index + 1].id):
            raise PydanticCustomError("graph_path", "nonfinal visit must goto the next visited node")

    return positions


def _validate_graph_terminal(is_safe: bool, terminal: GraphNodeResult, score: float) -> None:
    match terminal.result:
        case "goto":
            raise PydanticCustomError("graph_terminal", "final visit must allow or block")
        case "allow" | "block":
            if is_safe != (terminal.result == "allow"):
                raise PydanticCustomError("graph_terminal", "terminal graph decision must match verdict")
        case unreachable:
            assert_never(unreachable)

    expected_score = 1.0 if terminal.score is None else terminal.score
    if score != expected_score:
        raise PydanticCustomError(
            "graph_score", "verdict score must match terminal visit or operational block sentinel"
        )


def _validate_ownership(findings: list[Finding], positions: dict[str, int]) -> None:
    previous = -1
    scanners: set[str] = set()
    for finding in findings:
        if finding.stage is not None or finding.node is None or finding.node not in positions:
            raise PydanticCustomError("graph_ownership", "graph finding requires visited node owner and no stage")

        position = positions[finding.node]
        if position < previous or finding.scanner_id in scanners:
            raise PydanticCustomError("graph_ownership", "graph findings require visit order and unique scanner ids")

        scanners.add(finding.scanner_id)
        previous = position


class EntryResult(BaseModel):
    """Scan results for a single :class:`Entry`.

    Attributes:
        entry (Entry): The input entry that was scanned.
        is_safe (bool): Whether the gate passed for this entry.
        aggregated_score (float): Simple gate's weighted BLOCK aggregate or cascade terminal score in [0.0, 1.0].
            Cascade operational blocks use 1.0 when the terminal stage has no score.
        rationale (str): Summary explanation of the gate verdict.
        findings (list[Finding]): Individual scanner results collected during the scan.
        skipped_scanners (list[SkippedScanner]): Scanners skipped due to content-type routing or the explicit
            ``"skip"`` on error policy in a simple gate; empty for a cascade.
        stages (tuple[StageResult, ...] | None): Ordered cascade summaries, including unreached stages; None for simple.
        nodes (tuple[GraphNodeResult, ...] | None): Graph visits in execution order; omitted when absent.
    """

    model_config = ConfigDict(extra="forbid")

    entry: Entry
    is_safe: bool = True
    aggregated_score: float = Field(ge=0.0, le=1.0, default=0.0)
    rationale: str = ""
    findings: list[Finding] = Field(default_factory=list)
    skipped_scanners: list[SkippedScanner] = Field(default_factory=list)
    stages: tuple[StageResult, ...] | None = None
    nodes: tuple[GraphNodeResult, ...] | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def validate_stage_results(self) -> Self:
        """Check graph or stage routing, scores, and finding ownership.

        Returns:
            Self: This validated entry result.

        Raises:
            PydanticCustomError: If stage routing, scores, finding ownership, or skipped scanners are inconsistent.
        """
        validate_graph(self, self.aggregated_score)
        if self.nodes is None:
            validate_stages(self, self.aggregated_score)

        return self


class ScanResult(BaseModel):
    """Top-level aggregation across all entries.

    Attributes:
        entry_results (list[EntryResult]): Per-entry scan outcomes.
        is_safe (bool): Whether all entries passed all gates.
        total_findings (int): Total number of findings across all entry results.
        unsafe_entries (int): Number of entry results where is_safe is False.
    """

    entry_results: list[EntryResult] = Field(default_factory=list)

    @computed_field
    @property
    def is_safe(self) -> bool:
        """Whether all entries passed all gates.

        Returns:
            bool: True if all entry results are safe, False otherwise.
        """
        return all(er.is_safe for er in self.entry_results)

    @computed_field
    @property
    def total_findings(self) -> int:
        """Total number of findings across all entry results.

        Returns:
            int: Sum of findings across all entry results.
        """
        return sum(len(er.findings) for er in self.entry_results)

    @computed_field
    @property
    def unsafe_entries(self) -> int:
        """Number of entry results where is_safe is False.

        Returns:
            int: Count of unsafe entry results.
        """
        return sum(1 for er in self.entry_results if not er.is_safe)
