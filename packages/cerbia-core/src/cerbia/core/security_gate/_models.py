from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..models.results import GraphNodeResult, StageResult, validate_graph, validate_stages
from ..models.scans import Finding, SkippedScanner


class GateVerdict(BaseModel):
    """Result from a security gate scan.

    Attributes:
        is_safe (bool): Whether the gate passed or failed.
        score (float): Simple gate's weighted BLOCK aggregate or cascade terminal score. Cascade operational blocks
            use 1.0 when the terminal stage has no score.
        rationale (str): Human-readable explanation of the verdict.
        findings (list[Finding]): Findings from scanners that completed before execution stopped.
        skipped_scanners (list[SkippedScanner]): List of scanners that were skipped due to incompatible content types or
            errors under the simple gate's SKIP policy; empty for cascades.
        stages (tuple[StageResult, ...] | None): Ordered cascade stage summaries; None for a simple gate.
        nodes (tuple[GraphNodeResult, ...] | None): Graph visits in execution order; omitted when absent.
    """

    model_config = ConfigDict(extra="forbid")

    is_safe: bool
    score: float
    rationale: str
    findings: list[Finding]
    skipped_scanners: list[SkippedScanner]
    stages: tuple[StageResult, ...] | None = None
    nodes: tuple[GraphNodeResult, ...] | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def validate_stage_results(self) -> Self:
        """Check graph or stage routing, scores, and finding ownership.

        Returns:
            Self: This validated gate verdict.

        Raises:
            PydanticCustomError: If stage routing, scores, finding ownership, or skipped scanners are inconsistent.
        """
        validate_graph(self, self.score)
        if self.nodes is None:
            validate_stages(self, self.score)

        return self
