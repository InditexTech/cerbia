from importlib import import_module
from typing import Final

import pytest
from cerbia.core.config import (
    CascadeStageConfig,
    GraphGateConfig,
    LoaderConfig,
    ScannerConfig,
    ScoreAggregatorConfig,
    parse_config,
)
from cerbia.core.models.entries import Entry
from cerbia.core.models.results import EntryResult, GraphNodeResult, ScanResult
from cerbia.core.models.scans import ScanOutcome
from cerbia.core.runner import Runner
from cerbia.core.scanners import CanaryLeakScanner
from cerbia.core.score_aggregators import MaxScoreAggregator
from cerbia.core.security_gate import BuiltStage, CascadeGate, GraphGate, SecurityGate, SimpleGate
from cerbia.core.types import Action, ContentType, ScannerErrorPolicy, Severity
from pydantic import JsonValue, ValidationError

pytestmark = pytest.mark.integration
TEXTS: Final = ["FLAG", "clean", "FLAG", "clean"]


class GraphScanner:
    scanner_name = "Graph API fixture"
    action = Action.BLOCK
    severity = Severity.CRITICAL
    content_types: tuple[ContentType, ...] | None = None

    def __init__(self, identifier: str, risk: float = 0.0) -> None:
        self.scanner_id = identifier
        self.risk = risk
        self.calls: list[str] = []

    def scan(self, text: str) -> ScanOutcome:
        self.calls.append(text)
        if text == "ERROR":
            raise RuntimeError("private scanner payload")
        return ScanOutcome(risk_score=self.risk if text == "FLAG" else 0.0, rationale="API evidence")


def graph_config() -> GraphGateConfig:
    nodes: list[dict[str, JsonValue]] = []
    routes: list[list[dict[str, JsonValue]]] = [
        [{"when": {"score": {"ge": 0.7}}, "goto": "left"}, {"goto": "right"}],
        [{"goto": "end"}],
        [{"goto": "end"}],
        [
            {
                "when": {
                    "all": [
                        {"score": {"le": 0}},
                        {
                            "any": [
                                {"node": "left", "finding": {"scanner_id": "left", "risk_score": {"ge": 0.4}}},
                                {"node": "right", "score": {"gt": 0}},
                            ]
                        },
                    ]
                },
                "goto": "extra",
            },
        ],
        [],
    ]
    for identifier, risk, selected_routes in zip(
        ("entry", "left", "right", "end", "extra"), (0.7, 0.4, 0.0, 0.0, 0.9), routes, strict=True
    ):
        nodes.append(
            {
                "id": identifier,
                "scanners": [
                    {"scanner": f"{__name__}.GraphScanner", "init_args": {"identifier": identifier, "risk": risk}}
                ],
                "score_aggregator": {"score_aggregator": "cerbia.core.score_aggregators.MaxScoreAggregator"},
                "routes": list[JsonValue](selected_routes),
            }
        )
    settings = parse_config(
        {
            "type": "graph",
            "name": "public-api",
            "entry_node": "entry",
            "threshold": 0.8,
            "loaders": [{"loader": "cerbia.core.loaders.TextLoader", "init_args": {"texts": TEXTS}}],
            "nodes": nodes,
        }
    )
    assert isinstance(settings, GraphGateConfig)
    return settings


@pytest.mark.parametrize("name", ["GraphGate", "GraphExecutionError"])
def test_public_graph_import_when_requested_preserves_identity(name: str) -> None:
    # Given
    public = import_module("cerbia.core.security_gate")
    module = {"GraphGate": "_graph.gate", "GraphExecutionError": "_graph.errors"}[name]
    private = import_module(f"cerbia.core.security_gate.{module}")
    # When / Then
    assert name in public.__all__
    assert getattr(public, name, None) is getattr(private, name)


def test_runner_when_entries_select_history_paths_preserves_graph_json() -> None:
    # Given: the same gate sees risky, clean, risky, clean; stale left history would block clean entries.
    runner = Runner(graph_config())
    assert isinstance(runner.gate, GraphGate)
    assert isinstance(runner.gate, SecurityGate)
    assert not hasattr(runner, "scanners")
    assert not hasattr(runner, "score_aggregator")
    # When
    result = ScanResult.model_validate_json(runner.scan().model_dump_json())
    # Then
    assert [entry.is_safe for entry in result.entry_results] == [False, True, False, True]
    assert result.unsafe_entries == 2
    assert result.total_findings == 14
    for entry, branch in zip(result.entry_results, ("left", "right", "left", "right"), strict=True):
        assert entry.nodes is not None
        assert all(isinstance(visit, GraphNodeResult) for visit in entry.nodes)
        path = ["entry", branch, "end"] + (["extra"] if branch == "left" else [])
        assert [visit.id for visit in entry.nodes] == path
        assert [finding.node for finding in entry.findings] == path
        assert all(finding.stage is None for finding in entry.findings)
        assert entry.aggregated_score == (0.9 if branch == "left" else 0.0)
        assert entry.nodes[-1].route_index is None
        assert entry.nodes[2].route_index == (0 if branch == "left" else None)
    calls: list[list[str]] = []
    for scanner in runner.gate.scanners:
        assert isinstance(scanner, GraphScanner)
        calls.append(scanner.calls)
    assert calls == [TEXTS, ["FLAG", "FLAG"], ["clean", "clean"], TEXTS, ["FLAG", "FLAG"]]


def test_runner_when_graph_scanner_fails_preserves_synthetic_fault_json() -> None:
    # Given
    settings = graph_config().model_copy(
        update={
            "on_scanner_error": ScannerErrorPolicy.BLOCK,
            "loaders": [LoaderConfig(loader="cerbia.core.loaders.TextLoader", init_args={"texts": ["ERROR", "clean"]})],
        }
    )
    runner = Runner(settings)
    # When
    result = ScanResult.model_validate_json(runner.scan().model_dump_json())
    # Then
    failed, clean = result.entry_results
    assert failed.nodes == (GraphNodeResult(id="entry", result="block", fault="scanner_error"),)
    assert failed.aggregated_score == 1.0
    assert not failed.is_safe
    assert clean.is_safe
    assert clean.aggregated_score == 0.0
    assert "private scanner payload" not in result.model_dump_json()


@pytest.mark.parametrize("text", ["FLAG", "clean"])
def test_direct_entry_when_scanned_preserves_graph_fields(text: str) -> None:
    # Given
    runner = Runner(graph_config())
    verdict = runner.gate.scan(text, content_type=ContentType.TEXT)
    # When
    entry = EntryResult(
        entry=Entry(text=text, source="direct", content_type=ContentType.TEXT),
        is_safe=verdict.is_safe,
        aggregated_score=verdict.score,
        rationale=verdict.rationale,
        findings=verdict.findings,
        skipped_scanners=verdict.skipped_scanners,
        stages=verdict.stages,
        nodes=verdict.nodes,
    )
    # Then
    restored = ScanResult.model_validate_json(ScanResult(entry_results=[entry]).model_dump_json()).entry_results[0]
    assert restored.nodes == verdict.nodes
    assert restored.aggregated_score == verdict.score
    assert restored.is_safe == verdict.is_safe
    assert restored.findings == verdict.findings


@pytest.mark.parametrize("field", ["nodes", "aggregated_score", "is_safe"])
def test_entry_when_graph_metadata_is_inconsistent_rejects_json(field: str) -> None:
    # Given
    entry = Runner(graph_config()).scan().entry_results[0]
    payload = entry.model_dump(mode="json")
    payload[field] = {"nodes": None, "aggregated_score": 0.2, "is_safe": True}[field]
    # When / Then
    with pytest.raises(ValidationError):
        EntryResult.model_validate(payload)


@pytest.mark.parametrize(
    "threshold,expected_safe,expected_path",
    [
        (0.6, False, ["entry"]),
        (0.7, False, ["entry", "left", "end", "extra"]),
        (1.0, True, ["entry", "left", "end", "extra"]),
    ],
)
def test_runner_when_root_threshold_inherited_checks_before_routes(threshold, expected_safe, expected_path) -> None:
    # Given
    raw = graph_config().model_dump(mode="json")
    raw["threshold"] = threshold
    for node in raw["nodes"]:
        node.pop("threshold")
    runner = Runner(GraphGateConfig.model_validate(raw))
    # When
    result = runner.scan().entry_results[0]
    # Then
    assert result.is_safe is expected_safe
    assert result.nodes is not None
    assert [visit.id for visit in result.nodes] == expected_path
    assert result.nodes[-1].route_index is None


def test_runner_when_node_overrides_root_uses_local_boundary() -> None:
    # Given
    raw = graph_config().model_dump(mode="json")
    raw["nodes"][0]["threshold"] = 0
    raw["loaders"][0]["init_args"]["texts"] = ["FLAG"]
    runner = Runner(GraphGateConfig.model_validate(raw))
    assert isinstance(runner.gate, GraphGate)
    # When
    result = runner.scan().entry_results[0]
    # Then
    assert not result.is_safe
    assert result.aggregated_score == 0.7
    assert result.nodes is not None
    assert [visit.id for visit in result.nodes] == ["entry"]
    for scanner in runner.gate.scanners[1:]:
        assert isinstance(scanner, GraphScanner)
        assert scanner.calls == []


@pytest.mark.parametrize("cascade", [False, True])
def test_direct_legacy_constructor_when_scanned_preserves_complete_payload(cascade: bool) -> None:
    # Given: use the old positional constructor signatures and independent complete expected JSON.
    scanner = CanaryLeakScanner()
    aggregator = MaxScoreAggregator()
    stage = CascadeStageConfig(
        id="last",
        threshold=0.5,
        scanners=[ScannerConfig(scanner="cerbia.core.scanners.CanaryLeakScanner")],
        score_aggregator=ScoreAggregatorConfig(score_aggregator="cerbia.core.score_aggregators.MaxScoreAggregator"),
    )
    gate = (
        CascadeGate("legacy", (BuiltStage(stage, (scanner,), aggregator),), ScannerErrorPolicy.FAIL)
        if cascade
        else SimpleGate("legacy", [scanner], aggregator)
    )
    finding: dict[str, JsonValue] = {
        "scanner_id": "canary",
        "scanner_name": "Canary Leak",
        "risk_score": 0.0,
        "severity": "critical",
        "action": "block",
        "rationale": "No canary tokens configured",
        "matches": [],
    }
    if cascade:
        finding["stage"] = "last"
    # When
    verdict = gate.scan("clean")
    # Then
    assert isinstance(gate, SecurityGate)
    assert verdict.model_dump(mode="json") == {
        "is_safe": True,
        "score": 0.0,
        "rationale": (
            "Cascade stage last: Final stage score does not exceed threshold" if cascade else "All scanners passed"
        ),
        "findings": [finding],
        "skipped_scanners": [],
        "stages": [{"id": "last", "result": "allow", "score": 0.0}] if cascade else None,
    }
