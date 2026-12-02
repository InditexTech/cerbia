from io import StringIO

import pytest
from cerbia.cli.validate._ui import _format_graph_condition, render_validation_summary
from cerbia.core.config import (
    CascadeGateConfig,
    GraphGateConfig,
    LoaderConfig,
    ScannerConfig,
    ScoreAggregatorConfig,
    SimpleGateConfig,
)
from cerbia.core.models.graph import LeafCondition
from cerbia.core.security_gate import CascadeGate, GraphGate, SimpleGate
from rich.console import Console

pytestmark = pytest.mark.unit


class _ScannerStub:
    pass


@pytest.mark.parametrize("lower", ["gt", "ge"])
@pytest.mark.parametrize("upper", ["lt", "le"])
def test_format_graph_condition_when_score_is_a_range_shows_both_bounds(lower: str, upper: str) -> None:
    # Given
    condition = LeafCondition.model_validate({"node": "prior", "score": {lower: 0.3, upper: 0.8}})
    # When
    rendered = _format_graph_condition(condition)
    # Then
    assert rendered == f"prior.score {lower} 0.3 and prior.score {upper} 0.8"


def test_format_graph_condition_when_score_has_one_bound_keeps_existing_format() -> None:
    # Given
    condition = LeafCondition.model_validate({"score": {"ge": 0.3}})
    # When
    rendered = _format_graph_condition(condition)
    # Then
    assert rendered == "score ge 0.3"


def test_format_graph_condition_when_finding_has_a_range_shows_both_bounds() -> None:
    # Given
    condition = LeafCondition.model_validate({"finding": {"risk_score": {"ge": 0.3, "lt": 0.8}}})
    # When
    rendered = _format_graph_condition(condition)
    # Then
    assert rendered == "finding(risk_score={'ge': 0.3, 'lt': 0.8})"


def test_render_validation_summary_renders_gate_scanner_and_loader_details(mocker) -> None:
    config = _build_config(loaders=[LoaderConfig(loader="test.Loader")])
    runner = mocker.Mock()
    runner.gate = mocker.Mock(spec=SimpleGate)
    runner.gate.name = "test-gate"
    runner.gate.scanners = [_ScannerStub()]
    output = StringIO()

    render_validation_summary(config, runner, Console(file=output, force_terminal=False, width=120))

    rendered = output.getvalue()
    assert "Config valid" in rendered
    assert "test-gate" in rendered
    assert "_ScannerStub" in rendered
    assert "loaders=yes" in rendered


def test_render_validation_summary_renders_no_loader_status_when_no_loaders_are_configured(mocker) -> None:
    runner = mocker.Mock()
    runner.gate = mocker.Mock(spec=SimpleGate)
    runner.gate.name = "test-gate"
    runner.gate.scanners = []
    output = StringIO()

    render_validation_summary(_build_config(loaders=[]), runner, Console(file=output, force_terminal=False))

    assert "loaders=no" in output.getvalue()


def test_render_validation_summary_renders_cascade_stages_and_rules(mocker) -> None:
    config = CascadeGateConfig.model_validate(
        {
            "type": "cascade",
            "name": "test-cascade",
            "stages": [
                {
                    "id": "first",
                    "scanners": [{"scanner": "test.Scanner"}],
                    "score_aggregator": {"score_aggregator": "test.Aggregator"},
                    "threshold": 0.8,
                    "defer_above": 0.2,
                },
                {
                    "id": "last",
                    "scanners": [{"scanner": "test.Scanner"}],
                    "score_aggregator": {"score_aggregator": "test.Aggregator"},
                    "threshold": 0.6,
                },
            ],
        }
    )
    runner = mocker.Mock()
    runner.gate = mocker.Mock(spec=CascadeGate)
    runner.gate.name = config.name
    runner.gate.on_scanner_error = "block"
    runner.gate.stages = [
        mocker.Mock(config=stage, score_aggregator=_ScannerStub(), scanners=[_ScannerStub()]) for stage in config.stages
    ]
    output = StringIO()

    render_validation_summary(config, runner, Console(file=output, force_terminal=False, width=120))

    rendered = output.getvalue()
    assert "Gate: test-cascade · cascade · on_scanner_error=block" in rendered
    assert "first" in rendered
    assert "last" in rendered
    assert "block: score > threshold=0.8" in rendered
    assert "defer: score > defer_above=0.2" in rendered
    assert "final: allow any score not blocked" in rendered


def test_render_validation_summary_renders_graph_thresholds_and_goto_routes(mocker) -> None:
    config = GraphGateConfig.model_validate(
        {
            "type": "graph",
            "name": "test-graph",
            "entry_node": "start",
            "threshold": 0.5,
            "nodes": [
                {
                    "id": "start",
                    "scanners": [{"scanner": "test.Scanner"}],
                    "score_aggregator": {"score_aggregator": "test.Aggregator"},
                    "routes": [{"when": {"score": {"ge": 0.2, "lt": 0.3}}, "goto": "end"}],
                },
                {
                    "id": "end",
                    "scanners": [{"scanner": "test.Scanner"}],
                    "score_aggregator": {"score_aggregator": "test.Aggregator"},
                },
            ],
        }
    )
    runner = mocker.Mock()
    runner.gate = mocker.Mock(spec=GraphGate)
    runner.gate.name = config.name
    runner.gate.entry_node = config.entry_node
    runner.gate.nodes = [
        mocker.Mock(id=node.id, threshold=node.threshold, scanners=[_ScannerStub()], routes=node.routes)
        for node in config.nodes
    ]
    output = StringIO()

    render_validation_summary(config, runner, Console(file=output, force_terminal=False, width=120))

    rendered = output.getvalue()
    assert "Gate: test-graph · graph · entry=start" in rendered
    assert "start" in rendered
    assert "end" in rendered
    assert "0.3" in rendered
    assert "0.5" in rendered
    assert "0: score ge 0.2 and score lt 0.3 → goto end" in rendered


def _build_config(*, loaders: list[LoaderConfig]) -> SimpleGateConfig:
    return SimpleGateConfig(
        name="test-gate",
        loaders=loaders,
        scanners=[ScannerConfig(scanner="test.Scanner")],
        score_aggregator=ScoreAggregatorConfig(score_aggregator="test.Aggregator"),
    )
