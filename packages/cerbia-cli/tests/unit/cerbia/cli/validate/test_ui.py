from io import StringIO

import pytest
from cerbia.cli.validate._ui import _format_graph_condition, render_validation_summary
from cerbia.core.config import LoaderConfig, ScannerConfig, ScoreAggregatorConfig, SimpleGateConfig
from cerbia.core.models.graph import LeafCondition
from cerbia.core.security_gate import SimpleGate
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


def _build_config(*, loaders: list[LoaderConfig]) -> SimpleGateConfig:
    return SimpleGateConfig(
        name="test-gate",
        loaders=loaders,
        scanners=[ScannerConfig(scanner="test.Scanner")],
        score_aggregator=ScoreAggregatorConfig(score_aggregator="test.Aggregator"),
    )
