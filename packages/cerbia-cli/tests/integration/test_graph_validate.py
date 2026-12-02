from pathlib import Path
from unittest.mock import patch

import pytest
from cerbia.cli import app
from cerbia.core.factories import GateFactory
from cerbia.core.scanners.canary import CanaryLeakScanner
from typer.testing import CliRunner

from .graph_support import write_graph

pytestmark = pytest.mark.integration


def test_graph_validate_when_valid_constructs_without_scanning_or_exposing_args(tmp_path: Path) -> None:
    # Given: an executable graph with sensitive constructor input.
    path = write_graph(tmp_path / "graph.yaml")
    with (
        patch.object(GateFactory, "build", wraps=GateFactory.build) as build,
        patch.object(CanaryLeakScanner, "scan", side_effect=AssertionError("validate must not scan")) as scan,
    ):
        # When: invoking the actual validate command.
        result = CliRunner().invoke(app, ["validate", str(path)])

    # Then: the graph is constructed and summarized, but no scanner executes or args leak.
    assert result.exit_code == 0, result.output
    assert build.call_count == 1
    assert scan.call_count == 0
    for expected in (
        "[bold]triage[/bold]",
        "inspect",
        "CanaryLeakScanner",
        "InvisibleTextScanner",
        "Threshold",
        "goto",
    ):
        assert expected in result.stderr
    assert "GRAPH_TOKEN" not in result.output
    assert "init_args" not in result.output


def test_graph_validate_when_node_has_no_routes_shows_threshold_and_empty_routes(tmp_path: Path) -> None:
    # Given: a valid graph whose terminal node has no optional routes.
    path = write_graph(tmp_path / "graph.yaml")

    # When: validating the graph through the CLI.
    result = CliRunner().invoke(app, ["validate", str(path)])

    # Then: effective thresholds and route-free terminals are visible without inventing route outcomes.
    assert result.exit_code == 0, result.output
    assert "0.5" in result.stderr
    assert "—" in result.stderr
    assert "allow" not in result.stderr
    assert "block" not in result.stderr


def test_graph_validate_when_route_has_a_range_displays_both_bounds(tmp_path: Path) -> None:
    # Given
    path = write_graph(tmp_path / "range.yaml")
    path.write_text(path.read_text().replace("score: {ge: 0}", "score: {ge: 0.3, lt: 0.8}"), encoding="utf-8")
    # When
    result = CliRunner().invoke(app, ["validate", str(path)], env={"COLUMNS": "160"})
    # Then
    assert result.exit_code == 0, result.output
    assert "score ge 0.3 and score lt 0.8" in result.stderr


@pytest.mark.parametrize(
    "bounds", ["{}", "{gt: 0.3, ge: 0.4}", "{lt: 0.8, le: 1}", "{ge: 0.8, lt: 0.3}", "{ge: 0.3, lt: 0.3}"]
)
def test_graph_validate_when_range_is_invalid_rejects_before_construction(tmp_path: Path, bounds: str) -> None:
    # Given
    path = write_graph(tmp_path / "range.yaml")
    path.write_text(path.read_text().replace("score: {ge: 0}", f"score: {bounds}"), encoding="utf-8")
    with patch.object(GateFactory, "build", wraps=GateFactory.build) as build:
        # When
        result = CliRunner().invoke(app, ["validate", str(path)])
    # Then
    assert result.exit_code == 2
    assert build.call_count == 0


def test_graph_validate_when_route_target_looks_like_rich_markup_keeps_it_literal(tmp_path: Path) -> None:
    # Given: a valid graph with a target that resembles Rich markup.
    path = write_graph(tmp_path / "graph.yaml")
    graph = path.read_text(encoding="utf-8")
    graph = graph.replace("goto: inspect", "goto: '[/bold]inspect[bold]'")
    graph = graph.replace("id: inspect", "id: '[/bold]inspect[bold]'")
    path.write_text(graph, encoding="utf-8")

    # When: validating the graph through the CLI.
    result = CliRunner().invoke(app, ["validate", str(path)])

    # Then: the route target remains visible as literal text.
    assert result.exit_code == 0, result.output
    assert "[/bold]inspect[bold]" in result.stderr


def test_malformed_graph_validate_when_target_is_unknown_rejects_before_construction(tmp_path: Path) -> None:
    # Given: a graph whose declared route points at an unknown node.
    path = write_graph(tmp_path / "invalid.yaml")
    path.write_text(path.read_text(encoding="utf-8").replace("goto: inspect", "goto: missing"), encoding="utf-8")
    with patch.object(GateFactory, "build", wraps=GateFactory.build) as build:
        # When: validating the malformed graph.
        result = CliRunner().invoke(app, ["validate", str(path)])

    # Then: topology parsing fails before construction and secrets stay private.
    assert result.exit_code == 2
    assert "invalid configuration" in result.stderr
    assert build.call_count == 0
    assert "GRAPH_TOKEN" not in result.output
