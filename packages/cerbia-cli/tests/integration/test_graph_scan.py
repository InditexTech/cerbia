import json
from pathlib import Path

import pytest
from cerbia.cli import app
from cerbia.cli.scan import _command
from cerbia.core.config import GraphGateConfig
from cerbia.core.exceptions import CerbIAError
from cerbia.core.models.results import ScanResult
from cerbia.core.models.scans import ScanOutcome
from cerbia.core.scanners.canary import CanaryLeakScanner
from typer.testing import CliRunner

from .graph_support import write_graph, write_history_graph

pytestmark = pytest.mark.integration


@pytest.mark.parametrize(
    ("text", "expected_exit", "expected_path"),
    [("ordinary text", 0, ["[bold]triage[/bold]", "inspect"]), ("GRAPH_TOKEN", 1, ["[bold]triage[/bold]"])],
)
def test_graph_scan_when_text_selects_a_path_preserves_trace_and_json(
    tmp_path: Path, text: str, expected_exit: int, expected_path: list[str]
) -> None:
    # Given: a validated local graph with distinct safe and unsafe paths.
    config = write_graph(tmp_path / "graph.yaml")
    output = tmp_path / "result.json"

    # When: scanning one CLI text entry.
    result = CliRunner().invoke(app, ["scan", "-c", str(config), "-t", text, "-o", str(output)])

    # Then: only visited nodes appear in the model's existing JSON schema.
    assert result.exit_code == expected_exit, result.output
    entry = ScanResult.model_validate_json(output.read_text()).entry_results[0]
    assert [visit.id for visit in entry.nodes or ()] == expected_path
    assert "score_kind" not in json.loads(output.read_text())["entry_results"][0]
    assert [visit.route_index for visit in entry.nodes or ()] == ([0, None] if expected_exit == 0 else [None])
    if expected_exit == 0:
        assert entry.nodes is not None
        assert entry.nodes[0].goto == "inspect"
    assert '"nodes"' in json.dumps(json.loads(output.read_text()))
    assert '"graph_trace"' not in output.read_text()
    assert "[bold]triage[/bold]" in result.stderr


def test_graph_threshold_override_when_scanned_applies_to_inherited_nodes(tmp_path: Path, mocker) -> None:
    # Given: node thresholds below a detected local score and an explicit node override of zero.
    config = write_graph(tmp_path / "graph.yaml")
    raw = config.read_text(encoding="utf-8").replace("threshold: 0.5", "threshold: 0.1", 1)
    raw = raw.replace("- id: inspect", "- id: inspect\n    threshold: 0.0")
    config.write_text(raw, encoding="utf-8")
    runner = mocker.spy(_command, "Runner")
    output = tmp_path / "result.json"

    # When: a CLI threshold is supplied and the canary input is scanned.
    result = CliRunner().invoke(
        app, ["scan", "-c", str(config), "-t", "GRAPH_TOKEN", "--threshold", "1.0", "-o", str(output)]
    )

    # Then: it replaces the root threshold, inherits except for the explicit node threshold, and permits goto.
    assert result.exit_code == 0, result.output
    loaded = runner.call_args.args[0]
    assert isinstance(loaded, GraphGateConfig)
    assert loaded.threshold == 1.0
    assert [node.threshold for node in loaded.nodes] == [1.0, 0.0]
    entry = ScanResult.model_validate_json(output.read_text(encoding="utf-8")).entry_results[0]
    assert [(visit.result, visit.goto, visit.route_index) for visit in entry.nodes or ()] == [
        ("goto", "inspect", 0),
        ("allow", None, None),
    ]


def test_graph_scan_when_text_and_file_override_loaders_keeps_graph_frozen(tmp_path: Path, mocker) -> None:
    # Given: configured input differs from both CLI override inputs.
    config_path = write_graph(tmp_path / "graph.yaml")
    input_path = tmp_path / "input.txt"
    input_path.write_text("GRAPH_TOKEN", encoding="utf-8")
    runner = mocker.spy(_command, "Runner")
    output = tmp_path / "result.json"

    # When: inline and file inputs are combined.
    result = CliRunner().invoke(
        app,
        ["scan", "-c", str(config_path), "-t", "ordinary text", "-f", str(input_path), "-o", str(output)],
    )

    # Then: a copied frozen config has only the requested loaders and scans each.
    assert result.exit_code == 1, result.output
    loaded = runner.call_args.args[0]
    assert isinstance(loaded, GraphGateConfig)
    assert [entry.entry.text for entry in ScanResult.model_validate_json(output.read_text()).entry_results] == [
        "ordinary text",
        "GRAPH_TOKEN",
    ]
    assert len(loaded.loaders) == 2
    assert loaded.loaders[0].init_args["texts"] == ["ordinary text"]


def test_graph_scan_when_rationale_contains_markup_is_rendered_literally(tmp_path: Path, monkeypatch) -> None:
    # Given: a graph scanner returning untrusted markup-like rationale text.
    config = write_graph(tmp_path / "graph.yaml")
    monkeypatch.setattr(
        CanaryLeakScanner,
        "scan",
        lambda self, text: ScanOutcome(risk_score=0.8, rationale="[/bold]PRIVATE-MARKUP"),
    )

    # When: scanning local input through the real CLI.
    result = CliRunner().invoke(app, ["scan", "-c", str(config), "-t", "ordinary text"])

    # Then: untrusted rationale text remains literal, with no broken Rich markup.
    assert result.exit_code == 1, result.output
    assert "[/bold]" in result.stderr
    assert "threshold" not in result.stderr


def test_graph_unsafe_only_when_mixed_inputs_filters_json_without_changing_exit(tmp_path: Path) -> None:
    # Given: one safe and one blocked graph input with output filtering enabled.
    config = write_graph(tmp_path / "graph.yaml")
    output = tmp_path / "result.json"

    # When: scanning both inputs through the unsafe-only report filter.
    result = CliRunner().invoke(
        app,
        ["scan", "-c", str(config), "-t", "ordinary text", "-t", "GRAPH_TOKEN", "--unsafe-only", "-o", str(output)],
    )

    # Then: only unsafe entry remains while the unsafe exit and trace are retained.
    assert result.exit_code == 1, result.output
    entries = ScanResult.model_validate_json(output.read_text(encoding="utf-8")).entry_results
    assert len(entries) == 1
    assert entries[0].entry.text == "GRAPH_TOKEN"
    assert [visit.id for visit in entries[0].nodes or ()] == ["[bold]triage[/bold]"]


def test_graph_fault_when_scanner_fails_displays_only_sanitized_provenance(tmp_path: Path, monkeypatch) -> None:
    # Given: block-on-fault graph whose scanner raises with secret diagnostic text.
    config = write_graph(tmp_path / "graph.yaml")
    config.write_text(config.read_text(encoding="utf-8").replace("type: graph", "type: graph\non_scanner_error: block"))

    def fail_scan(scanner: CanaryLeakScanner, text: str) -> ScanOutcome:
        raise CerbIAError("SECRET-CONSTRUCTOR-CANARY")

    monkeypatch.setattr(CanaryLeakScanner, "scan", fail_scan)
    output = tmp_path / "result.json"

    # When: scanning the CLI text entry.
    result = CliRunner().invoke(app, ["scan", "-c", str(config), "-t", "ordinary text", "-o", str(output)])

    # Then: the graph fault is an unsafe synthetic result without leaking exception text.
    assert result.exit_code == 1, result.output
    entry = ScanResult.model_validate_json(output.read_text(encoding="utf-8")).entry_results[0]
    assert entry.aggregated_score == 1.0
    assert not entry.is_safe
    assert "score_kind" not in json.loads(output.read_text())["entry_results"][0]
    assert entry.nodes is not None
    assert entry.nodes[0].fault == "scanner_error"
    assert entry.nodes[0].score is None
    assert "scanner_error" in result.stderr
    assert "outer_score=1.00" in result.stderr
    assert "synthetic" in result.stderr
    assert "route_index" not in result.stderr
    assert "measured" not in result.stderr
    assert "SECRET-CONSTRUCTOR-CANARY" not in result.output


@pytest.mark.parametrize(("text", "expected_routes"), [("ordinary text", [0]), ("GRAPH_TOKEN", [0, 0])])
def test_graph_scan_when_history_finding_selects_optional_goto(
    tmp_path: Path, text: str, expected_routes: list[int]
) -> None:
    # Given: WARN/LOW evidence has raw risk 1.0 but weighted triage score 0.0, below threshold.
    config = write_history_graph(tmp_path / "history-graph.yaml")
    output = tmp_path / "history-result.json"

    # When: the real CLI evaluates nested history finding and current score conditions.
    result = CliRunner().invoke(app, ["scan", "-c", str(config), "-t", text, "-o", str(output)])

    # Then: only the matching historical finding selects the optional goto; terminals have no route metadata.
    assert result.exit_code == 0, result.output
    entry = ScanResult.model_validate_json(output.read_text(encoding="utf-8")).entry_results[0]
    assert entry.is_safe
    assert entry.nodes is not None
    expected_path = ["triage", "inspect", "review"] if len(expected_routes) == 2 else ["triage", "inspect"]
    assert [visit.id for visit in entry.nodes] == expected_path
    assert [visit.route_index for visit in entry.nodes if visit.route_index is not None] == expected_routes
    terminals = [visit for visit in entry.nodes if visit.result != "goto"]
    assert all(visit.route_index is None and visit.goto is None for visit in terminals)
    if text == "GRAPH_TOKEN":
        finding = entry.findings[0]
        assert (finding.scanner_id, finding.node, finding.action, finding.severity, finding.risk_score) == (
            "canary",
            "triage",
            "warn",
            "low",
            1.0,
        )
    assert "triage · → GOTO inspect" in result.stderr
    assert "score=0.00" in result.stderr
    assert "route_index" not in result.stderr
    assert "measured" not in result.stderr


@pytest.mark.parametrize(
    ("text", "expected_exit", "expected_path"),
    [("ordinary text", 0, ["[bold]triage[/bold]", "inspect"]), ("GRAPH_TOKEN", 1, ["[bold]triage[/bold]"])],
)
def test_graph_fixture_when_scanned_selects_expected_threshold_path(
    tmp_path: Path, text: str, expected_exit: int, expected_path: list[str]
) -> None:
    # Given: the CLI-owned graph fixture and an output path.
    config = write_graph(tmp_path / "graph.yaml")
    output = tmp_path / "graph-result.json"

    # When: scanning known text through the CLI command.
    result = CliRunner().invoke(app, ["scan", "--config", str(config), "--text", text, "--output", str(output)])

    # Then: the exit code and JSON trace contain only the history-selected visits.
    assert result.exit_code == expected_exit, result.output
    entry = ScanResult.model_validate_json(output.read_text(encoding="utf-8")).entry_results[0]
    assert [visit.id for visit in entry.nodes or ()] == expected_path


@pytest.mark.parametrize(
    "predicate, routes",
    [
        ("score: {ge: 0.2, lt: 0.3}", True),
        ("score: {ge: 0.3, lt: 0.8}", False),
        ("score: {ge: 0, lt: 0.2}", False),
        ("score: {ge: 0.25, le: 0.25}", True),
        ("finding: {risk_score: {ge: 0.8, le: 1}}", True),
        ("finding: {risk_score: {ge: 0.3, lt: 0.8}}", False),
        ("finding: {risk_score: {ge: 1, le: 1}}", True),
    ],
)
def test_graph_scan_when_range_selects_route_keeps_raw_risk_distinct_from_weighted_score(
    tmp_path: Path, predicate: str, routes: bool
) -> None:
    # Given: raw canary risk 1.0 contributes weighted local score 0.25, below threshold.
    config = write_graph(tmp_path / "range.yaml")
    raw = config.read_text().replace("canary_tokens: [GRAPH_TOKEN]", "canary_tokens: [GRAPH_TOKEN], severity: low")
    config.write_text(raw.replace("score: {ge: 0}", predicate), encoding="utf-8")
    output = tmp_path / "result.json"
    # When
    result = CliRunner().invoke(app, ["scan", "-c", str(config), "-t", "GRAPH_TOKEN", "-o", str(output)])
    # Then
    assert result.exit_code == 0, result.output
    entry = ScanResult.model_validate_json(output.read_text()).entry_results[0]
    assert [visit.id for visit in entry.nodes or ()] == (
        ["[bold]triage[/bold]", "inspect"] if routes else ["[bold]triage[/bold]"]
    )
    assert entry.nodes is not None
    assert entry.nodes[0].score == 0.25
    assert entry.findings[0].risk_score == 1.0


@pytest.mark.parametrize(
    ("old", "new"),
    [("ge: 0", "gte: 0"), ("goto: inspect", "goto: missing")],
)
def test_published_graph_example_when_malformed_rejects_before_scanning(
    tmp_path: Path, mocker, old: str, new: str
) -> None:
    # Given: a malformed copy of the CLI-owned graph fixture and a scanner spy.
    config = tmp_path / "invalid-graph.yaml"
    graph_text = write_graph(tmp_path / "graph.yaml").read_text(encoding="utf-8")
    config.write_text(graph_text.replace(old, new), encoding="utf-8")
    scan = mocker.spy(CanaryLeakScanner, "scan")

    # When: invoking scan with the malformed graph configuration.
    result = CliRunner().invoke(app, ["scan", "--config", str(config), "--text", "known input"])

    # Then: configuration exits as usage error before scanner execution.
    assert result.exit_code == 2
    scan.assert_not_called()
