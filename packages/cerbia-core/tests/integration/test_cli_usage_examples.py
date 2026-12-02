from pathlib import Path
from typing import Final

import pytest
import yaml
from cerbia.core.config import CascadeGateConfig, GraphGateConfig, SimpleGateConfig, parse_config
from cerbia.core.runner import Runner

EXAMPLE: Final = Path(__file__).parents[4] / "examples" / "cli-usage"
pytestmark = pytest.mark.integration


def test_cli_examples_preserve_component_routing_when_split_into_stages() -> None:
    # Given
    simple_bytes = (EXAMPLE / "simple.cerbia.yaml").read_bytes()
    cascade_bytes = (EXAMPLE / "cascade.cerbia.yaml").read_bytes()

    # When
    simple = SimpleGateConfig.model_validate(yaml.safe_load(simple_bytes))
    cascade = CascadeGateConfig.model_validate(yaml.safe_load(cascade_bytes))

    # Then
    assert len(cascade.loaders) == len(simple.loaders) == 1
    assert cascade.loaders[0].loader == simple.loaders[0].loader
    assert cascade.loaders[0].init_args.keys() == simple.loaders[0].init_args.keys() == {"texts"}
    assert cascade.loaders[0].init_args["texts"][1:] == simple.loaders[0].init_args["texts"][1:]
    assert cascade.preprocessors == simple.preprocessors
    assert cascade.on_scanner_error == simple.on_scanner_error == "block"
    assert [stage.id for stage in cascade.stages] == ["text", "secrets-and-urls"]
    assert cascade.stages[0].scanners == simple.scanners[:3]
    assert cascade.stages[1].scanners == simple.scanners[3:]
    assert all(stage.score_aggregator == simple.score_aggregator for stage in cascade.stages)
    assert cascade.threshold == 0.5
    assert all(stage.threshold == 0.5 for stage in cascade.stages)
    assert cascade.stages[0].defer_above == 0.1
    assert "defer_above" not in cascade.stages[1].model_fields_set


def test_cascade_first_configured_entry_defers_then_blocks_on_url_allowlist() -> None:
    # Given
    config = parse_config(yaml.safe_load((EXAMPLE / "cascade.cerbia.yaml").read_bytes()))

    # When
    entry = Runner(config).scan().entry_results[0]

    # Then
    assert not entry.is_safe
    assert entry.stages is not None
    assert [(stage.id, stage.result) for stage in entry.stages] == [
        ("text", "defer"),
        ("secrets-and-urls", "block"),
    ]
    assert entry.stages[0].score == pytest.approx(0.2)
    assert entry.stages[1].score == pytest.approx(0.7125)
    assert len(entry.findings) == 6
    assert entry.findings[-1].scanner_id == "url_allowlist"
    assert entry.findings[-1].stage == "secrets-and-urls"
    assert entry.findings[-1].risk_score == pytest.approx(0.95)


@pytest.mark.parametrize(
    ("index", "is_safe", "path", "routes"),
    [
        (0, True, ["triage"], [None]),
        (1, True, ["triage", "review", "invisible-text"], [0, 0, None]),
        (2, False, ["triage", "review"], [0, None]),
    ],
)
def test_graph_example_when_scanned_applies_threshold_before_history_routes(
    index: int, is_safe: bool, path: list[str], routes: list[int | None]
) -> None:
    # Given: the published executable graph example with deterministic built-in scanners.
    config = parse_config(yaml.safe_load((EXAMPLE / "graph.cerbia.yaml").read_bytes()))
    assert isinstance(config, GraphGateConfig)
    assert config.threshold == 0.5
    assert [node.threshold for node in config.nodes] == [0.3, 0.5, 0.5]
    assert [preprocessor.preprocessor for preprocessor in config.preprocessors] == [
        "cerbia.core.preprocessors.SpeculativeDecodingPreprocessor"
    ]
    triage_condition = config.nodes[0].routes[0].when
    assert triage_condition is not None
    assert triage_condition.model_dump(exclude_none=True) == {
        "all": (
            {"score": {"ge": 0.2, "lt": 0.3}},
            {"node": "triage", "finding": {"scanner_id": "canary", "risk_score": {"ge": 1.0}}},
        )
    }
    runner = Runner(config)

    # When: scanning the example's known safe and unsafe configured texts.
    result = runner.scan().entry_results[index]

    # Then: only a local score above threshold blocks; passed nodes may route onward.
    assert [preprocessor.preprocessor_id for preprocessor in runner.preprocessors] == ["speculative_decoding"]
    assert result.is_safe is is_safe
    assert result.nodes is not None
    assert [visit.id for visit in result.nodes] == path
    assert [visit.route_index for visit in result.nodes] == routes
    if index == 0:
        assert result.aggregated_score == 0.0
        assert all(finding.risk_score == 0.0 for finding in result.findings)
    elif index == 1:
        assert result.nodes[0].score is not None
        assert result.nodes[0].score == pytest.approx(0.25)
        assert result.nodes[0].score < config.nodes[0].threshold
        assert ("canary", "triage", "block", "low", 1.0) in [
            (finding.scanner_id, finding.node, finding.action, finding.severity, finding.risk_score)
            for finding in result.findings
        ]
    else:
        assert result.nodes[1].score == pytest.approx(0.7125)
        assert result.aggregated_score > config.nodes[1].threshold
        assert any(finding.scanner_id == "keyword" and finding.action == "block" for finding in result.findings)
