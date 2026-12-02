from collections import UserDict
from copy import deepcopy
from types import MappingProxyType

import pytest
from cerbia.core.config import parse_config
from cerbia.core.models.config import (
    CascadeGateConfig,
    ComponentConfig,
    GraphGateConfig,
    LoaderConfig,
    PreprocessorConfig,
    ScannerConfig,
    ScoreAggregatorConfig,
)
from pydantic import JsonValue, ValidationError

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "config,expected",
    [
        (LoaderConfig(loader="custom.Loader"), "custom.Loader"),
        (PreprocessorConfig(preprocessor="custom.Preprocessor"), "custom.Preprocessor"),
        (ScannerConfig(scanner="custom.Scanner"), "custom.Scanner"),
        (ScoreAggregatorConfig(score_aggregator="custom.Aggregator"), "custom.Aggregator"),
    ],
)
def test_component_returns_configured_factory_path(config: ComponentConfig, expected: str) -> None:
    assert config.component == expected


def node(identifier: str, routes: list[dict[str, JsonValue]]) -> dict[str, JsonValue]:
    return {
        "id": identifier,
        "scanners": [{"scanner": "not_installed.Scanner"}],
        "score_aggregator": {"score_aggregator": "not_installed.Maximum"},
        "routes": list(routes),
    }


def graph(nodes: list[dict[str, JsonValue]]) -> dict[str, JsonValue]:
    return {"type": "graph", "name": "graph", "entry_node": "entry", "threshold": 0.5, "nodes": list(nodes)}


def diamond() -> dict[str, JsonValue]:
    return graph(
        [
            node("end", [{"when": {"node": "left", "visited": False}, "goto": "sink"}]),
            node("sink", []),
            node("right", [{"goto": "end"}]),
            node("entry", [{"when": {"score": {"gt": 0.5}}, "goto": "left"}, {"goto": "right"}]),
            node("left", [{"goto": "end"}]),
        ]
    )


def test_graph_parses_when_diamond_has_optional_ancestor_and_arbitrary_order() -> None:
    # Given
    raw = diamond()
    before = deepcopy(raw)
    # When
    result = parse_config(raw)
    # Then
    assert result.type.value == "graph"
    assert result.model_dump(mode="json")["on_scanner_error"] == "fail"
    assert parse_config(result.model_dump(mode="json")) == result
    assert raw == before


@pytest.mark.parametrize("removed", [{"action": "block"}, {"severity": "low"}])
@pytest.mark.parametrize("supported", [{}, {"scanner_id": "canary"}, {"risk_score": {"ge": 0.7}}])
def test_graph_rejects_when_route_finding_contains_removed_filter(
    removed: dict[str, JsonValue], supported: dict[str, JsonValue]
) -> None:
    # Given
    route: dict[str, JsonValue] = {"when": {"finding": {**supported, **removed}}, "goto": "end"}
    raw = graph([node("entry", [route]), node("end", [])])
    # When / Then
    with pytest.raises(ValidationError) as error:
        parse_config(raw)
    assert any(
        item["type"] == "extra_forbidden" and item["loc"][-2:] == ("finding", next(iter(removed)))
        for item in error.value.errors()
    )


def test_graph_schema_when_generated_advertises_only_supported_finding_filters() -> None:
    # Given / When
    schema = GraphGateConfig.model_json_schema()["$defs"]["FindingConditionFilter"]
    # Then
    assert set(schema["properties"]) == {"scanner_id", "risk_score"}
    assert schema["additionalProperties"] is False


@pytest.mark.parametrize("omit", [False, True])
def test_terminal_parses_when_routes_empty_or_omitted(omit: bool) -> None:
    # Given
    terminal = node("entry", [])
    if omit:
        terminal.pop("routes")
    raw = graph([terminal])
    # When
    result = parse_config(raw)
    # Then
    assert result.model_dump(mode="json")["nodes"][0]["routes"] == []


@pytest.mark.parametrize("outcome", ["allow", "block"])
@pytest.mark.parametrize("value", [True, False, 0, 1, 1.0, "true", "1", None])
def test_route_rejects_when_terminal_is_not_literal_boolean_true(outcome: str, value: JsonValue) -> None:
    # Given
    raw = graph([node("entry", [{outcome: value}])])
    # When / Then
    with pytest.raises(ValidationError, match="graph"):
        parse_config(raw)


@pytest.mark.parametrize(
    "routes",
    [
        [{}],
        [{"allow": True, "block": True}],
        [{"allow": True, "goto": "entry"}],
        [{"goto": ""}],
        [{"goto": "  "}],
        [{"goto": 1}],
        [{"allow": True, "extra": 1}],
        [{"when": None, "allow": True}],
        [{"when": {"visited": True}}],
        [{"when": None, "goto": "entry"}],
        [{"goto": "entry"}, {"when": {"visited": True}, "goto": "entry"}],
        [{"allow": True}, {"block": True}],
        [{"allow": True}, {"when": {"visited": True}, "block": True}, {"allow": True}],
    ],
)
def test_route_list_rejects_when_outcome_or_unconditional_position_is_invalid(
    routes: list[dict[str, JsonValue]],
) -> None:
    # Given
    raw = graph([node("entry", routes)])
    # When / Then
    with pytest.raises(ValidationError):
        parse_config(raw)


@pytest.mark.parametrize(
    "settings",
    [
        {"name": ""},
        {"name": " \n"},
        {"name": 1},
        {"name": None},
        {"entry_node": ""},
        {"entry_node": "missing"},
        {"nodes": []},
        {"nodes": None},
        {"threshold": None},
        {"fail_fast": False},
        {"stages": []},
        {"on_scanner_error": "skip"},
        {"extra": True},
    ],
)
def test_root_rejects_when_required_fields_or_policy_are_invalid(settings: dict[str, JsonValue]) -> None:
    # Given
    raw = {**graph([node("entry", [])]), **settings}
    # When / Then
    with pytest.raises(ValidationError):
        parse_config(raw)


@pytest.mark.parametrize("field", ["name", "entry_node", "nodes"])
def test_root_rejects_when_required_field_is_omitted(field: str) -> None:
    # Given
    raw = graph([node("entry", [])])
    del raw[field]
    # When / Then
    with pytest.raises(ValidationError):
        parse_config(raw)


@pytest.mark.parametrize(
    "settings",
    [
        {"id": ""},
        {"id": " \n"},
        {"id": 1},
        {"scanners": []},
        {"scanners": None},
        {"score_aggregator": None},
        {"threshold": None},
        {"fail_fast": True},
        {"terminal": True},
    ],
)
def test_node_rejects_when_group_or_fields_are_invalid(settings: dict[str, JsonValue]) -> None:
    # Given
    raw = graph([{**node("entry", []), **settings}])
    # When / Then
    with pytest.raises(ValidationError):
        parse_config(raw)


@pytest.mark.parametrize("field", ["id", "scanners", "score_aggregator"])
def test_node_rejects_when_required_field_is_omitted(field: str) -> None:
    # Given
    raw_node = node("entry", [])
    del raw_node[field]
    raw = graph([raw_node])
    # When / Then
    with pytest.raises(ValidationError):
        parse_config(raw)


@pytest.mark.parametrize(
    "nodes,message",
    [
        ([node("entry", [{"goto": "entry"}])], "cycle"),
        ([node("entry", [{"goto": "other"}]), node("other", [{"goto": "entry"}])], "cycle"),
        ([node("entry", []), node("other", [{"goto": "other"}])], "cycle"),
        (
            [
                node("entry", [{"when": {"visited": False}, "goto": "other"}]),
                node("other", [{"goto": "entry"}]),
            ],
            "cycle",
        ),
        ([node("entry", [{"goto": "missing"}])], "target"),
        ([node("entry", []), node("other", [])], "reachable"),
        ([node("entry", []), node("entry", [])], "duplicate"),
    ],
)
def test_topology_rejects_when_any_declared_edge_or_node_is_invalid(
    nodes: list[dict[str, JsonValue]],
    message: str,
) -> None:
    # Given
    raw = graph(nodes)
    # When / Then
    with pytest.raises(ValidationError, match=message):
        parse_config(raw)


@pytest.mark.parametrize("owner,reference", [("entry", "end"), ("left", "right"), ("end", "unknown")])
def test_nested_reference_rejects_when_descendant_sibling_or_unknown_even_in_unselected_branch(
    owner: str,
    reference: str,
) -> None:
    # Given
    nodes = [
        node("entry", [{"when": {"visited": True}, "goto": "left"}, {"goto": "right"}]),
        node("left", [{"goto": "end"}]),
        node("right", [{"goto": "end"}]),
        node("end", [{"goto": "sink"}]),
        node("sink", []),
    ]
    selected = next(item for item in nodes if item["id"] == owner)
    routes = selected["routes"]
    assert isinstance(routes, list)
    selected["routes"] = [
        {"when": {"any": [{"visited": True}, {"all": [{"node": reference, "score": {"le": 0}}]}]}, "goto": "sink"},
        *routes,
    ]
    raw = graph(nodes)
    # When / Then
    with pytest.raises(ValidationError, match="reference"):
        parse_config(raw)


def test_large_graph_parses_when_chain_exceeds_recursion_limit() -> None:
    # Given
    nodes = [node(str(index), [{"goto": str(index + 1)}]) for index in range(1100)]
    nodes.append(node("1100", []))
    raw = {**graph(nodes[::-1]), "entry_node": "0"}
    # When
    result = parse_config(raw)
    # Then
    assert len(result.model_dump(mode="json")["nodes"]) == 1101


@pytest.mark.parametrize("configured", [False, True])
def test_shared_components_are_independent_mutable_lists_when_parsed(configured: bool) -> None:
    # Given
    raw = graph([node("entry", [])])
    loader = LoaderConfig(loader="configured.Loader")
    preprocessor = PreprocessorConfig(preprocessor="configured.Preprocessor")
    if configured:
        raw.update(loaders=[loader.model_dump()], preprocessors=[preprocessor.model_dump()])
    # When
    result = GraphGateConfig.model_validate(raw)
    other = GraphGateConfig.model_validate(raw)
    # Then
    assert isinstance(result.loaders, list)
    assert isinstance(result.preprocessors, list)
    expected_loaders = [loader] if configured else []
    expected_preprocessors = [preprocessor] if configured else []
    assert result.loaders == expected_loaders
    assert result.preprocessors == expected_preprocessors
    result.loaders.append(loader)
    result.preprocessors.append(preprocessor)
    assert result.loaders == [*expected_loaders, loader]
    assert result.preprocessors == [*expected_preprocessors, preprocessor]
    assert other.loaders == expected_loaders
    assert other.preprocessors == expected_preprocessors


def test_structural_collections_are_copied_when_caller_mutates_input() -> None:
    # Given
    raw_node = node("entry", [{"goto": "end"}])
    raw = graph([raw_node, node("end", [])])
    # When
    result = parse_config(raw)
    raw_node["routes"] = []
    raw["nodes"] = []
    # Then
    assert isinstance(result, GraphGateConfig)
    assert result.model_dump(mode="json")["nodes"][0]["routes"] == [{"goto": "end"}]
    assert isinstance(result.nodes, tuple)
    assert isinstance(result.nodes[0].routes, tuple)
    assert isinstance(result.nodes[0].scanners, tuple)


@pytest.mark.parametrize("level", ["root", "loaders", "preprocessors", "node", "route"])
def test_model_is_frozen_when_field_reassignment_is_attempted(level: str) -> None:
    # Given
    result = parse_config(graph([node("entry", [{"goto": "end"}]), node("end", [])]))
    assert isinstance(result, GraphGateConfig)
    models = {
        "root": (result, "name"),
        "loaders": (result, "loaders"),
        "preprocessors": (result, "preprocessors"),
        "node": (result.nodes[0], "id"),
        "route": (result.nodes[0].routes[0], "goto"),
    }
    model, field = models[level]
    # When / Then
    with pytest.raises(ValidationError, match="frozen_instance"):
        setattr(model, field, "replacement")


def test_parser_constructs_nothing_when_static_graph_is_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given
    from cerbia.core.factories.gate import GateFactory

    calls: list[str] = []
    monkeypatch.setattr(GateFactory, "build", lambda *args, **kwargs: calls.append("build"))
    raw = graph([node("entry", [{"goto": "entry"}])])
    # When / Then
    with pytest.raises(ValidationError, match="cycle"):
        parse_config(raw)
    assert calls == []


@pytest.mark.parametrize("reference", ["entry", "end", "left", "right"])
def test_current_or_possible_ancestor_is_legal_when_nested_at_reconvergence(reference: str) -> None:
    # Given
    nodes = [
        node(
            "end",
            [{"when": {"all": [{"any": [{"node": reference, "visited": False}]}]}, "goto": "sink"}],
        ),
        node("entry", [{"when": {"visited": True}, "goto": "left"}, {"goto": "right"}]),
        node("left", [{"goto": "end"}]),
        node("right", [{"goto": "end"}]),
        node("sink", []),
    ]
    # When
    result = parse_config(graph(nodes))
    # Then
    assert isinstance(result, GraphGateConfig)
    assert result.nodes[0].id == "end"


def test_threshold_when_root_omitted_matches_cascade_default() -> None:
    # Given
    raw = graph([{**node("entry", []), "threshold": 0.3}])
    raw.pop("threshold")
    # When
    config = GraphGateConfig.model_validate(raw)
    # Then
    assert config.threshold is CascadeGateConfig.model_fields["threshold"].default is None
    assert "threshold" not in config.model_dump()
    assert config.nodes[0].threshold == 0.3


@pytest.mark.parametrize("override", [0, 0.8])
def test_threshold_when_node_overrides_root_preserves_precedence_and_input(override: float) -> None:
    # Given
    raw = graph([node("entry", [{"goto": "end"}]), {**node("end", []), "threshold": override}])
    before = deepcopy(raw)
    # When
    config = GraphGateConfig.model_validate(raw)
    # Then
    assert [item.threshold for item in config.nodes] == [0.5, override]
    assert raw == before
    assert GraphGateConfig.model_validate(config.model_dump()) == config


@pytest.mark.parametrize("readonly", [True, False])
@pytest.mark.parametrize("level", ["root", "nested", "both"])
@pytest.mark.parametrize("gate_type", ["graph", "cascade"])
@pytest.mark.parametrize("override", [0, 0.8])
def test_threshold_inherits_when_input_uses_mappings(
    readonly: bool,
    level: str,
    gate_type: str,
    override: float,
) -> None:
    # Given
    children = [node("entry", [{"goto": "end"}]), {**node("end", []), "threshold": override}]
    raw = graph(children)
    collection = "nodes" if gate_type == "graph" else "stages"
    if gate_type == "cascade":
        for child in children:
            child.pop("routes")
        children[0]["defer_above"] = 0.2
        raw = {"type": "cascade", "name": "cascade", "threshold": 0.5, "stages": children}
    before = deepcopy(raw)
    if level in {"nested", "both"}:
        raw = {**raw, collection: [MappingProxyType(child) if readonly else UserDict(child) for child in children]}
    source = raw
    if level in {"root", "both"}:
        source = MappingProxyType(raw) if readonly else UserDict(raw)
    # When
    config = parse_config(source)
    # Then
    assert isinstance(config, (GraphGateConfig, CascadeGateConfig))
    resolved = config.nodes if isinstance(config, GraphGateConfig) else config.stages
    assert [item.threshold for item in resolved] == [0.5, override]
    assert source == before
    assert children == before[collection]


def test_threshold_when_root_and_node_omitted_rejects() -> None:
    # Given
    raw = graph([node("entry", [])])
    raw.pop("threshold")
    # When / Then
    with pytest.raises(ValidationError, match="threshold"):
        GraphGateConfig.model_validate(raw)


def test_threshold_when_root_null_even_with_explicit_node_rejects() -> None:
    # Given
    raw = graph([{**node("entry", []), "threshold": 0.4}])
    raw["threshold"] = None
    # When / Then
    with pytest.raises(ValidationError, match="threshold"):
        GraphGateConfig.model_validate(raw)


@pytest.mark.parametrize("value", [None, {}, "routes", 1])
def test_routes_when_not_ordered_collection_rejects(value: JsonValue) -> None:
    # Given
    raw = graph([{**node("entry", []), "routes": value}])
    # When / Then
    with pytest.raises(ValidationError):
        GraphGateConfig.model_validate(raw)


@pytest.mark.parametrize("value", [True, "0.5", None, -0.1, 1.1, float("nan"), float("inf")])
@pytest.mark.parametrize("level", ["root", "node"])
@pytest.mark.parametrize("readonly", [False, True])
def test_threshold_when_invalid_rejects_like_cascade(value: JsonValue, level: str, readonly: bool) -> None:
    # Given
    raw_node = node("entry", [])
    raw = graph([raw_node])
    selected = raw if level == "root" else raw_node
    selected["threshold"] = value
    source = MappingProxyType({**raw, "nodes": [MappingProxyType(raw_node)]}) if readonly else raw
    # When / Then
    with pytest.raises(ValidationError, match="threshold"):
        GraphGateConfig.model_validate(source)
