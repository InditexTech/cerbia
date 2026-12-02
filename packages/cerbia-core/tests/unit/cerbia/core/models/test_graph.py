from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path
from tracemalloc import get_traced_memory, start, stop

import pytest
from pydantic import JsonValue, TypeAdapter, ValidationError

pytestmark = pytest.mark.unit


def test_topology_helper_accepts_constructed_shape_when_no_config_root_is_available() -> None:
    # Given
    from cerbia.core.config import GraphRouteConfig
    from cerbia.core.models.graph import validate_graph_topology

    @dataclass(frozen=True, slots=True)
    class BuiltNode:
        id: str
        routes: tuple[GraphRouteConfig, ...]

    nodes = (BuiltNode("end", ()), BuiltNode("entry", (GraphRouteConfig(goto="end"),)))
    # When
    order = validate_graph_topology("entry", nodes)
    # Then
    assert order == ("entry", "end")


@pytest.mark.parametrize("node_count", [1000, 2000])
@pytest.mark.parametrize("historical", [False, True])
def test_topology_storage_is_linear_when_long_chain_has_sparse_history(node_count: int, historical: bool) -> None:
    from cerbia.core.config import GraphRouteConfig
    from cerbia.core.models.graph import AllCondition, AnyCondition, LeafCondition, validate_graph_topology

    # Given: parsed inputs are allocated before measuring topology scratch storage.
    @dataclass(frozen=True, slots=True)
    class BuiltNode:
        id: str
        routes: tuple[GraphRouteConfig, ...]

    nodes: list[BuiltNode] = []
    for index in range(node_count - 1):
        condition = None
        if historical and index in (node_count // 2, node_count - 2):
            condition = AllCondition(
                all=(
                    LeafCondition(node=str(index), visited=True),
                    AnyCondition(any=(LeafCondition(node="0", visited=False), LeafCondition(visited=True))),
                    LeafCondition(node=str(index - 1), visited=True),
                    LeafCondition(node="0", visited=True),
                )
            )
        route = (
            GraphRouteConfig(goto=str(index + 1), when=condition)
            if condition is not None
            else GraphRouteConfig(goto=str(index + 1))
        )
        nodes.append(BuiltNode(str(index), (route,)))
    nodes.append(BuiltNode(str(node_count - 1), ()))

    # When
    start()
    try:
        order = validate_graph_topology("0", nodes[::-1])
        _, peak = get_traced_memory()
    finally:
        stop()

    # Then: a generous per-node budget excludes the former all-node closure
    # (about 22 MB for 1000 nodes) without relying on elapsed time or RSS.
    assert order == tuple(str(index) for index in range(node_count))
    assert peak < node_count * 2048, f"topology peak {peak} bytes for {node_count} nodes"


def test_condition_module_when_loaded_from_active_checkout() -> None:
    # Given / When
    spec = find_spec("cerbia.core.models.graph")
    # Then
    assert spec is not None
    assert spec.origin is not None
    expected = Path(__file__).resolve().parents[5] / "src/cerbia/core/models/graph.py"
    assert Path(spec.origin).resolve() == expected


@pytest.mark.parametrize("operator", ["gt", "ge", "lt", "le"])
@pytest.mark.parametrize("boundary", [0, 0.5, 1])
def test_comparison_roundtrips_when_operator_and_boundary_are_valid(operator: str, boundary: float) -> None:
    from cerbia.core.models.graph import ScoreComparison

    # Given
    raw = {operator: boundary}
    # When
    result = ScoreComparison.model_validate(raw)
    # Then
    assert result.model_dump(mode="json") == raw
    assert ScoreComparison.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize(
    "raw",
    [{}, {"gte": 0.5}, {"lte": 0.5}, {"gt": 0.5, "extra": 1}]
    + [{"gt": value} for value in [None, True, False, "0.5", -0.1, 1.1, float("nan"), float("inf"), -float("inf")]],
)
def test_comparison_rejects_when_grammar_is_malformed(raw: dict[str, JsonValue]) -> None:
    from cerbia.core.models.graph import ScoreComparison

    # Given / When / Then
    with pytest.raises(ValidationError):
        ScoreComparison.model_validate(raw)


@pytest.mark.parametrize("operator", ["gt", "ge", "lt", "le"])
@pytest.mark.parametrize("value", [None, True, False, "0.5", -0.1, 1.1, float("nan"), float("inf"), -float("inf")])
def test_comparison_rejects_when_any_operator_boundary_is_malformed(operator: str, value: JsonValue) -> None:
    from cerbia.core.models.graph import ScoreComparison

    # Given / When / Then
    with pytest.raises(ValidationError):
        ScoreComparison.model_validate({operator: value})


@pytest.mark.parametrize("lower", ["gt", "ge"])
@pytest.mark.parametrize("upper", ["lt", "le"])
def test_comparison_roundtrips_when_one_bound_per_side_is_supplied(lower: str, upper: str) -> None:
    from cerbia.core.models.graph import ScoreComparison

    # Given
    raw = {lower: 0.3, upper: 0.8}
    # When
    result = ScoreComparison.model_validate(raw)
    # Then
    assert result.model_dump(mode="json") == raw
    assert ScoreComparison.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize("boundary", [0, 0.5, 1])
def test_comparison_roundtrips_when_equal_bounds_are_inclusive(boundary: float) -> None:
    from cerbia.core.models.graph import ScoreComparison

    # Given
    raw = {"ge": boundary, "le": boundary}
    # When
    result = ScoreComparison.model_validate(raw)
    # Then
    assert result.model_dump(mode="json") == raw
    assert ScoreComparison.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize(
    "raw",
    [{}, {"gt": 0.3, "ge": 0.4}, {"lt": 0.8, "le": 0.9}, {"gt": 0, "ge": 0.3, "le": 1}]
    + [{lower: 0.8, upper: 0.3} for lower in ("gt", "ge") for upper in ("lt", "le")]
    + [{lower: 0.5, upper: 0.5} for lower, upper in (("gt", "lt"), ("gt", "le"), ("ge", "lt"))],
)
def test_comparison_rejects_when_bounds_are_ambiguous_or_impossible(raw: dict[str, JsonValue]) -> None:
    from cerbia.core.models.graph import ScoreComparison

    # Given / When / Then
    with pytest.raises(ValidationError):
        ScoreComparison.model_validate(raw)


@pytest.mark.parametrize("operator", ["gt", "ge", "lt", "le"])
@pytest.mark.parametrize("value", [None, True, False, "0.5", -0.1, 1.1, float("nan"), float("inf"), -float("inf")])
def test_comparison_rejects_when_one_of_two_boundaries_is_malformed(operator: str, value: JsonValue) -> None:
    from cerbia.core.models.graph import ScoreComparison

    # Given
    raw = {"le": 1} if operator in ("gt", "ge") else {"ge": 0}
    # When / Then
    with pytest.raises(ValidationError):
        ScoreComparison.model_validate({**raw, operator: value})


@pytest.mark.parametrize(
    "raw",
    [
        {"scanner_id": "keyword"},
        {"risk_score": {"ge": 0.7}},
        {"scanner_id": " X ", "risk_score": {"lt": 1}},
    ],
)
def test_finding_roundtrips_when_nonempty_filters_are_valid(raw: dict[str, JsonValue]) -> None:
    from cerbia.core.models.graph import FindingConditionFilter

    # Given / When
    result = FindingConditionFilter.model_validate(raw)
    # Then
    assert result.model_dump(mode="json") == raw
    assert FindingConditionFilter.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize(
    "raw",
    [{}, {"extra": 1}]
    + [{field: None} for field in ["scanner_id", "risk_score"]]
    + [{"scanner_id": 1}, {"risk_score": {"gte": 0.5}}],
)
def test_finding_rejects_when_filters_are_malformed(raw: dict[str, JsonValue]) -> None:
    from cerbia.core.models.graph import FindingConditionFilter

    # Given / When / Then
    with pytest.raises(ValidationError):
        FindingConditionFilter.model_validate(raw)


@pytest.mark.parametrize("removed", [{"action": "block"}, {"severity": "low"}])
@pytest.mark.parametrize("supported", [{}, {"scanner_id": "canary"}, {"risk_score": {"ge": 0.7}}])
def test_finding_rejects_when_removed_filter_is_supplied(
    removed: dict[str, JsonValue], supported: dict[str, JsonValue]
) -> None:
    from cerbia.core.models.graph import FindingConditionFilter

    # Given
    raw = {**supported, **removed}
    # When / Then
    with pytest.raises(ValidationError) as error:
        FindingConditionFilter.model_validate(raw)
    assert [(item["loc"], item["type"]) for item in error.value.errors()] == [
        ((next(iter(removed)),), "extra_forbidden")
    ]


def test_finding_schema_when_generated_advertises_only_supported_filters() -> None:
    from cerbia.core.models.graph import GraphCondition

    # Given / When
    schema = TypeAdapter(GraphCondition).json_schema()["$defs"]["FindingConditionFilter"]
    # Then
    assert set(schema["properties"]) == {"scanner_id", "risk_score"}
    assert schema["additionalProperties"] is False


@pytest.mark.parametrize(
    "raw",
    [
        {"score": {"gt": 0}},
        {"finding": {"scanner_id": "keyword"}},
        {"visited": True},
        {"node": "triage", "visited": False},
    ],
)
def test_leaf_roundtrips_when_selector_is_valid(raw: dict[str, JsonValue]) -> None:
    from cerbia.core.models.graph import GraphCondition

    # Given
    adapter = TypeAdapter(GraphCondition)
    # When
    result = adapter.validate_python(raw)
    # Then
    assert adapter.dump_python(result, mode="json") == raw
    assert adapter.validate_json(adapter.dump_json(result)) == result


@pytest.mark.parametrize(
    "raw",
    [None, {}, {"node": "triage"}, {"node": None, "visited": True}, {"node": "  ", "visited": True}]
    + [{"visited": value} for value in [None, 0, 1, "true", "false"]]
    + [{"score": None}, {"finding": None}, {"score": {"ge": 0}, "visited": True}]
    + [{"score": {"gt": 0}, "finding": {"scanner_id": "x"}}, {"visited": False, "finding": {"scanner_id": "x"}}]
    + [{"all": []}, {"any": []}, {"all": None}, {"any": "bad"}]
    + [{"all": [{"visited": True}], "any": [{"visited": False}]}]
    + [{"all": [{"visited": True}], "node": "triage"}, {"any": [{"visited": True}], "score": {"gt": 0}}]
    + [{"any": [{"visited": True}, {"finding": {"risk_score": {"gte": 0}}}]}]
    + [{"all": [{"visited": False}, {"node": None, "visited": True}]}],
)
def test_condition_rejects_when_any_nested_branch_is_malformed(raw: JsonValue) -> None:
    from cerbia.core.models.graph import GraphCondition

    # Given
    adapter = TypeAdapter(GraphCondition)
    # When / Then
    with pytest.raises(ValidationError):
        adapter.validate_python(raw)


def test_recursive_schema_and_references_when_history_is_nested() -> None:
    from cerbia.core.models.graph import GraphCondition, iter_condition_node_references

    # Given
    raw = {
        "all": [
            {"score": {"ge": 0}},
            {
                "any": [
                    {"node": "triage", "finding": {"scanner_id": "keyword", "risk_score": {"ge": 0.7}}},
                    {"node": "optional", "visited": False},
                    {"node": "triage", "score": {"le": 0.8}},
                ]
            },
        ]
    }
    adapter = TypeAdapter(GraphCondition)
    # When
    result = adapter.validate_python(raw)
    # Then
    assert adapter.validate_json(adapter.dump_json(result)) == result
    assert adapter.dump_python(result, mode="json") == raw
    assert list(iter_condition_node_references(result)) == ["triage", "optional", "triage"]
    schema = adapter.json_schema()
    assert "AllCondition" in schema["$defs"]
    assert "AnyCondition" in schema["$defs"]
    assert schema["$defs"]["AllCondition"]["properties"]["all"]["minItems"] == 1


def test_conditions_are_retained_when_caller_collections_mutate() -> None:
    from cerbia.core.models.graph import AllCondition, LeafCondition

    # Given
    branches = [{"visited": True}]
    result = AllCondition.model_validate({"all": branches})
    # When
    branches.append({"visited": False})
    # Then
    assert isinstance(result.all, tuple)
    assert result.model_dump(mode="json") == {"all": [{"visited": True}]}
    assert isinstance(result.all[0], LeafCondition)
    with pytest.raises(ValidationError, match="frozen_instance"):
        result.all[0].node = "changed"


@pytest.mark.parametrize("branches", [{"visited": True}, "bad", 1])
def test_combinator_rejects_when_collection_is_not_an_array(branches: JsonValue) -> None:
    from cerbia.core.models.graph import AllCondition

    # Given / When / Then
    with pytest.raises(ValidationError):
        AllCondition.model_validate({"all": branches})
