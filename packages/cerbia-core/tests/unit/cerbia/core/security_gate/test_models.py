from copy import deepcopy
from typing import NotRequired, TypedDict

import pytest
from cerbia.core.models.results import StageResult
from cerbia.core.security_gate import GateVerdict
from pydantic import JsonValue, ValidationError

pytestmark = pytest.mark.unit


def test_simple_verdict_preserves_explicit_null_stage_wire_contract() -> None:
    result = GateVerdict(is_safe=True, score=0.0, rationale="All scanners passed", findings=[], skipped_scanners=[])

    assert result.model_dump_json() == (
        '{"is_safe":true,"score":0.0,"rationale":"All scanners passed",'
        '"findings":[],"skipped_scanners":[],"stages":null}'
    )
    assert "diagnostics" not in GateVerdict.model_fields


def test_gate_verdict_invokes_stage_ownership_validator() -> None:
    stages = (StageResult(id="last", result="block", score=0.6),)
    with pytest.raises(ValidationError, match="stage terminal result must match verdict"):
        GateVerdict(
            is_safe=True,
            score=0.6,
            rationale="retained",
            findings=[],
            skipped_scanners=[],
            stages=stages,
        )


def test_operational_block_roundtrips_only_bounded_stage_summary() -> None:
    result = GateVerdict.model_validate(
        {
            "is_safe": False,
            "score": 1.0,
            "rationale": "Cascade stage first: scanner_error",
            "findings": [],
            "skipped_scanners": [],
            "stages": [{"id": "first", "result": "block"}, {"id": "final", "result": "not_reached"}],
        }
    )

    assert result.model_dump(mode="json")["stages"] == [
        {"id": "first", "result": "block"},
        {"id": "final", "result": "not_reached"},
    ]
    assert GateVerdict.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize("cascade", [False, True])
@pytest.mark.parametrize("fault", [False, True])
def test_complete_legacy_json_when_simple_or_cascade(cascade: bool, fault: bool) -> None:
    # Given: independent complete wire fixtures, including explicit legacy nulls.
    finding: dict[str, JsonValue] = {
        "scanner_id": "scanner",
        "scanner_name": "Scanner",
        "risk_score": 0.6,
        "severity": "critical",
        "action": "block",
        "rationale": "retained",
        "matches": [{"start": 0, "end": 2}],
    }
    stages = None
    if cascade:
        finding["stage"] = "first"
        stages = [
            {"id": "first", "result": "block"} if fault else {"id": "first", "result": "block", "score": 0.6},
            {"id": "last", "result": "not_reached"},
        ]
    expected_verdict = {
        "is_safe": False,
        "score": 1.0 if fault else 0.6,
        "rationale": "retained",
        "findings": [finding],
        "skipped_scanners": [],
        "stages": stages,
    }
    # When
    verdict = GateVerdict.model_validate(expected_verdict)
    # Then: compare the whole payload, not selected fields.
    assert verdict.model_dump(mode="json") == expected_verdict
    assert GateVerdict.model_validate_json(verdict.model_dump_json()) == verdict


@pytest.fixture(params=[GateVerdict])
def result_model(request: pytest.FixtureRequest) -> type[GateVerdict]:
    return request.param


def test_score_kind_absent_when_result_is_serialized(result_model: type[GateVerdict]) -> None:
    # Given
    data: dict[str, JsonValue] = {"is_safe": True, "rationale": "", "findings": [], "skipped_scanners": []}
    data["score"] = 0.0
    # When
    result = result_model.model_validate(data)
    # Then
    assert "score_kind" not in result_model.model_json_schema()["properties"]
    assert "score_kind" not in result_model.model_json_schema(mode="serialization")["properties"]
    assert "score_kind" not in result.model_dump(mode="json")
    assert '"score_kind"' not in result.model_dump_json()


@pytest.mark.parametrize("former_value", ["measured", "synthetic", None])
def test_score_kind_rejected_when_former_field_is_supplied(
    result_model: type[GateVerdict], former_value: str | None
) -> None:
    # Given
    data: dict[str, JsonValue] = {
        "is_safe": True,
        "rationale": "",
        "findings": [],
        "skipped_scanners": [],
        "score_kind": former_value,
    }
    data["score"] = 0.0
    # When / Then
    with pytest.raises(ValidationError) as caught:
        result_model.model_validate(data)
    assert [(error["loc"], error["type"]) for error in caught.value.errors()] == [(("score_kind",), "extra_forbidden")]


class GraphPayload(TypedDict):
    is_safe: bool
    rationale: str
    findings: list[dict[str, JsonValue]]
    skipped_scanners: list[dict[str, JsonValue]]
    nodes: NotRequired[list[dict[str, JsonValue]]]
    stages: NotRequired[list[dict[str, JsonValue]] | None]
    outer_score: NotRequired[float]


def payload() -> GraphPayload:
    return {
        "is_safe": True,
        "rationale": "retained",
        "findings": [
            {
                "scanner_id": scanner,
                "scanner_name": scanner,
                "risk_score": risk,
                "severity": "critical",
                "action": "block",
                "rationale": "retained",
                "node": node,
            }
            for scanner, risk, node in [("a", 0.6, "first"), ("b", 0.0, "last")]
        ],
        "skipped_scanners": [],
        "nodes": [
            {"id": "first", "result": "goto", "score": 0.6, "route_index": 7, "goto": "last"},
            {"id": "last", "result": "allow", "score": 0.0},
        ],
    }


def parse(result_model: type[GateVerdict], data: GraphPayload) -> GateVerdict:
    data = deepcopy(data)
    score = data.pop("outer_score", 0.0)
    return result_model.model_validate({**data, "score": score})


@pytest.mark.parametrize("fault_score", ["normal", "measured_fault", "synthetic_fault", "normal_block"])
def test_roundtrip_when_graph_terminal_has_valid_score(result_model: type[GateVerdict], fault_score: str) -> None:
    # Given
    data = payload()
    if fault_score != "normal":
        data["is_safe"] = False
        terminal: dict[str, JsonValue] = {"id": "last", "result": "block"}
        match fault_score:
            case "measured_fault":
                terminal.update(score=0.2, fault="routing_error")
                data["outer_score"] = 0.2
            case "synthetic_fault":
                terminal["fault"] = "scanner_error"
                data["outer_score"] = 1.0
            case "normal_block":
                terminal.update(score=0.0)
        data["nodes"] = [data.get("nodes", [])[0], terminal]
    # When
    result = parse(result_model, data)
    dumped = result.model_dump(mode="json")
    # Then
    assert dumped["nodes"] == data.get("nodes")
    assert isinstance(result.nodes, tuple)
    assert "graph_trace" not in dumped
    for mode in ("validation", "serialization"):
        properties = result_model.model_json_schema(mode=mode)["properties"]
        assert "nodes" in properties
        assert "graph_trace" not in properties
    assert "score_kind" not in dumped
    assert dumped["score"] == data.get("outer_score", 0.0)
    assert dumped["stages"] is None
    assert dumped["findings"][0]["node"] == "first"
    assert result_model.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize(
    "case",
    [
        "empty",
        "duplicate_visit",
        "wrong_target",
        "no_terminal",
        "early_terminal",
        "wrong_safe",
        "wrong_score",
        "measured_fault_score",
        "synthetic_score",
        "stages",
        "prior_fault",
    ],
)
def test_rejects_when_graph_nodes_are_inconsistent(result_model: type[GateVerdict], case: str) -> None:
    # Given
    data = payload()
    trace = data.get("nodes", [])
    match case:
        case "empty":
            data["nodes"] = []
        case "duplicate_visit":
            trace[1]["id"] = "first"
        case "wrong_target":
            trace[0]["goto"] = "unknown"
        case "no_terminal":
            data["nodes"] = trace[:1]
        case "early_terminal":
            trace[0] = {"id": "first", "result": "allow", "score": 0.6}
        case "wrong_safe":
            data["is_safe"] = False
        case "wrong_score":
            data["outer_score"] = 0.6
        case "measured_fault_score":
            trace[1] = {"id": "last", "result": "block", "fault": "routing_error", "score": 0.2}
            data.update(is_safe=False, outer_score=1.0)
        case "synthetic_score":
            trace[1] = {"id": "last", "result": "block", "fault": "missing_evidence"}
            data.update(is_safe=False, outer_score=0.6)
        case "stages":
            data["stages"] = [{"id": "guard", "result": "allow", "score": 0.0}]
        case "prior_fault":
            trace[0] = {"id": "first", "result": "block", "fault": "routing_error", "score": 0.6}
    # When / Then
    with pytest.raises(ValidationError):
        parse(result_model, data)


@pytest.mark.parametrize("case", ["missing", "unknown", "reverse", "duplicate", "stage", "skipped"])
def test_rejects_when_graph_ownership_is_inconsistent(result_model: type[GateVerdict], case: str) -> None:
    # Given
    data = payload()
    findings = data["findings"]
    match case:
        case "missing":
            findings[0].pop("node")
        case "unknown":
            findings[0]["node"] = "unknown"
        case "reverse":
            findings.reverse()
        case "duplicate":
            findings[1]["scanner_id"] = "a"
        case "stage":
            findings[0]["stage"] = "first"
        case "skipped":
            data["skipped_scanners"] = [{"scanner_id": "c", "scanner_name": "c", "reason": "skip"}]
    # When / Then
    with pytest.raises(ValidationError):
        parse(result_model, data)


@pytest.mark.parametrize("stages", [None, [{"id": "first", "result": "allow", "score": 0.0}]])
def test_rejects_when_graph_only_fields_have_no_trace(
    result_model: type[GateVerdict], stages: list[dict[str, JsonValue]] | None
) -> None:
    # Given
    data = payload()
    data.pop("nodes")
    data["stages"] = stages
    data["findings"] = data["findings"][:1]
    if stages is not None:
        data["findings"][0]["stage"] = "first"
    # When / Then
    with pytest.raises(ValidationError):
        parse(result_model, data)


@pytest.mark.parametrize("cascade", [False, True])
@pytest.mark.parametrize("explicit_null", [False, True])
def test_nodes_omitted_when_result_is_simple_or_cascade(
    result_model: type[GateVerdict], cascade: bool, explicit_null: bool
) -> None:
    # Given
    data: dict[str, JsonValue] = {"is_safe": True, "rationale": "", "findings": [], "skipped_scanners": []}
    data["score"] = 0.0
    if cascade:
        data["stages"] = [{"id": "guard", "result": "allow", "score": 0.0}]
    if explicit_null:
        data["nodes"] = None
    # When
    result = result_model.model_validate(data)
    # Then
    assert result.nodes is None
    assert "nodes" not in result.model_dump(mode="json")
    assert '"nodes"' not in result.model_dump_json()


@pytest.mark.parametrize("with_nodes", [False, True])
@pytest.mark.parametrize("former_value", [None, [{"id": "guard", "result": "allow", "score": 0.0}]])
def test_graph_trace_rejected_when_former_field_is_supplied(
    result_model: type[GateVerdict], with_nodes: bool, former_value: JsonValue
) -> None:
    # Given
    data: dict[str, JsonValue] = {
        "is_safe": True,
        "rationale": "",
        "findings": [],
        "skipped_scanners": [],
        "graph_trace": former_value,
    }
    data["score"] = 0.0
    if with_nodes:
        data["nodes"] = [{"id": "guard", "result": "allow", "score": 0.0}]
    # When / Then
    with pytest.raises(ValidationError) as caught:
        result_model.model_validate(data)
    assert [(error["loc"], error["type"]) for error in caught.value.errors()] == [(("graph_trace",), "extra_forbidden")]
