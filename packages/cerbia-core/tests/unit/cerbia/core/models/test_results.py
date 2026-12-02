from copy import deepcopy
from typing import NotRequired, TypedDict, get_type_hints

import pytest
from cerbia.core.models import results
from cerbia.core.models.entries import Entry
from cerbia.core.models.results import (
    EntryResult,
    GraphNodeResult,
    GraphResult,
    ScanResult,
    StagedResult,
    StageResult,
    validate_graph,
    validate_stages,
)
from cerbia.core.models.scans import Finding, SkippedScanner
from cerbia.core.security_gate import GateVerdict
from cerbia.core.types import Action, Severity
from pydantic import JsonValue, ValidationError

pytestmark = pytest.mark.unit


def test_result_validator_protocols_are_public_and_resolve_annotations() -> None:
    assert {"GraphResult", "StagedResult", "validate_graph", "validate_stages"} <= set(results.__all__)
    assert get_type_hints(validate_stages)["result"] is StagedResult
    assert get_type_hints(validate_graph)["result"] is GraphResult


def test_scan_result_aggregates_empty_entry_results() -> None:
    result = ScanResult(entry_results=[])

    assert result.is_safe is True
    assert result.total_findings == 0
    assert result.unsafe_entries == 0


def test_scan_result_is_safe_if_all_entry_results_are_safe() -> None:
    safe_entry_result = EntryResult(
        entry=Entry(text="safe", source="stdin"),
        is_safe=True,
        aggregated_score=0.0,
        rationale="no threats found",
        findings=[],
        skipped_scanners=[],
    )

    result = ScanResult(entry_results=[safe_entry_result])

    assert result.is_safe is True
    assert result.total_findings == 0
    assert result.unsafe_entries == 0


def test_scan_result_is_unsafe_if_any_entry_result_is_unsafe() -> None:
    finding = Finding(
        scanner_id="scanner",
        scanner_name="Scanner",
        risk_score=0.8,
        severity=Severity.HIGH,
        action=Action.BLOCK,
        rationale="threat found",
    )
    safe_result = EntryResult(
        entry=Entry(text="safe", source="stdin"),
        is_safe=True,
        aggregated_score=0.0,
        rationale="no threats found",
        findings=[],
        skipped_scanners=[],
    )
    unsafe_result = EntryResult(
        entry=Entry(text="unsafe", source="stdin"),
        is_safe=False,
        aggregated_score=0.8,
        rationale="threat found",
        findings=[finding, finding],
        skipped_scanners=[],
    )

    result = ScanResult(entry_results=[safe_result, unsafe_result])

    assert result.is_safe is False
    assert result.total_findings == 2
    assert result.unsafe_entries == 1


def test_legacy_serialization_when_optional_cascade_fields_are_null() -> None:
    # Given
    payload = {
        "entry": {"text": "public", "source": "inline"},
        "stages": None,
    }
    expected = (
        '{"entry":{"text":"public","source":"inline","field_path":null,"metadata":'
        '{"original_text":null,"derived_from":[],"preprocessors":{}},"content_type":"unknown"},'
        '"is_safe":true,"aggregated_score":0.0,"rationale":"","findings":[],"skipped_scanners":[],"stages":null}'
    )
    # When
    result = EntryResult.model_validate(payload)
    # Then
    assert result.model_dump_json() == expected
    assert "diagnostics" not in EntryResult.model_fields
    assert ScanResult(entry_results=[result]).model_dump_json() == (
        '{"entry_results":[' + expected + '],"is_safe":true,"total_findings":0,"unsafe_entries":0}'
    )


def test_entry_result_invokes_stage_ownership_validator() -> None:
    with pytest.raises(ValidationError, match="finding requires an executed stage owner"):
        EntryResult.model_validate(
            {
                "entry": {"text": "safe", "source": "inline"},
                "stages": [{"id": "guard", "result": "allow", "score": 0.0}],
                "findings": [
                    {
                        "scanner_id": "local",
                        "scanner_name": "Local",
                        "risk_score": 0.0,
                        "severity": "critical",
                        "action": "block",
                        "rationale": "clean",
                        "stage": "unknown",
                    }
                ],
            }
        )


def test_nested_scan_result_roundtrips_owned_findings_and_stage_summaries() -> None:
    entry = EntryResult.model_validate(
        {
            "entry": {"text": "public", "source": "inline"},
            "stages": [{"id": "guard", "result": "allow", "score": 0.0}, {"id": "fallback", "result": "not_reached"}],
            "findings": [
                {
                    "scanner_id": "local",
                    "scanner_name": "Local",
                    "risk_score": 0.0,
                    "severity": "critical",
                    "action": "block",
                    "rationale": "clean",
                    "stage": "guard",
                }
            ],
        }
    )
    result = ScanResult(entry_results=[entry])

    decoded = ScanResult.model_validate_json(result.model_dump_json())

    assert decoded == result
    assert decoded.total_findings == 1
    assert decoded.entry_results[0].findings[0].stage == "guard"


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
    expected_entry = {
        "entry": {
            "text": "public",
            "source": "inline",
            "field_path": None,
            "metadata": {"original_text": None, "derived_from": [], "preprocessors": {}},
            "content_type": "unknown",
        },
        "is_safe": False,
        "aggregated_score": expected_verdict["score"],
        "rationale": "retained",
        "findings": [finding],
        "skipped_scanners": [],
        "stages": stages,
    }
    # When
    verdict = GateVerdict.model_validate(expected_verdict)
    entry = EntryResult.model_validate(expected_entry)
    result = ScanResult(entry_results=[entry])
    # Then: compare whole payloads, not selected fields.
    assert verdict.model_dump(mode="json") == expected_verdict
    assert entry.model_dump(mode="json") == expected_entry
    assert result.model_dump(mode="json") == {
        "entry_results": [expected_entry],
        "is_safe": False,
        "total_findings": 1,
        "unsafe_entries": 1,
    }
    assert GateVerdict.model_validate_json(verdict.model_dump_json()) == verdict
    assert ScanResult.model_validate_json(result.model_dump_json()) == result


@pytest.fixture(params=[GateVerdict, EntryResult])
def result_model(request: pytest.FixtureRequest) -> type[GateVerdict] | type[EntryResult]:
    return request.param


def test_score_kind_absent_when_result_is_serialized(result_model: type[GateVerdict] | type[EntryResult]) -> None:
    # Given
    data: dict[str, JsonValue] = {"is_safe": True, "rationale": "", "findings": [], "skipped_scanners": []}
    if result_model is EntryResult:
        data.update(entry={"text": "public", "source": "inline"}, aggregated_score=0.0)
    else:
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
    result_model: type[GateVerdict] | type[EntryResult], former_value: str | None
) -> None:
    # Given
    data: dict[str, JsonValue] = {
        "is_safe": True,
        "rationale": "",
        "findings": [],
        "skipped_scanners": [],
        "score_kind": former_value,
    }
    if result_model is EntryResult:
        data.update(entry={"text": "public", "source": "inline"}, aggregated_score=0.0)
    else:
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


def parse(result_model: type[GateVerdict] | type[EntryResult], data: GraphPayload) -> GateVerdict | EntryResult:
    data = deepcopy(data)
    score = data.pop("outer_score", 0.0)
    if result_model is EntryResult:
        return result_model.model_validate(
            {**data, "entry": {"text": "public", "source": "inline"}, "aggregated_score": score}
        )
    return result_model.model_validate({**data, "score": score})


@pytest.mark.parametrize("fault_score", ["normal", "measured_fault", "synthetic_fault", "normal_block"])
def test_roundtrip_when_graph_terminal_has_valid_score(
    result_model: type[GateVerdict] | type[EntryResult], fault_score: str
) -> None:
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
    assert dumped["aggregated_score" if result_model is EntryResult else "score"] == data.get("outer_score", 0.0)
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
def test_rejects_when_graph_nodes_are_inconsistent(
    result_model: type[GateVerdict] | type[EntryResult], case: str
) -> None:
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
def test_rejects_when_graph_ownership_is_inconsistent(
    result_model: type[GateVerdict] | type[EntryResult], case: str
) -> None:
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
    result_model: type[GateVerdict] | type[EntryResult], stages: list[dict[str, JsonValue]] | None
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


@pytest.mark.parametrize(
    "field,value",
    [
        ("id", ""),
        ("id", " \t\n"),
        ("id", 1),
        ("score", True),
        ("score", "0.5"),
        ("score", -0.1),
        ("score", 1.1),
        ("score", float("nan")),
        ("score", float("inf")),
        ("route_index", True),
        ("route_index", -1),
        ("route_index", "0"),
        ("route_index", 0.0),
        ("result", "defer"),
        ("goto", "other"),
        ("fault", "unknown"),
        ("private", "input"),
    ],
)
def test_rejects_when_graph_visit_fields_are_malformed(field: str, value: JsonValue) -> None:
    # Given
    data = {"id": "last", "result": "allow", "score": 0.0, field: value}
    # When / Then
    with pytest.raises(ValidationError):
        GraphNodeResult.model_validate(data)


@pytest.mark.parametrize(
    "data",
    [
        {"id": "x", "result": "allow", "route_index": 0},
        {"id": "x", "result": "block", "score": 0.0, "route_index": 0},
        {"id": "x", "result": "allow", "score": 0.0, "route_index": 0},
        {"id": "x", "result": "goto", "score": 0.0, "goto": "y"},
        {"id": "x", "result": "goto", "score": 0.0, "route_index": 0},
        {"id": "x", "result": "goto", "score": 0.0, "route_index": 0, "goto": " "},
        {"id": "x", "result": "allow", "fault": "scanner_error"},
        {"id": "x", "result": "goto", "goto": "y", "fault": "routing_error"},
        {"id": "x", "result": "block", "fault": "scanner_error", "route_index": 0},
        {"id": "x", "result": "block", "fault": "scanner_error", "goto": "y"},
    ],
)
def test_rejects_when_graph_visit_shape_conflicts(data: dict[str, JsonValue]) -> None:
    # Given / When / Then
    with pytest.raises(ValidationError):
        GraphNodeResult.model_validate(data)


def test_frozen_and_optional_omission_when_graph_visit_is_scoreless_fault() -> None:
    # Given
    data = {"id": "x", "result": "block", "fault": "scanner_error"}
    # When
    visit = GraphNodeResult.model_validate(data)
    # Then
    assert visit.model_dump(mode="json") == data
    assert GraphNodeResult.model_validate_json(visit.model_dump_json()) == visit
    with pytest.raises(ValidationError, match="frozen_instance"):
        visit.__setattr__("id", "changed")


@pytest.mark.parametrize("result", ["allow", "block"])
def test_terminal_when_no_route_selected_omits_route_index(result: str) -> None:
    # Given
    data = {"id": "x", "result": result, "score": 0.5}
    # When
    visit = GraphNodeResult.model_validate(data)
    # Then
    assert visit.route_index is None
    assert visit.model_dump(mode="json") == data


@pytest.mark.parametrize("cascade", [False, True])
@pytest.mark.parametrize("explicit_null", [False, True])
def test_nodes_omitted_when_result_is_simple_or_cascade(
    result_model: type[GateVerdict] | type[EntryResult], cascade: bool, explicit_null: bool
) -> None:
    # Given
    data: dict[str, JsonValue] = {"is_safe": True, "rationale": "", "findings": [], "skipped_scanners": []}
    if result_model is EntryResult:
        data.update(entry={"text": "public", "source": "inline"}, aggregated_score=0.0)
    else:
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
    result_model: type[GateVerdict] | type[EntryResult], with_nodes: bool, former_value: JsonValue
) -> None:
    # Given
    data: dict[str, JsonValue] = {
        "is_safe": True,
        "rationale": "",
        "findings": [],
        "skipped_scanners": [],
        "graph_trace": former_value,
    }
    if result_model is EntryResult:
        data.update(entry={"text": "public", "source": "inline"}, aggregated_score=0.0)
    else:
        data["score"] = 0.0
    if with_nodes:
        data["nodes"] = [{"id": "guard", "result": "allow", "score": 0.0}]
    # When / Then
    with pytest.raises(ValidationError) as caught:
        result_model.model_validate(data)
    assert [(error["loc"], error["type"]) for error in caught.value.errors()] == [(("graph_trace",), "extra_forbidden")]


def verdict() -> GateVerdict:
    return GateVerdict.model_validate(
        {
            "is_safe": False,
            "score": 0.6,
            "rationale": "retained",
            "findings": [
                {
                    "scanner_id": scanner,
                    "scanner_name": scanner,
                    "risk_score": score,
                    "severity": "critical",
                    "action": "block",
                    "rationale": "retained",
                    "stage": stage,
                }
                for scanner, score, stage in [("a", 0.6, "first"), ("b", 0.0, "final")]
            ],
            "skipped_scanners": [],
            "stages": [
                {"id": "first", "result": "defer", "score": 0.6},
                {"id": "final", "result": "block", "score": 0.6},
            ],
        }
    )


@pytest.mark.parametrize("result,score", [("allow", None), ("defer", None), ("not_reached", 0.1)])
def test_stage_score_must_match_disposition(result: str, score: float | None) -> None:
    with pytest.raises(ValidationError, match="stage_score"):
        StageResult.model_validate({"id": "stage", "result": result, "score": score})


@pytest.mark.parametrize("result", ["block", "not_reached"])
def test_unscored_stage_serializes_without_score(result: str) -> None:
    stage = StageResult.model_validate({"id": "stage", "result": result})

    assert stage.model_dump(mode="json") == {"id": "stage", "result": result}


@pytest.mark.parametrize("field", ["text", "evidence_from", "finding_indexes"])
def test_public_stage_does_not_accept_private_provenance(field: str) -> None:
    with pytest.raises(ValidationError, match="extra_forbidden"):
        StageResult.model_validate({"id": "stage", "result": "allow", "score": 0.0, field: "private"})


@pytest.mark.parametrize("case", ["empty", "no_terminal", "unreached_first", "after_terminal", "duplicate_id"])
def test_stage_validator_rejects_inconsistent_routing(case: str) -> None:
    result = verdict()
    stages = list(result.stages or ())
    match case:
        case "empty":
            stages = []
        case "no_terminal":
            stages = stages[:1]
        case "unreached_first":
            stages = [StageResult(id="first", result="not_reached")]
        case "after_terminal":
            stages[0] = StageResult(id="first", result="allow", score=0.6)
        case "duplicate_id":
            stages[1] = StageResult(id="first", result="block", score=0.6)
    result.stages = tuple(stages)

    with pytest.raises(ValueError):
        validate_stages(result, result.score)


@pytest.mark.parametrize(
    "case", ["missing", "unknown", "reverse", "duplicate", "not_reached", "safe", "score", "skipped"]
)
def test_stage_validator_rejects_ownership_or_terminal_mismatch(case: str) -> None:
    result = verdict()
    match case:
        case "missing":
            result.findings[0].stage = None
        case "unknown":
            result.findings[0].stage = "unknown"
        case "reverse":
            result.findings.reverse()
        case "duplicate":
            result.findings.append(deepcopy(result.findings[-1]))
        case "not_reached":
            result.stages = (
                StageResult(id="first", result="block", score=0.6),
                StageResult(id="final", result="not_reached"),
            )
        case "safe":
            result.is_safe = True
        case "score":
            result.score = 0.7
        case "skipped":
            result.skipped_scanners = [SkippedScanner(scanner_id="other", scanner_name="Other", reason="unknown owner")]

    with pytest.raises(ValueError):
        validate_stages(result, result.score)


def test_simple_result_rejects_stage_owned_finding() -> None:
    result = verdict()
    result.stages = None

    with pytest.raises(ValueError, match="simple findings must omit stage"):
        validate_stages(result, result.score)
