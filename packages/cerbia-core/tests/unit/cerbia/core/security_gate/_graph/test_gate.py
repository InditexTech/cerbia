from importlib import import_module

import anyio
import pytest
from cerbia.core.config import AllCondition, LeafCondition
from cerbia.core.exceptions import CerbIAConfigError
from cerbia.core.models.results import GraphNodeResult
from cerbia.core.security_gate._graph.errors import GraphExecutionError, GraphOperationalFault
from cerbia.core.security_gate._graph.predicates import snapshot_node
from cerbia.core.types import Action, ContentType, Severity
from pydantic import BaseModel, ValidationError

from ..graph_support import Leaf, gate, node


def test_fault_model_when_constructed_preserves_exception_and_is_frozen() -> None:
    # Given
    error = ExceptionGroup("scanner failures", [ValueError("failure")])
    # When
    fault = GraphOperationalFault(error=error, category="scanner_error")
    # Then
    assert isinstance(fault, BaseModel)
    assert fault.error is error
    match fault:
        case GraphOperationalFault(error=matched_error, category="scanner_error"):
            assert matched_error is error
        case _:
            pytest.fail("fault model did not match its field pattern")
    field = "category"
    with pytest.raises(ValidationError):
        setattr(fault, field, "routing_error")


@pytest.mark.parametrize("missing", ["current", "score", "goto"])
def test_scan_when_evaluated_state_is_incomplete_rejects_transition(monkeypatch, missing) -> None:
    # Given
    runtime = gate([node("entry", {"goto": "end"}), node("end")])
    histories = []

    def incomplete(node, findings, history):
        histories.append(history)
        visit = GraphNodeResult.model_construct(
            id=node.id, result="goto", score=0.4, route_index=0, goto=None if missing == "goto" else "end"
        )
        return (
            visit,
            None if missing == "current" else snapshot_node(0.4, findings),
            None if missing == "score" else 0.4,
        )

    monkeypatch.setattr(runtime, "_evaluate_node", incomplete)
    # When / Then
    with pytest.raises(GraphExecutionError) as caught:
        runtime.scan("sample")
    assert caught.value.node_id == "entry"
    assert caught.value.category == ("routing_error" if missing == "goto" else "missing_evidence")
    if missing != "goto":
        assert histories[0] == {}
    assert runtime.by_id["end"].scanners[0].calls == []


def test_threshold_when_score_exceeds_boundary_blocks_before_matching_goto(monkeypatch) -> None:
    # Given
    entry = node("entry", {"goto": "end"}, risk=0.8, threshold=0.5)
    end = node("end")
    runtime = gate([entry, end])

    def forbidden(*args):
        pytest.fail("routes must not be evaluated above threshold")

    monkeypatch.setattr(runtime, "_select_route", forbidden)
    # When
    verdict = runtime.scan("sample")
    # Then
    assert not verdict.is_safe
    assert verdict.score == 0.8
    assert len(verdict.nodes) == 1
    assert verdict.nodes[0].route_index is None
    assert verdict.nodes[0].fault is None
    assert end.scanners[0].calls == []


@pytest.mark.parametrize("boundary", [0.0, 0.4, 1.0])
def test_threshold_when_score_equals_boundary_still_routes(boundary: float) -> None:
    # Given
    runtime = gate([node("entry", {"goto": "end"}, risk=boundary, threshold=boundary), node("end")])
    # When
    verdict = runtime.scan("sample")
    # Then
    assert verdict.is_safe
    assert [visit.id for visit in verdict.nodes] == ["entry", "end"]
    assert [visit.route_index for visit in verdict.nodes] == [0, None]


def test_threshold_when_routes_absent_allows() -> None:
    # Given
    runtime = gate([node("entry", threshold=0.4)])
    # When
    verdict = runtime.scan("sample")
    # Then
    assert verdict.is_safe
    assert verdict.score == 0.4
    assert verdict.nodes[0].route_index is None


def test_threshold_when_routes_do_not_match_allows() -> None:
    # Given
    entry = node("entry", {"when": {"score": {"gt": 0.5}}, "goto": "end"}, threshold=0.4)
    end = node("end")
    runtime = gate([entry, end])
    # When
    verdict = runtime.scan("sample")
    # Then
    assert verdict.is_safe
    assert [visit.id for visit in verdict.nodes] == ["entry"]
    assert verdict.nodes[0].route_index is None
    assert end.scanners[0].calls == []


def test_threshold_when_multiple_routes_match_selects_first() -> None:
    # Given
    runtime = gate(
        [
            node("entry", {"when": {"score": {"ge": 0.4}}, "goto": "first"}, {"goto": "second"}),
            node("first"),
            node("second"),
        ]
    )
    # When
    verdict = runtime.scan("sample")
    # Then
    assert [visit.id for visit in verdict.nodes] == ["entry", "first"]
    assert verdict.nodes[0].route_index == 0


def test_threshold_when_later_node_blocks_keeps_local_score_and_stops() -> None:
    # Given
    entry = node("entry", {"goto": "review"}, risk=0.2)
    review = node("review", {"goto": "tail"}, risk=0.7, threshold=0.6)
    tail = node("tail")
    runtime = gate([entry, review, tail])
    # When
    verdict = runtime.scan("sample")
    # Then
    assert not verdict.is_safe
    assert verdict.score == 0.7
    assert [visit.score for visit in verdict.nodes] == [0.2, 0.7]
    assert [visit.route_index for visit in verdict.nodes] == [0, None]
    assert [finding.node for finding in verdict.findings] == ["entry", "review"]
    assert tail.scanners[0].calls == []
    assert all(raw() is None for scanner in (entry.scanners[0], review.scanners[0]) for raw in scanner.raw)


@pytest.mark.parametrize("text,branch", [("sample", "left"), ("clean", "right")])
def test_path_when_diamond_reconverges_visits_only_selected_branch(text, branch) -> None:
    # Given: declaration order deliberately differs from execution order.
    entry = node("entry", {"when": {"score": {"gt": 0}}, "goto": "left"}, {"goto": "right"})
    left = node("left", {"goto": "end"})
    right = node("right", {"goto": "end"})
    end = node(
        "end",
        {
            "when": {
                "all": [
                    {"node": "entry", "finding": {"scanner_id": "entry", "risk_score": {"ge": 0.4}}},
                    {"any": [{"node": "left", "visited": True}, {"node": "right", "visited": False}]},
                ]
            },
            "goto": "extra",
        },
        risk=0.2,
    )
    extra = node("extra", risk=0.3, threshold=0.1)
    runtime = gate([end, right, entry, left, extra])
    # When
    verdict = runtime.scan(text, content_type=ContentType.TEXT)
    # Then
    path = ["entry", branch, "end"] + (["extra"] if branch == "left" else [])
    assert [visit.id for visit in verdict.nodes] == path
    assert verdict.is_safe == (branch == "right")
    assert verdict.score == (0.3 if branch == "left" else 0.0)
    assert [f.node for f in verdict.findings] == path
    assert all(f.stage is None for f in verdict.findings)
    assert [visit.route_index for visit in verdict.nodes] == ([0, 0, 0, None] if branch == "left" else [1, 0, None])
    assert (right if branch == "left" else left).scanners[0].calls == []
    assert all(scanner.calls == [text] for scanner in (entry.scanners[0], end.scanners[0]))


def test_score_when_scanners_have_mixed_actions_uses_only_positive_weighted_block() -> None:
    # Given
    entry = node("entry")
    first = entry.scanners[0]
    first.severity = Severity.LOW
    warn, passed, zero = Leaf("warn", 1), Leaf("pass", 1), Leaf("zero")
    warn.action, passed.action = Action.WARN, Action.PASS
    object.__setattr__(entry, "scanners", [first, warn, passed, zero])
    runtime = gate([entry])
    # When
    verdict = runtime.scan("sample")
    # Then
    assert entry.score_aggregator.inputs == [[0.4 * Severity.LOW.weight]]
    assert verdict.score == 0.4 * Severity.LOW.weight
    assert len(verdict.findings) == 4
    assert all(scanner.calls == ["sample"] for scanner in runtime.scanners)


@pytest.mark.parametrize("action", [Action.WARN, Action.PASS])
def test_score_when_group_is_nonblocking_does_not_call_aggregator(action) -> None:
    # Given
    entry = node("entry", risk=1)
    entry.scanners[0].action = action
    runtime = gate([entry])
    # When
    verdict = runtime.scan("sample")
    # Then
    assert verdict.score == 0
    assert entry.score_aggregator.inputs == []


def test_history_when_scan_repeats_starts_at_entry_without_previous_visits() -> None:
    # Given
    runtime = gate(
        [
            node("entry", {"when": {"score": {"gt": 0}}, "goto": "left"}, {"goto": "end"}),
            node("left", {"goto": "end"}),
            node("end", {"when": {"node": "left", "score": {"ge": 0}}, "goto": "extra"}),
            node("extra", threshold=0),
        ]
    )
    runtime.scan("sample")
    # When
    verdict = runtime.scan("clean")
    # Then
    assert verdict.is_safe
    assert [v.id for v in verdict.nodes] == ["entry", "end"]


def test_routing_when_raw_risk_differs_from_local_score_selects_raw_finding() -> None:
    # Given
    entry = node(
        "entry",
        {
            "when": {
                "all": [
                    {"score": {"lt": 0.4}},
                    {"finding": {"risk_score": {"ge": 0.4}}},
                ]
            },
            "goto": "extra",
        },
    )
    entry.scanners[0].severity = Severity.LOW
    runtime = gate([entry, node("extra", threshold=0)])
    # When
    verdict = runtime.scan("sample")
    # Then
    assert not verdict.is_safe
    assert verdict.nodes[0].route_index == 0


def test_history_when_prior_report_finding_mutates_uses_frozen_scalar_snapshot(monkeypatch) -> None:
    # Given
    from cerbia.core.security_gate._graph import gate as _graph

    original = _graph.snapshot_node
    reports = []

    def capture(score, findings):
        reports.extend(findings)
        return original(score, findings)

    monkeypatch.setattr(_graph, "snapshot_node", capture)
    entry = node("entry", {"goto": "end"})
    end = node("end", {"when": {"node": "entry", "finding": {"risk_score": {"ge": 0.4}}}, "goto": "extra"})

    def mutate_report() -> None:
        reports[0].risk_score = 0

    end.scanners[0].before = mutate_report
    runtime = gate([entry, end, node("extra", threshold=0)])
    # When
    verdict = runtime.scan("sample")
    # Then
    assert not verdict.is_safe
    assert verdict.findings[0].risk_score == 0


def test_execution_when_group_has_detection_keeps_order_and_content_type(monkeypatch) -> None:
    # Given
    from cerbia.core.security_gate._graph import gate as _graph

    original = _graph.execute_scanner
    calls = []

    def capture(scanner, text, content_type):
        calls.append((scanner.scanner_id, text, content_type))
        return original(scanner, text, content_type)

    monkeypatch.setattr(_graph, "execute_scanner", capture)
    entry = node("entry", {"goto": "end"}, risk=1)
    object.__setattr__(entry, "scanners", (entry.scanners[0], Leaf("second", 1)))
    runtime = gate([node("end"), entry])
    # When
    runtime.scan("unchanged", content_type=ContentType.CODE)
    # Then
    assert calls == [(identifier, "unchanged", ContentType.CODE) for identifier in ("entry", "second", "end")]


@pytest.mark.parametrize(
    "field,value", [("scanner_id", ""), ("scanner_id", "  "), ("scanner_id", 4), ("action", "bad"), ("severity", "bad")]
)
def test_constructor_when_metadata_invalid_rejects_before_scanning(field, value) -> None:
    # Given
    entry = node("entry")
    setattr(entry.scanners[0], field, value)
    # When / Then
    with pytest.raises(CerbIAConfigError):
        gate([entry])
    assert entry.scanners[0].calls == []


def test_constructor_when_ids_repeat_rejects_before_scanning() -> None:
    # Given
    entry, end = node("entry", {"goto": "end"}), node("end")
    end.scanners[0].scanner_id = "entry"
    # When / Then
    with pytest.raises(CerbIAConfigError):
        gate([entry, end])
    assert entry.scanners[0].calls == end.scanners[0].calls == []


def test_constructor_when_nested_reference_has_wrong_owner_rejects() -> None:
    # Given
    entry = node("entry", {"goto": "end"})
    end = node(
        "end",
        {
            "when": {"any": [{"visited": True}, {"all": [{"node": "entry", "finding": {"scanner_id": "end"}}]}]},
            "goto": "extra",
        },
    )
    nodes = [entry, end, node("extra")]
    # When / Then
    with pytest.raises(CerbIAConfigError):
        gate(nodes)
    assert entry.scanners[0].calls == []


def test_constructor_when_built_collections_mutate_retains_independent_graph() -> None:
    # Given: mutate a built model before the constructor, then mutate it again afterwards.
    entry = node("entry", {"when": {"all": [{"score": {"ge": 0.4}}]}, "goto": "extra"})
    scanners, routes = list(entry.scanners), list(entry.routes)
    object.__setattr__(entry, "scanners", scanners)
    object.__setattr__(entry, "routes", routes)
    nodes = [entry, node("extra", threshold=0)]
    runtime = gate(nodes)
    # When
    condition = routes[0].when
    assert isinstance(condition, AllCondition)
    leaf = condition.all[0]
    assert isinstance(leaf, LeafCondition)
    assert leaf.score is not None
    object.__setattr__(leaf.score, "ge", 0.8)
    scanners.clear()
    routes.clear()
    nodes.clear()
    verdict = runtime.scan("sample")
    # Then
    assert not verdict.is_safe
    assert runtime.scanner_ids == {"entry": ("entry",), "extra": ("extra",)}
    assert runtime.nodes[0].scanners[0].action == Action.BLOCK
    assert runtime.nodes[0].scanners[0].severity == Severity.CRITICAL
    with pytest.raises(TypeError):
        runtime.by_id["entry"] = entry


@pytest.mark.parametrize("field", ["nodes", "by_id", "scanner_ids"])
def test_structure_when_public_attribute_reassigned_is_read_only(field) -> None:
    # Given
    runtime = gate([node("entry")])
    # When / Then
    with pytest.raises(AttributeError):
        setattr(runtime, field, ())


@pytest.mark.parametrize("routes", [[{"goto": "missing"}], [{"goto": "entry"}]])
def test_constructor_when_topology_invalid_rejects_before_calls(routes) -> None:
    # Given
    entry = node("entry", *routes)
    # When / Then
    with pytest.raises(CerbIAConfigError):
        gate([entry])
    assert entry.scanners[0].calls == []


@pytest.mark.parametrize("policy", ["fail", "block"])
@pytest.mark.parametrize(
    "category",
    [
        "scanner_error",
        "unsupported_content",
        "missing_evidence",
        "aggregator_error",
        "invalid_aggregate",
        "routing_error",
    ],
)
def test_fault_when_node_fails_stops_with_local_provenance(policy, category) -> None:
    # Given
    entry = node("entry", {"goto": "broken"}, risk=0.9)
    broken = node("broken", {"goto": "tail"}, risk=0.3)
    tail = node("tail")
    partial, failure, after = Leaf("partial", 0.2), broken.scanners[0], Leaf("after")
    object.__setattr__(broken, "scanners", (partial, failure, after))
    runtime = gate([entry, broken, tail], policy)
    original = ValueError("SECRET input traceback " * 100)
    cause = RuntimeError("original cause")
    original.__cause__ = cause
    match category:
        case "scanner_error":
            failure.error = original
        case "unsupported_content":
            failure.content_types = (ContentType.URL,)
        case "missing_evidence":
            object.__setattr__(runtime.by_id["broken"], "score_aggregator", None)
        case "aggregator_error":
            broken.score_aggregator.error = original
        case "invalid_aggregate":
            object.__setattr__(broken.score_aggregator, "value", True)
        case "routing_error":
            object.__setattr__(runtime.by_id["broken"].routes[0], "goto", "entry")
    # When / Then
    if policy == "fail":
        with pytest.raises(Exception) as caught:
            runtime.scan("sample", content_type=ContentType.TEXT)
        if category in ("scanner_error", "aggregator_error"):
            assert caught.value is original
        else:
            assert isinstance(caught.value, import_module("cerbia.core.security_gate").GraphExecutionError)
            assert caught.value.category == category
    else:
        verdict = runtime.scan("sample", content_type=ContentType.TEXT)
        terminal = verdict.nodes[-1]
        assert terminal.fault == category
        assert terminal.route_index is None
        assert terminal.score == (0.3 if category == "routing_error" else None)
        assert verdict.score == (0.3 if category == "routing_error" else 1.0)
        assert "partial" in [f.scanner_id for f in verdict.findings]
        assert len(verdict.rationale) < 160
        assert "SECRET" not in verdict.model_dump_json()
    assert tail.scanners[0].calls == []
    if category in ("scanner_error", "unsupported_content"):
        assert after.calls == []
    if category in ("scanner_error", "aggregator_error"):
        assert original.__cause__ is cause


@pytest.mark.parametrize("value", [True, "0.5", float("nan"), float("inf"), -0.1, 1.1, [], {}])
def test_aggregate_when_result_is_invalid_blocks_synthetically(value) -> None:
    # Given
    entry = node("entry")
    object.__setattr__(entry.score_aggregator, "value", value)
    runtime = gate([entry], "block")
    # When
    verdict = runtime.scan("sample")
    # Then
    assert verdict.nodes[0].fault == "invalid_aggregate"
    assert verdict.nodes[0].score is None
    assert verdict.score == 1.0


@pytest.mark.parametrize("mutation", ["missing", "repeat", "terminal", "no_routes"])
@pytest.mark.parametrize("policy", ["fail", "block"])
def test_routing_when_compiled_config_is_changed_rejects_transition(mutation, policy) -> None:
    # Given
    runtime = gate([node("entry", {"goto": "end"}), node("end")], policy)
    route = runtime.by_id["entry"].routes[0]
    match mutation:
        case "missing":
            object.__setattr__(route, "goto", "missing")
        case "repeat":
            object.__setattr__(route, "goto", "entry")
        case "terminal":
            object.__setattr__(route, "goto", None)
        case "no_routes":
            object.__setattr__(runtime.by_id["entry"], "routes", ())
    # When / Then
    if policy == "fail":
        with pytest.raises(import_module("cerbia.core.security_gate").GraphExecutionError):
            runtime.scan("sample")
    else:
        verdict = runtime.scan("sample")
        assert verdict.score == 0.4
        assert verdict.nodes[0].fault == "routing_error"
    assert runtime.by_id["end"].scanners[0].calls == []


@pytest.mark.parametrize("interruption", [KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("policy", ["fail", "block"])
def test_interruptions_retain_identity_and_allow_scan_reuse(interruption, policy) -> None:
    # Given
    entry = node("entry")
    runtime = gate([entry], policy)
    error = interruption()
    entry.score_aggregator.error = error
    # When
    for _ in range(3):
        with pytest.raises(interruption) as caught:
            runtime.scan("sample")
        assert caught.value is error
    # Then: the next entry starts independently after each propagated interruption.
    entry.score_aggregator.error = None
    assert runtime.scan("clean").is_safe


@pytest.mark.parametrize("policy", ["fail", "block"])
@pytest.mark.parametrize(
    "fault",
    [
        None,
        RuntimeError("scanner fault"),
        KeyboardInterrupt(),
        ExceptionGroup("group", [ValueError("member")]),
        BaseExceptionGroup("interrupt", [KeyboardInterrupt()]),
    ],
)
def test_scan_when_caller_handles_an_exception_preserves_its_traceback(policy, fault) -> None:
    # Given
    def unrelated():
        useful = "keep caller diagnostic"
        raise ValueError(useful)

    entry = node("entry", risk=0)
    entry.scanners[0].error = fault
    runtime = gate([entry], policy)
    try:
        unrelated()
    except ValueError as ambient:
        original_traceback = ambient.__traceback__
        assert original_traceback is not None
        assert original_traceback.tb_next is not None
        # When
        if fault is not None and (
            policy == "fail"
            or isinstance(fault, KeyboardInterrupt)
            or (isinstance(fault, BaseExceptionGroup) and not isinstance(fault, Exception))
        ):
            with pytest.raises(type(fault)) as caught:
                runtime.scan("safe")
            assert caught.value is fault
        else:
            assert runtime.scan("safe").is_safe == (fault is None)
        # Then
        assert ambient.__traceback__ is original_traceback


def test_cancellation_when_raised_allows_a_fresh_scan() -> None:
    # Given
    async def exercise() -> None:
        entry = node("entry")
        runtime = gate([entry], "block")
        cancellation = anyio.get_cancelled_exc_class()()
        entry.score_aggregator.error = cancellation
        # When
        with pytest.raises(type(cancellation)) as caught:
            runtime.scan("sample")
        # Then
        assert caught.value is cancellation
        entry.score_aggregator.error = None
        assert runtime.scan("clean").is_safe

    anyio.run(exercise)
