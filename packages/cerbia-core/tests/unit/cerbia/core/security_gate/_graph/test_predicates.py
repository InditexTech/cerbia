from collections.abc import Mapping
from typing import Final, get_type_hints

import pytest
from cerbia.core.models.graph import AllCondition, AnyCondition, GraphCondition, LeafCondition
from cerbia.core.models.scans import Finding, MatchSpan
from cerbia.core.security_gate._graph import predicates
from cerbia.core.types import Action, Severity
from pydantic import BaseModel, JsonValue, TypeAdapter, ValidationError

ADAPTER: Final = TypeAdapter(GraphCondition)
pytestmark = pytest.mark.unit


@pytest.mark.parametrize("operator", ["gt", "ge", "lt", "le"])
@pytest.mark.parametrize("evidence", [None, predicates.NodeSnapshot(score=None, findings=())])
def test_absent_score_when_boundary_includes_zero(operator: str, evidence: predicates.NodeSnapshot | None) -> None:
    # Given: an unvisited ancestor and an inclusive zero boundary.
    condition = ADAPTER.validate_python({"node": "prior", "score": {operator: 0.0}})
    history = {} if evidence is None else {"prior": evidence}
    # When: evaluating without invented ancestor evidence.
    result = predicates.evaluate_condition(
        condition, "current", predicates.NodeSnapshot(score=0.2, findings=()), history
    )
    # Then: absence is a nonmatch, not a score of zero.
    assert result is False


@pytest.mark.parametrize("score", [0.4, 0.5, 0.6])
@pytest.mark.parametrize(
    "operator",
    [
        ("gt", (False, False, True)),
        ("ge", (False, True, True)),
        ("lt", (True, False, False)),
        ("le", (True, True, False)),
    ],
)
@pytest.mark.parametrize("selector", ["score", "finding"])
def test_comparison_when_below_equal_or_above(
    score: float, operator: tuple[str, tuple[bool, ...]], selector: str
) -> None:
    # Given
    name, outcomes = operator
    condition = ADAPTER.validate_python({selector: {name: 0.5} if selector == "score" else {"risk_score": {name: 0.5}}})
    current = predicates.NodeSnapshot(
        score=score, findings=(predicates.FindingSnapshot(scanner_id="x", risk_score=score),)
    )
    # When
    result = predicates.evaluate_condition(condition, "current", current, {})
    # Then
    assert result is outcomes[(0.4, 0.5, 0.6).index(score)]


@pytest.mark.parametrize("selector", ["score", "finding"])
@pytest.mark.parametrize("historical", [False, True])
@pytest.mark.parametrize("score", [0.2, 0.3, 0.5, 0.8, 0.9])
@pytest.mark.parametrize(
    "bounds, outcomes",
    [
        ({"gt": 0.3, "lt": 0.8}, (False, False, True, False, False)),
        ({"gt": 0.3, "le": 0.8}, (False, False, True, True, False)),
        ({"ge": 0.3, "lt": 0.8}, (False, True, True, False, False)),
        ({"ge": 0.3, "le": 0.8}, (False, True, True, True, False)),
        ({"ge": 0.5, "le": 0.5}, (False, False, True, False, False)),
    ],
)
def test_range_when_evaluated_requires_both_bounds(
    selector: str, historical: bool, score: float, bounds: dict[str, float], outcomes: tuple[bool, ...]
) -> None:
    # Given: the other score source is deliberately outside the range.
    raw = {selector: bounds if selector == "score" else {"risk_score": bounds}}
    condition = ADAPTER.validate_python({**raw, **({"node": "prior"} if historical else {})})
    evidence = predicates.NodeSnapshot(
        score=score if selector == "score" else 0.0,
        findings=(predicates.FindingSnapshot(scanner_id="x", risk_score=score if selector == "finding" else 0.0),),
    )
    current = predicates.NodeSnapshot(score=None, findings=()) if historical else evidence
    # When
    result = predicates.evaluate_condition(condition, "current", current, {"prior": evidence})
    # Then
    assert result is outcomes[(0.2, 0.3, 0.5, 0.8, 0.9).index(score)]


def test_range_when_score_is_absent_does_not_invent_zero() -> None:
    # Given
    condition = ADAPTER.validate_python({"score": {"ge": 0, "le": 1}})
    # When
    result = predicates.evaluate_condition(condition, "current", predicates.NodeSnapshot(score=None, findings=()), {})
    # Then
    assert result is False


def test_range_when_findings_straddle_bounds_does_not_combine_them() -> None:
    # Given
    condition = ADAPTER.validate_python({"finding": {"risk_score": {"ge": 0.3, "lt": 0.8}}})
    current = predicates.NodeSnapshot(
        score=0.5,
        findings=(
            predicates.FindingSnapshot(scanner_id="x", risk_score=0.2),
            predicates.FindingSnapshot(scanner_id="x", risk_score=0.9),
        ),
    )
    # When
    result = predicates.evaluate_condition(condition, "current", current, {})
    # Then
    assert result is False


@pytest.mark.parametrize("node, expected", [(None, True), ("current", True), ("prior", False), ("absent", False)])
def test_node_selection_when_current_is_not_in_history(node: str | None, expected: bool) -> None:
    # Given: history deliberately contains conflicting stale current evidence.
    raw = {"score": {"ge": 0.7}}
    condition = ADAPTER.validate_python(raw if node is None else {**raw, "node": node})
    current = predicates.NodeSnapshot(score=0.8, findings=())
    history = {
        "current": predicates.NodeSnapshot(score=0.0, findings=()),
        "prior": predicates.NodeSnapshot(score=0.2, findings=()),
    }
    # When
    result = predicates.evaluate_condition(condition, "current", current, history)
    # Then
    assert result is expected


@pytest.mark.parametrize("node", [None, "current", "prior", "absent"])
@pytest.mark.parametrize("visited", [True, False])
def test_visited_when_evidence_is_present_or_absent(node: str | None, visited: bool) -> None:
    # Given: a visited node can lack score and findings.
    raw = {"visited": visited}
    condition = ADAPTER.validate_python(raw if node is None else {**raw, "node": node})
    current = predicates.NodeSnapshot(score=None, findings=())
    # When
    result = predicates.evaluate_condition(condition, "current", current, {"prior": current})
    # Then
    assert result is ((node != "absent") == visited)


@pytest.mark.parametrize("score", [0.0, 0.7])
def test_raw_risk_when_local_score_is_weighted(score: float) -> None:
    # Given: raw scanner risk differs from the already-computed local score.
    condition = ADAPTER.validate_python({"finding": {"risk_score": {"ge": score}}})
    current = predicates.NodeSnapshot(
        score=0.2, findings=(predicates.FindingSnapshot(scanner_id="x", risk_score=score),)
    )
    # When
    result = predicates.evaluate_condition(condition, "current", current, {})
    # Then: zero-risk findings also remain observable through explicit filters.
    assert result is True


@pytest.mark.parametrize(
    "filters",
    [
        {"scanner_id": "x", "risk_score": {"ge": 0.7}},
        {"scanner_id": "X"},
        {"scanner_id": " x"},
        {"scanner_id": "x "},
    ],
)
def test_finding_nonmatch_when_filters_cannot_match_one_finding(filters: dict[str, JsonValue]) -> None:
    # Given: complementary findings cannot jointly satisfy one predicate.
    condition = ADAPTER.validate_python({"finding": filters})
    current = predicates.NodeSnapshot(
        score=0.8,
        findings=(
            predicates.FindingSnapshot(scanner_id="x", risk_score=0.1),
            predicates.FindingSnapshot(scanner_id="y", risk_score=0.9),
        ),
    )
    # When
    result = predicates.evaluate_condition(condition, "current", current, {})
    # Then
    assert result is False


@pytest.mark.parametrize("node", [None, "current", "prior"])
def test_finding_match_when_later_finding_satisfies_every_filter(node: str | None) -> None:
    # Given
    condition = ADAPTER.validate_python(
        {
            **({"node": node} if node is not None else {}),
            "finding": {
                "scanner_id": " x ",
                "risk_score": {"ge": 0.7},
            },
        }
    )
    prior = predicates.NodeSnapshot(
        score=0.2,
        findings=(
            predicates.FindingSnapshot(scanner_id="other", risk_score=0.0),
            predicates.FindingSnapshot(scanner_id=" x ", risk_score=0.7),
        ),
    )
    # When
    current = predicates.NodeSnapshot(score=0.0, findings=()) if node == "prior" else prior
    result = predicates.evaluate_condition(condition, "current", current, {"prior": prior})
    # Then
    assert result is True


@pytest.mark.parametrize("node", ["current", "absent"])
def test_finding_nonmatch_when_evidence_is_empty(node: str) -> None:
    # Given
    condition = ADAPTER.validate_python({"node": node, "finding": {"risk_score": {"le": 0.0}}})
    # When
    result = predicates.evaluate_condition(condition, "current", predicates.NodeSnapshot(score=0.0, findings=()), {})
    # Then
    assert result is False


def test_snapshot_when_original_finding_and_collection_mutate() -> None:
    # Given
    finding = Finding(
        scanner_id="x",
        scanner_name="private",
        action=Action.WARN,
        severity=Severity.LOW,
        risk_score=0.7,
        rationale="private",
        matches=[MatchSpan(start=0, end=1)],
    )
    originals = [finding]
    snapshot = predicates.snapshot_node(0.2, originals)
    finding.scanner_id, finding.action, finding.severity, finding.risk_score = (
        "changed",
        Action.BLOCK,
        Severity.HIGH,
        0.0,
    )
    finding.rationale = "changed"
    finding.matches.clear()
    originals.clear()
    condition = ADAPTER.validate_python({"finding": {"scanner_id": "x", "risk_score": {"ge": 0.7}}})
    # When
    result = predicates.evaluate_condition(condition, "current", snapshot, {})
    # Then
    assert result is True


def test_snapshot_when_inspecting_retained_fields() -> None:
    # Given
    snapshot = predicates.NodeSnapshot(
        score=0.2, findings=(predicates.FindingSnapshot(scanner_id="x", risk_score=0.0),)
    )
    # When
    retained = (list(type(snapshot).model_fields), list(type(snapshot.findings[0]).model_fields))
    # Then
    assert retained == (["score", "findings"], ["scanner_id", "risk_score"])
    assert isinstance(snapshot, BaseModel)
    assert isinstance(snapshot.findings[0], BaseModel)
    assert list(vars(snapshot)) == ["score", "findings"]
    assert list(vars(snapshot.findings[0])) == ["scanner_id", "risk_score"]


def test_snapshot_annotations_when_resolved() -> None:
    # Given: the predicates expose runtime-resolvable snapshot annotations.
    snapshot_hints = get_type_hints(predicates.snapshot_node)
    condition_hints = get_type_hints(predicates.evaluate_condition)
    node_hints = get_type_hints(predicates.NodeSnapshot)
    # When: inspecting the resolved public function and nested model hints.
    annotations = (
        snapshot_hints["return"],
        condition_hints["current"],
        condition_hints["history"],
        node_hints["findings"],
    )
    # Then: every snapshot annotation resolves to its non-private implementation type.
    assert annotations == (
        predicates.NodeSnapshot,
        predicates.NodeSnapshot,
        Mapping[str, predicates.NodeSnapshot],
        tuple[predicates.FindingSnapshot, ...],
    )


@pytest.mark.parametrize(
    "target",
    [predicates.NodeSnapshot(score=0.2, findings=()), predicates.FindingSnapshot(scanner_id="x", risk_score=0.7)],
)
def test_snapshot_when_attempting_frozen_mutation(
    target: predicates.NodeSnapshot | predicates.FindingSnapshot,
) -> None:
    # Given
    field = next(iter(type(target).model_fields))
    # When / Then
    with pytest.raises(ValidationError, match="frozen_instance"):
        setattr(target, field, None)


@pytest.mark.parametrize(
    "case",
    [
        (AllCondition, (True, False, True), ["0", "1"]),
        (AnyCondition, (False, True, False), ["0", "1"]),
        (AllCondition, (True, True, True), ["0", "1", "2"]),
        (AnyCondition, (False, False, False), ["0", "1", "2"]),
    ],
)
def test_combinator_when_children_short_circuit_in_order(
    case: tuple[type[AllCondition] | type[AnyCondition], tuple[bool, ...], list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Given: spy only on recursive evaluation, not on scanner or aggregator calls.
    combinator, values, expected_visits = case
    children = tuple(LeafCondition(node=str(i), visited=value) for i, value in enumerate(values))
    condition = combinator.model_validate({"all" if combinator is AllCondition else "any": children})
    original = predicates.evaluate_condition
    calls: list[str | None] = []

    def observed(
        condition: GraphCondition,
        current_node: str,
        current: predicates.NodeSnapshot,
        history: Mapping[str, predicates.NodeSnapshot],
    ) -> bool:
        assert isinstance(condition, LeafCondition)
        calls.append(condition.node)
        return original(condition, current_node, current, history)

    monkeypatch.setattr(predicates, "evaluate_condition", observed)
    current = predicates.NodeSnapshot(score=0.0, findings=())
    # When
    original(condition, "current", current, dict.fromkeys(["0", "1", "2"], current))
    # Then
    assert calls == expected_visits


def test_nested_conditions_when_histories_belong_to_different_entries() -> None:
    # Given
    condition = ADAPTER.validate_python(
        {
            "all": [
                {"score": {"le": 0.2}},
                {
                    "any": [
                        {"node": "prior", "finding": {"scanner_id": "x"}},
                        {"node": "prior", "visited": False},
                    ]
                },
            ]
        }
    )
    current = predicates.NodeSnapshot(score=0.2, findings=())
    first = {
        "prior": predicates.NodeSnapshot(
            score=0.8, findings=(predicates.FindingSnapshot(scanner_id="y", risk_score=0.8),)
        )
    }
    # When
    results = [predicates.evaluate_condition(condition, "current", current, history) for history in (first, {}, first)]
    # Then
    assert results == [False, True, False]
