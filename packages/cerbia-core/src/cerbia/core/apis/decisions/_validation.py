from collections.abc import Iterable, Mapping, Sequence
from math import isclose

from .._base import unique
from .._diagnostics import ValidationReason
from ..exceptions import ResponseValidationError
from ._questions import (
    ChoiceQuestion,
    ChoiceValue,
    DecisionQuestion,
    PredicateQuestion,
    ScoreQuestion,
)
from ._responses import (
    ChoiceAnswer,
    DecisionsResponse,
    PredicateAnswer,
    RefusalAnswer,
    ScoreAnswer,
)


def distribution(values: Iterable[float]) -> None:
    """Require a complete normalized distribution, allowing rounding to 1e-4.

    Args:
        values (Iterable[float]): Probability masses to sum.

    Raises:
        ValueError: If the sum differs from one by more than 1e-4.
    """
    if not isclose(sum(values), 1.0, rel_tol=0, abs_tol=1e-4):
        raise ResponseValidationError(reason="Invalid probability distribution")


def validate_choice[T: ChoiceValue](probabilities: Mapping[T, float], choice: T) -> None:
    """Require normalized probabilities and a maximal selected choice.

    Args:
        probabilities (Mapping[T, float]): Probability mass for each choice value.
        choice (T): Selected string or boolean choice value.

    Raises:
        ValueError: If probabilities are not normalized, the choice is absent, or its probability is not maximal.
    """
    distribution(probabilities.values())

    if choice not in probabilities or probabilities[choice] < max(probabilities.values()):
        raise ResponseValidationError(reason="Inconsistent choice")


def validate_score(probabilities: Mapping[int, float], score: float) -> None:
    """Require a score consistent with the distribution's expected value.

    Args:
        probabilities (Mapping[int, float]): Probability mass for each zero-based rubric level.
        score (float): Reported expected score.

    Raises:
        ValueError: If probabilities are not normalized, the score is out of bounds, or it differs from the
            expected value by more than 1e-4.
    """
    distribution(probabilities.values())

    expected = sum(level * probability for level, probability in probabilities.items())

    if not 0 <= score <= len(probabilities) - 1 or not isclose(score, expected, rel_tol=0, abs_tol=1e-4):
        raise ResponseValidationError(reason="Inconsistent score")


def validate_decisions(questions: Sequence[DecisionQuestion], response: DecisionsResponse) -> None:
    """Require every requested ID, answer type and domain exactly once.

    Args:
        questions (Sequence[DecisionQuestion]): Requested questions defining the expected names, types, and domains.
        response (DecisionsResponse): Parsed wire response to correlate with the questions.

    Raises:
        ValueError: If answer names are duplicated or do not match, answer types or domains differ, distributions
            or selected values are inconsistent, rubric labels differ, or an assessment is refused.
    """
    if any(isinstance(answer, RefusalAnswer) for answer in response.answers):
        raise ResponseValidationError("assessment_refused", reason="Assessment refused")

    _unique_response((answer.name for answer in response.answers if answer.name is not None), "Duplicate answer IDs")
    answers = {answer.name: answer for answer in response.answers}

    if set(answers) != {question.name for question in questions}:
        raise ResponseValidationError(reason="Answer IDs do not match")

    for question in questions:
        answer = answers[question.name]
        match question, answer:
            case PredicateQuestion(), PredicateAnswer():
                continue

            case ChoiceQuestion(), ChoiceAnswer():
                _unique_response((entry.value for entry in answer.probabilities), "Duplicate choice values")
                probabilities = {entry.value: entry.probability for entry in answer.probabilities}

                if probabilities.keys() != {option.value for option in question.choices}:
                    raise ResponseValidationError(reason="Choice domain mismatch")

                validate_choice(probabilities, answer.choice)

            case ScoreQuestion(), ScoreAnswer():
                _validate_score_answer(question, answer)

            case _, RefusalAnswer():
                raise ResponseValidationError("assessment_refused", reason="Assessment refused")

            case _:
                raise ResponseValidationError(reason="Answer type mismatch")


def _validate_score_answer(question: ScoreQuestion, answer: ScoreAnswer) -> None:
    _unique_response((entry.value for entry in answer.probabilities), "Duplicate score values")
    scores = {entry.value: entry.probability for entry in answer.probabilities}

    if scores.keys() != set(range(len(question.levels))):
        raise ResponseValidationError(reason="Score domain mismatch")

    for entry in answer.probabilities:
        if entry.label != question.levels[entry.value].label:
            raise ResponseValidationError(reason="Score rubric mismatch")

    validate_score(scores, answer.score)


def _unique_response(values: Iterable[str | bool | int], reason: ValidationReason) -> None:
    try:
        unique(values)
    except ValueError:
        raise ResponseValidationError(reason=reason) from None
