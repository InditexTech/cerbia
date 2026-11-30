from typing import Annotated, assert_never

from pydantic import (
    AfterValidator,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
)
from pydantic_core import PydanticCustomError

from ._base import APIModel, Number
from ._diagnostics import TransportError


def expand_selector(selector: int | str) -> frozenset[int]:
    """Expand a status code selector into a set of matching HTTP status codes.

    Args:
        selector (int | str): An integer status code or a string pattern like "4xx" or "all".

    Returns:
        frozenset[int]: A set of matching HTTP status codes.

    Raises:
        ValueError: If the selector is invalid.
    """
    match selector:
        case int():
            return frozenset({selector})

        case str():
            pattern = "xxx" if selector == "all" else selector
            return frozenset(
                status
                for status in range(400, 600)
                if all(
                    character == "x" or character == digit
                    for character, digit in zip(pattern, str(status), strict=True)
                )
            )

        case unreachable:
            assert_never(unreachable)


def _validate_selector(selector: int | str) -> int | str:
    match selector:
        case str():
            pattern = "xxx" if selector == "all" else selector
            if (
                len(pattern) != 3
                or any(character not in "0123456789x" for character in pattern)
                or pattern[0] not in "45x"
            ):
                raise PydanticCustomError("status_selector", "Invalid error status selector")
            return selector

        case int():
            return selector

        case unreachable:
            assert_never(unreachable)


StatusSelector = Annotated[Annotated[StrictInt, Field(ge=400, le=599)] | StrictStr, AfterValidator(_validate_selector)]


class RetryConfig(APIModel, revalidate_instances="always"):
    """Define opt-in retry selection and cooperative timing without mutable sequences.

    Attributes:
        max_retries (int): Maximum number of retry attempts.
        status_codes (tuple[StatusSelector, ...]): HTTP status codes that trigger a retry.
        transport_errors (tuple[TransportError, ...]): Transport errors that trigger a retry.
        initial_delay (Number): Initial delay before the first retry.
        max_delay (Number): Maximum delay between retries.
        backoff_multiplier (Number): Multiplier for exponential backoff.
        jitter (bool): Whether to apply jitter to the delay.
        respect_retry_after (bool): Whether to respect the Retry-After header.
        max_elapsed_time (Number): Maximum total elapsed time for all retries.
    """

    max_retries: Annotated[StrictInt, Field(ge=0)] = 0
    status_codes: tuple[StatusSelector, ...] = (408, 429, 500, 502, 503, 504, 522, 524)
    transport_errors: tuple[TransportError, ...] = (
        "connect_error",
        "connect_timeout",
    )
    initial_delay: Annotated[Number, Field(ge=0)] = 0.5
    max_delay: Annotated[Number, Field(ge=0)] = 10.0
    backoff_multiplier: Annotated[Number, Field(ge=1)] = 2.0
    jitter: StrictBool = True
    respect_retry_after: StrictBool = True
    max_elapsed_time: Annotated[Number, Field(gt=0)] = 60.0
