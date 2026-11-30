import pytest
from cerbia.core.apis import RetryConfig
from cerbia.core.apis._retry import expand_selector
from pydantic import ValidationError


@pytest.mark.parametrize(
    ("selector", "expected"),
    [
        ("4x0", frozenset(range(400, 500, 10))),
        ("x01", frozenset({401, 501})),
        ("40x", frozenset(range(400, 410))),
        ("all", frozenset(range(400, 600))),
        ("xxx", frozenset(range(400, 600))),
        ("400", frozenset({400})),
        (400, frozenset({400})),
        (599, frozenset({599})),
    ],
)
def test_expansion_when_selector_is_valid(selector, expected) -> None:
    # Given / When
    statuses = expand_selector(selector)
    # Then
    assert statuses == expected


@pytest.mark.parametrize("selectors", [["4x0"], ["x01"], ["40x"], ["all"], ["xxx"], [400, "400", "40x"], [], {400}])
def test_sequences_when_valid_selectors_are_normalized(selectors) -> None:
    # Given / When
    config = RetryConfig.model_validate({"status_codes": selectors})
    # Then
    assert config.status_codes == tuple(selectors)


def test_defaults_when_retry_is_not_configured() -> None:
    # Given / When
    config = RetryConfig()
    # Then
    assert config.model_dump() == {
        "max_retries": 0,
        "status_codes": (408, 429, 500, 502, 503, 504, 522, 524),
        "transport_errors": ("connect_error", "connect_timeout"),
        "initial_delay": 0.5,
        "max_delay": 10.0,
        "backoff_multiplier": 2.0,
        "jitter": True,
        "respect_retry_after": True,
        "max_elapsed_time": 60.0,
    }


def test_defaults_remain_immutable_when_an_explicit_empty_policy_is_created() -> None:
    # Given
    original = RetryConfig()
    # When
    empty = RetryConfig(status_codes=())
    mapped = RetryConfig.model_validate({"status_codes": []})
    # Then
    assert empty.status_codes == mapped.status_codes == ()
    assert original.status_codes == RetryConfig().status_codes == (408, 429, 500, 502, 503, 504, 522, 524)
    assert isinstance(original.status_codes, tuple)
    with pytest.raises(ValidationError):
        original.status_codes = ()


@pytest.mark.parametrize(
    "selector", [True, 400.0, 399, 600, "200", "2xx", "6xx", "4XX", "4.*", "40", "4000", " 400", "４xx", "no"]
)
def test_rejects_selector_when_not_a_strict_error_status(selector) -> None:
    # Given / When / Then
    with pytest.raises(ValidationError):
        RetryConfig.model_validate({"status_codes": [selector]})


@pytest.mark.parametrize("field", ["initial_delay", "max_delay", "backoff_multiplier", "max_elapsed_time"])
@pytest.mark.parametrize("value", [True, "2", -1, float("inf"), float("-inf"), float("nan")])
def test_rejects_timing_when_not_a_finite_valid_number(field, value) -> None:
    # Given / When / Then
    with pytest.raises(ValidationError):
        RetryConfig.model_validate({field: value})


@pytest.mark.parametrize(
    "data",
    [
        {"max_retries": True},
        {"max_retries": 1.0},
        {"max_retries": "1"},
        {"max_retries": -1},
        {"jitter": 1},
        {"respect_retry_after": "true"},
        {"backoff_multiplier": 0.5},
        {"max_elapsed_time": 0},
        {"transport_errors": ["ssl_error"]},
        {"transport_errors": [True]},
        {"status_codes": "all"},
        {"transport_errors": "connect_error"},
        {"multiplier": 2},
        {"payload": "canary"},
    ],
)
def test_rejects_config_when_fields_or_sequences_are_invalid(data) -> None:
    # Given / When / Then
    with pytest.raises(ValidationError):
        RetryConfig.model_validate(data)


def test_freezes_config_when_source_sequences_are_mutated() -> None:
    # Given
    statuses = ["40x"]
    transports = ["read_timeout"]
    config = RetryConfig.model_validate(
        {
            "max_retries": 2,
            "status_codes": statuses,
            "transport_errors": transports,
            "initial_delay": 0,
            "max_delay": 0,
            "backoff_multiplier": 1,
        }
    )
    # When
    statuses.append("5xx")
    transports.clear()
    # Then
    assert config.status_codes == ("40x",)
    assert config.transport_errors == ("read_timeout",)
    with pytest.raises(ValidationError):
        config.max_retries = 1


@pytest.mark.parametrize("selectors", [("5xx",), ["5xx"]])
def test_normalizes_sequences_when_revalidating_copied_model(selectors) -> None:
    # Given
    original = RetryConfig.model_validate({"status_codes": ["40x"]})
    transports = ["read_timeout"]
    copied = original.model_copy(update={"status_codes": selectors, "transport_errors": transports})
    # When
    validated = RetryConfig.model_validate(copied)
    # Then
    assert validated.status_codes == ("5xx",)
    assert validated.transport_errors == ("read_timeout",)
    transports.clear()
    if isinstance(selectors, list):
        selectors.append("4xx")
    assert validated.status_codes == ("5xx",)
    assert validated.transport_errors == ("read_timeout",)
    assert original.status_codes == ("40x",)


@pytest.mark.parametrize(
    "updates",
    [
        {"status_codes": ["2xx"]},
        {"status_codes": [True]},
        {"transport_errors": ["ssl_error"]},
        {"max_retries": True},
        {"initial_delay": "2"},
    ],
)
def test_rejects_invalid_updates_when_revalidating_copied_model(updates) -> None:
    # Given
    copied = RetryConfig().model_copy(update=updates)
    # When / Then
    with pytest.raises(ValidationError):
        RetryConfig.model_validate(copied)
