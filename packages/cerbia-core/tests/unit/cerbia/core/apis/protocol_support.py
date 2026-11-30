import logging
from collections.abc import Callable
from typing import Literal, assert_never

import httpx2
import pytest
from cerbia.core.apis import APIConfigError, APIError
from cerbia.core.apis.decisions import DecisionsClient, PredicateQuestion
from cerbia.core.apis.systemone import NoulQuestion, SystemOneClient
from pydantic import JsonValue

type Protocol = Literal["decisions", "systemone"]
type Client = DecisionsClient | SystemOneClient
type MockHTTP = Callable[[Callable[[httpx2.Request], httpx2.Response]], None]
CANARY = "PRIVATE-CANARY"


def credential() -> str:
    return CANARY


def broken_credential() -> str:
    raise RuntimeError(CANARY)


def invalid_credential() -> str:
    return CANARY + "\n"


def payload(protocol: Protocol) -> dict[str, JsonValue]:
    usage: dict[str, JsonValue] = {"input_tokens": 1, "output_tokens": 0}
    if protocol == "decisions":
        usage.update(
            total_tokens=1,
            input_tokens_details={"cached_tokens": 0, "cache_write_tokens": 0},
            output_tokens_details={"reasoning_tokens": 0},
        )
    return {
        "model": CANARY,
        "usage": usage,
        "answers": [{"type": "predicate", "name": "q", "probability": 0.8}]
        if protocol == "decisions"
        else {"q": {"type": "noul", "noul": 0.8}},
    }


def ask(client: Client, text: str = CANARY) -> None:
    match client:
        case DecisionsClient():
            client.ask(text, [PredicateQuestion(name="q", instructions=CANARY)])
        case SystemOneClient():
            client.ask(text, {"q": NoulQuestion(instructions=CANARY)})
        case unreachable:
            assert_never(unreachable)


def client_type(protocol: Protocol) -> type[DecisionsClient] | type[SystemOneClient]:
    return DecisionsClient if protocol == "decisions" else SystemOneClient


def assert_terminal(caplog: pytest.LogCaptureFixture, error: APIError | APIConfigError) -> None:
    diagnostic = error.diagnostic
    assert diagnostic is not None
    terminal = [record for record in caplog.records if record.levelno == logging.ERROR]
    assert len(terminal) == 1
    record = terminal[0]
    for key, value in diagnostic.model_dump(exclude_none=True).items():
        assert record.__dict__[key] == value
        assert f"{key}={value}" in record.getMessage()
    assert CANARY not in caplog.text
    assert CANARY not in repr(record.__dict__)
    assert record.exc_info is None and record.stack_info is None
    assert error.__cause__ is None and error.__suppress_context__
