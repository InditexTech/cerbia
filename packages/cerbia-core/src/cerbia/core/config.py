from collections.abc import Mapping
from typing import Annotated, Final

from pydantic import BeforeValidator, Field, TypeAdapter

from .models.config import (
    CascadeGateConfig,
    CascadeStageConfig,
    ComponentConfig,
    GraphGateConfig,
    GraphNodeConfig,
    GraphRouteConfig,
    LoaderConfig,
    PreprocessorConfig,
    ScannerConfig,
    ScoreAggregatorConfig,
    SimpleGateConfig,
)
from .models.config import (
    _GateConfig as _GateConfig,
)
from .models.graph import (
    AllCondition,
    AnyCondition,
    FindingConditionFilter,
    GraphCondition,
    LeafCondition,
    ScoreComparison,
    iter_condition_node_references,
)
from .types import GateType
from .types import ScannerErrorPolicy as ScannerErrorPolicy
from .types import Threshold as Threshold

__all__ = [
    "ComponentConfig",
    "PreprocessorConfig",
    "ScannerConfig",
    "ScoreAggregatorConfig",
    "LoaderConfig",
    "GateType",
    "SimpleGateConfig",
    "CerbIAConfig",
    "CascadeGateConfig",
    "CascadeStageConfig",
    "GraphGateConfig",
    "GraphNodeConfig",
    "GraphRouteConfig",
    "ScoreComparison",
    "FindingConditionFilter",
    "LeafCondition",
    "AllCondition",
    "AnyCondition",
    "GraphCondition",
    "iter_condition_node_references",
    "CONFIG_ADAPTER",
    "parse_config",
]


def _default_simple_type[T](value: T) -> T | Mapping[object, object]:
    if isinstance(value, Mapping) and "type" not in value:
        return {**value, "type": GateType.SIMPLE}

    return value


type CerbIAConfig = Annotated[
    SimpleGateConfig | CascadeGateConfig | GraphGateConfig,
    Field(discriminator="type"),
    BeforeValidator(_default_simple_type),
]
CONFIG_ADAPTER: Final[TypeAdapter[CerbIAConfig]] = TypeAdapter(CerbIAConfig)


def parse_config(mapping: Mapping[str, object]) -> CerbIAConfig:
    """Parse a simple, cascade or graph configuration, defaulting an absent type to simple.

    Args:
        mapping (Mapping[str, object]): Configuration fields to validate without modifying the mapping.

    Returns:
        CerbIAConfig: Validated simple, cascade or graph configuration.

    Raises:
        ValidationError: If the discriminator, fields, score bands, or stage topology are invalid.
    """
    return CONFIG_ADAPTER.validate_python(mapping)
