from typing import assert_never

from pydantic_core import PydanticCustomError

from ..config import CerbIAConfig
from ..exceptions import CerbIAConfigError
from ..models.config import CascadeGateConfig, GraphGateConfig, SimpleGateConfig
from ..models.graph import validate_graph_topology
from ..registries.url import UrlRegistry
from ..security_gate import BuiltGraphNode, BuiltStage, CascadeGate, GraphGate, SimpleGate
from ..types import Action
from .scanner import ScannerFactory
from .score_aggregator import ScoreAggregatorFactory

__all__ = ["GateFactory"]


class GateFactory:
    """Construct gates and validated leaf stages without executing scanners."""

    @staticmethod
    def build(config: CerbIAConfig) -> SimpleGate | CascadeGate | GraphGate:
        """Construct the configured gate and initialize its components.

        Args:
            config (CerbIAConfig): Validated root configuration.

        Returns:
            SimpleGate | CascadeGate | GraphGate: Constructed gate satisfying the SecurityGate protocol.

        Raises:
            CerbIAConfigError: If a simple gate has no scanners, cascade scanners violate ID or action requirements,
                a cascade stage has no BLOCK scanner, or graph metadata/references are invalid.
            FactoryError: If a component cannot be imported or fails its required protocol check.
        """
        match config:
            case SimpleGateConfig():
                return GateFactory.build_simple(config)
            case CascadeGateConfig():
                return CascadeGate(
                    config.name,
                    GateFactory.build_stages(config),
                    config.on_scanner_error,
                )
            case GraphGateConfig():
                return GraphGate(
                    config.name,
                    config.entry_node,
                    GateFactory.build_nodes(config),
                    config.on_scanner_error,
                )
            case unreachable:
                assert_never(unreachable)

    @staticmethod
    def build_simple(config: CerbIAConfig) -> SimpleGate:
        """Build a simple gate with its configured scanners and aggregator.

        Args:
            config (CerbIAConfig): Root configuration, which must be a SimpleGateConfig.

        Returns:
            SimpleGate: Constructed simple gate with a shared URL registry.

        Raises:
            CerbIAConfigError: If config is a cascade configuration or no scanners are configured.
            FactoryError: If a component cannot be imported or fails its required protocol check.
        """
        match config:
            case SimpleGateConfig():
                settings = config
            case CascadeGateConfig() | GraphGateConfig():
                raise CerbIAConfigError("build_simple requires a simple gate configuration")
            case unreachable:
                assert_never(unreachable)

        if not settings.scanners:
            raise CerbIAConfigError("No scanners configured: set at least one scanner")

        registry = UrlRegistry()
        scanners = [ScannerFactory.build(scanner, url_registry=registry) for scanner in settings.scanners]
        aggregator = ScoreAggregatorFactory.build(settings.score_aggregator)

        return SimpleGate(
            name=config.name,
            scanners=scanners,
            score_aggregator=aggregator,
            fail_fast=settings.fail_fast,
            threshold=settings.threshold,
            on_scanner_error=settings.on_scanner_error,
        )

    @staticmethod
    def build_stages(config: CascadeGateConfig) -> tuple[BuiltStage, ...]:
        """Build cascade stages with a shared URL registry and validate scanner metadata.

        Args:
            config (CascadeGateConfig): Validated cascade configuration.

        Returns:
            tuple[BuiltStage, ...]: Constructed stages in configuration order.

        Raises:
            CerbIAConfigError: If a scanner ID is blank, invalid, or repeated, an action is invalid, or a stage has
                no BLOCK scanner.
            FactoryError: If a component cannot be imported or fails its required protocol check.
        """
        registry = UrlRegistry()
        seen: dict[str, str] = {}
        stages: list[BuiltStage] = []

        for stage in config.stages:
            scanners = tuple(ScannerFactory.build(scanner, url_registry=registry) for scanner in stage.scanners)

            for scanner in scanners:
                scanner_id = scanner.scanner_id
                if not isinstance(scanner_id, str) or not scanner_id.strip():
                    raise CerbIAConfigError(f"Stage {stage.id!r} has an invalid scanner ID")

                if scanner_id in seen:
                    raise CerbIAConfigError(
                        f"Stage {stage.id!r} repeats scanner ID {scanner_id!r} from stage {seen[scanner_id]!r}"
                    )
                seen[scanner_id] = stage.id

                if scanner.action not in (Action.BLOCK, Action.WARN, Action.PASS):
                    raise CerbIAConfigError(f"Stage {stage.id!r} scanner {scanner_id!r} has an invalid action")

            if not any(scanner.action == Action.BLOCK for scanner in scanners):
                raise CerbIAConfigError(f"Stage {stage.id!r} requires at least one own block-action scanner")

            aggregator = ScoreAggregatorFactory.build(stage.score_aggregator)
            stages.append(BuiltStage(config=stage, scanners=scanners, score_aggregator=aggregator))

        return tuple(stages)

    @staticmethod
    def build_nodes(config: GraphGateConfig) -> tuple[BuiltGraphNode, ...]:
        """Build graph nodes after configured-topology validation, without executing scanners.

        Args:
            config: The graph gate configuration containing entry node and graph nodes.

        Returns:
            tuple[BuiltGraphNode, ...]: Constructed graph nodes in configuration order.
        """
        try:
            validate_graph_topology(config.entry_node, config.nodes)
        except PydanticCustomError as exc:
            raise CerbIAConfigError(str(exc)) from exc

        registry = UrlRegistry()
        nodes = tuple(
            BuiltGraphNode(
                id=node.id,
                scanners=tuple(ScannerFactory.build(scanner, url_registry=registry) for scanner in node.scanners),
                score_aggregator=ScoreAggregatorFactory.build(node.score_aggregator),
                threshold=node.threshold,
                routes=node.routes,
            )
            for node in config.nodes
        )

        return nodes
