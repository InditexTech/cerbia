from typing import Final, assert_never

from cerbia.core.config import CerbIAConfig
from cerbia.core.models.config import CascadeGateConfig, GraphGateConfig, GraphRouteConfig, SimpleGateConfig
from cerbia.core.models.graph import AllCondition, AnyCondition, GraphCondition, LeafCondition
from cerbia.core.runner import Runner
from cerbia.core.security_gate import CascadeGate, GraphGate, SimpleGate
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

_GATE_HEADER_STYLE: Final = "bold cyan"


def render_validation_summary(config: CerbIAConfig, runner: Runner, output_console: Console) -> None:
    """Render the established validation table and status panel.

    Args:
        config (CerbIAConfig): Validated configuration instance.
        runner (Runner): Runner instance initialized with the configuration.
        output_console (Console): Rich console for output.
    """
    gate_summary: Text | None = None
    match config:
        case CascadeGateConfig():
            if not isinstance(runner.gate, CascadeGate):
                raise TypeError("Cascade config constructed a non-cascade gate")

            gate = runner.gate
            table = _build_cascade_table(gate)
            gate_summary = Text(f"Gate: {gate.name} · cascade · on_scanner_error={gate.on_scanner_error}")
        case GraphGateConfig():
            if not isinstance(runner.gate, GraphGate):
                raise TypeError("Graph config constructed a non-graph gate")

            gate = runner.gate
            table = _build_graph_table(gate)
            gate_summary = Text(f"Gate: {gate.name} · graph · entry={gate.entry_node}")
        case SimpleGateConfig():
            if not isinstance(runner.gate, SimpleGate):
                raise TypeError("Simple config constructed a non-simple gate")
            table = _build_simple_table(runner.gate)
        case unreachable:
            assert_never(unreachable)

    loader_status = "[green]yes[/green]" if config.loaders else "[yellow]no[/yellow]"
    if gate_summary is not None:
        output_console.print(gate_summary)

    output_console.print(
        Panel(
            table,
            title="[bold green]✓ Config valid[/bold green]",
            subtitle=f"1 gate(s) · loaders={loader_status}",
            border_style="green",
            padding=(0, 1),
        )
    )


def _build_simple_table(gate: SimpleGate) -> Table:
    table = Table(show_header=True, expand=True, border_style="green")
    table.add_column("Gate", style=_GATE_HEADER_STYLE, no_wrap=True)
    table.add_column("Scanners", ratio=3)
    table.add_column("#", justify="right", style="dim")
    scanner_names = [type(scanner).__name__ for scanner in gate.scanners]
    table.add_row(gate.name, ", ".join(scanner_names), str(len(scanner_names)))
    return table


def _build_cascade_table(gate: CascadeGate) -> Table:
    table = Table(show_header=True, expand=True, border_style="green", show_lines=True)
    table.add_column("Stage", style=_GATE_HEADER_STYLE)
    table.add_column("Scanners")
    table.add_column("Rules", ratio=3)

    for stage in gate.stages:
        settings = stage.config
        rules = f"aggregator={type(stage.score_aggregator).__name__}\nblock: score > threshold={settings.threshold}\n"
        if stage is gate.stages[-1]:
            rules += "final: allow any score not blocked"
        else:
            if settings.defer_above is not None:
                rules += f"defer: score > defer_above={settings.defer_above}\n"
            rules += "allow otherwise"

        table.add_row(
            Text(settings.id),
            Text(", ".join(type(scanner).__name__ for scanner in stage.scanners)),
            Text(rules),
        )
    return table


def _build_graph_table(gate: GraphGate) -> Table:
    table = Table(show_header=True, expand=True, border_style="green", show_lines=True)
    table.add_column("Node", style=_GATE_HEADER_STYLE)
    table.add_column("Threshold", justify="right")
    table.add_column("Scanners")
    table.add_column("Routes", ratio=3)
    for node in gate.nodes:
        scanner_names = [type(scanner).__name__ for scanner in node.scanners]
        routes = Text("\n").join(_format_graph_route(index, route) for index, route in enumerate(node.routes))
        if not node.routes:
            routes = Text("—")
        table.add_row(Text(node.id), f"{node.threshold:g}", Text(", ".join(scanner_names)), routes)
    return table


def _format_graph_route(index: int, route: GraphRouteConfig) -> Text:
    result = Text(f"{index}: ")
    condition = "otherwise" if route.when is None else _format_graph_condition(route.when)
    result.append(condition)
    return result.append(f" → goto {route.goto}")


def _format_graph_condition(condition: GraphCondition) -> str:
    match condition:
        case LeafCondition(node=node, score=score, finding=finding, visited=visited):
            selected = f"{node}." if node is not None else ""
            if score is not None:
                return " and ".join(
                    f"{selected}score {operator} {boundary}"
                    for operator, boundary in score.model_dump(exclude_none=True).items()
                )

            if finding is not None:
                filters = ", ".join(f"{key}={value}" for key, value in finding.model_dump(exclude_none=True).items())
                return f"{selected}finding({filters})"

            return f"{selected}visited={visited}"

        case AllCondition(all=children):
            return "all(" + "; ".join(_format_graph_condition(child) for child in children) + ")"

        case AnyCondition(any=children):
            return "any(" + "; ".join(_format_graph_condition(child) for child in children) + ")"

        case unreachable:
            assert_never(unreachable)
