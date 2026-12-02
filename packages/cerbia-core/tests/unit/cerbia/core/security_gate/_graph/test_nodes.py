import cerbia.core.security_gate as security_gate
import pytest
from cerbia.core.security_gate import BuiltGraphNode
from cerbia.core.security_gate import __all__ as security_gate_exports
from cerbia.core.security_gate._graph.nodes import BuiltGraphNode as PrivateBuiltGraphNode
from cerbia.core.security_gate._graph.nodes import ValidatedGraphNodes, validate_built_nodes
from pydantic import BaseModel, ValidationError

from ..graph_support import Aggregate, Leaf

pytestmark = pytest.mark.unit


def test_public_exports_when_imported_match_graph_node_implementations() -> None:
    # Given / When
    # Then
    assert "BuiltGraphNode" in security_gate_exports
    assert "validate_built_nodes" not in security_gate_exports
    assert BuiltGraphNode is PrivateBuiltGraphNode
    assert not hasattr(security_gate, "validate_built_nodes")


@pytest.mark.parametrize("threshold", [True, "0.5", None, -0.1, 1.1, float("inf"), float("nan")])
def test_threshold_when_direct_node_has_invalid_boundary_rejects(threshold) -> None:
    # Given
    scanner, aggregator = Leaf("entry"), Aggregate()
    # When / Then
    with pytest.raises(ValidationError):
        BuiltGraphNode(id="entry", scanners=(scanner,), score_aggregator=aggregator, threshold=threshold)


@pytest.mark.parametrize("threshold", [0, 0.5, 1])
def test_threshold_when_direct_node_has_valid_boundary_preserves_it(threshold: float) -> None:
    # Given
    scanner, aggregator = Leaf("entry"), Aggregate()
    # When
    node = BuiltGraphNode(id="entry", scanners=(scanner,), score_aggregator=aggregator, threshold=threshold)
    # Then
    assert node.threshold == threshold
    assert node.routes == ()


def test_node_when_constructed_preserves_plugin_identity_and_is_frozen() -> None:
    # Given
    scanner, aggregator = Leaf("entry"), Aggregate()
    # When
    node = BuiltGraphNode(id="entry", scanners=(scanner,), score_aggregator=aggregator, threshold=0.5)
    # Then
    assert isinstance(node, BaseModel)
    assert node.scanners[0] is scanner
    assert node.score_aggregator is aggregator
    with pytest.raises(ValidationError, match="frozen_instance"):
        node.id = "changed"


def test_structure_when_constructed_owns_read_only_mappings() -> None:
    # Given
    node = BuiltGraphNode(id="entry", scanners=(Leaf("entry"),), score_aggregator=Aggregate(), threshold=0.5)
    nodes, lookup, membership = [node], {"entry": node}, {"entry": ("entry",)}
    # When
    retained = ValidatedGraphNodes(nodes=nodes, by_id=lookup, scanner_ids=membership)
    nodes.clear()
    lookup.clear()
    membership.clear()
    # Then
    assert isinstance(retained, BaseModel)
    assert retained.nodes == (node,)
    assert retained.by_id["entry"] is node
    assert retained.scanner_ids == {"entry": ("entry",)}
    with pytest.raises(TypeError):
        retained.by_id["entry"] = node
    with pytest.raises(TypeError):
        retained.scanner_ids["entry"] = ()
    with pytest.raises(ValidationError, match="frozen_instance"):
        retained.nodes = ()


def test_validation_when_retaining_nodes_preserves_lookup_identity() -> None:
    # Given
    node = BuiltGraphNode(id="entry", scanners=(Leaf("entry"),), score_aggregator=Aggregate(), threshold=0.5)
    # When
    retained = validate_built_nodes("entry", [node])
    # Then
    assert retained.nodes[0] is retained.by_id["entry"] is node
