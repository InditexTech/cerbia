from typing import Literal

from pydantic import BaseModel, ConfigDict

from ...exceptions import CerbIAError

type GraphFaultCategory = Literal[
    "scanner_error", "unsupported_content", "missing_evidence", "aggregator_error", "invalid_aggregate", "routing_error"
]


class GraphExecutionError(CerbIAError):
    """A structured graph fault without scanner payload or exception text.

    Attributes:
        node_id (str): The ID of the graph node where the fault occurred.
        category (GraphFaultCategory): The fault category, indicating the type of graph execution issue.
        scanner_id (str | None): The ID of the scanner involved, if applicable.

    Args:
        node_id (str): The ID of the graph node where the fault occurred.
        category (GraphFaultCategory): The fault category, indicating the type of graph execution issue.
        scanner_id (str | None): The ID of the scanner involved, if applicable.
    """

    def __init__(self, node_id: str, category: GraphFaultCategory, scanner_id: str | None = None) -> None:
        self.node_id = node_id
        self.category = category
        self.scanner_id = scanner_id
        super().__init__(f"Graph execution fault: {category}")


class GraphOperationalFault(BaseModel):
    """An original or graph-owned exception with its sanitized fault category.

    Attributes:
        error (Exception): The original exception instance.
        category (GraphFaultCategory): The sanitized fault category.
    """

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    error: Exception
    category: GraphFaultCategory
