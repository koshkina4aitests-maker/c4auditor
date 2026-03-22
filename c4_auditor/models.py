from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class DiagramElement:
    element_id: str
    name: str
    element_type: str
    bbox: tuple[int, int, int, int] | None = None
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiagramRelation:
    source_id: str
    target_id: str
    label: str = ""
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiagramModel:
    schema_type: str
    elements: list[DiagramElement] = field(default_factory=list)
    relations: list[DiagramRelation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_type": self.schema_type,
            "elements": [item.to_dict() for item in self.elements],
            "relations": [item.to_dict() for item in self.relations],
        }


@dataclass
class AnalysisIssue:
    rule_id: str
    severity: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

