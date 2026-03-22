from __future__ import annotations

from dataclasses import dataclass

from c4_auditor.c4_notation import validate_notation
from c4_auditor.image_parser import DiagramImageParser
from c4_auditor.models import AnalysisIssue, DiagramModel
from c4_auditor.rules import RuleConfig, run_rules


@dataclass
class AnalysisResult:
    model: DiagramModel
    issues: list[AnalysisIssue]

    def to_dict(self) -> dict:
        return {
            "model": self.model.to_dict(),
            "issues": [item.to_dict() for item in self.issues],
        }


def analyze_diagram_image(
    image_bytes: bytes,
    schema_type: str,
    rule_configs: list[RuleConfig],
) -> AnalysisResult:
    parser = DiagramImageParser(schema_type=schema_type)
    parse_result = parser.parse(image_bytes)
    notation_issues = validate_notation(parse_result.model)
    rules_issues = run_rules(parse_result.model, rule_configs)
    issues = [*parse_result.issues, *notation_issues, *rules_issues]
    return AnalysisResult(model=parse_result.model, issues=issues)

