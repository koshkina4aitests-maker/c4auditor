from c4_auditor.c4_notation import validate_notation
from c4_auditor.models import DiagramElement, DiagramModel


def test_validate_notation_detects_missing_relations_warning():
    model = DiagramModel(
        schema_type="c2",
        elements=[DiagramElement("e1", "Orders", "system")],
        relations=[],
    )
    issues = validate_notation(model)
    assert any(issue.rule_id == "c4.relations" for issue in issues)


def test_validate_notation_rejects_unknown_schema_type():
    model = DiagramModel(schema_type="x1", elements=[], relations=[])
    issues = validate_notation(model)
    assert len(issues) == 1
    assert issues[0].severity == "error"

