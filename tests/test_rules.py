from c4_auditor.models import DiagramElement, DiagramModel, DiagramRelation
from c4_auditor.rules import (
    RULE_INTEGRATION_ELEMENTS,
    RULE_SECURITY_INTEGRATIONS,
    RuleConfig,
    run_rules,
)


def test_integrations_via_elements_rule_detects_direct_link():
    model = DiagramModel(
        schema_type="c2",
        elements=[
            DiagramElement("e1", "Order System", "system"),
            DiagramElement("e2", "Billing System", "system"),
        ],
        relations=[DiagramRelation("e1", "e2")],
    )
    issues = run_rules(
        model,
        [RuleConfig(rule_id=RULE_INTEGRATION_ELEMENTS, enabled=True, params={})],
    )
    assert len(issues) == 1
    assert issues[0].rule_id == RULE_INTEGRATION_ELEMENTS


def test_security_rule_detects_missing_connections():
    model = DiagramModel(
        schema_type="c2",
        elements=[
            DiagramElement("e1", "Order System", "system"),
            DiagramElement("e2", "IAM", "security_system"),
        ],
        relations=[],
    )
    issues = run_rules(
        model,
        [
            RuleConfig(
                rule_id=RULE_SECURITY_INTEGRATIONS,
                enabled=True,
                params={"security_systems": ["IAM"], "ignore_external": True},
            )
        ],
    )
    assert any(issue.rule_id == RULE_SECURITY_INTEGRATIONS for issue in issues)
    assert any("Order System" in issue.message for issue in issues)

