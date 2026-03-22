from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from c4_auditor.models import AnalysisIssue, DiagramElement, DiagramModel


RULE_INTEGRATION_ELEMENTS = "integrations_via_elements"
RULE_SECURITY_INTEGRATIONS = "security_system_integrations"


@dataclass
class RuleConfig:
    rule_id: str
    enabled: bool = True
    params: dict = field(default_factory=dict)


def _normalize(text: str) -> str:
    return " ".join((text or "").strip().lower().split())


def _element_map(elements: list[DiagramElement]) -> dict[str, DiagramElement]:
    return {item.element_id: item for item in elements}


def _is_business_element(element_type: str) -> bool:
    return element_type not in {"integration", "security_system", "person", "unknown"}


def _adjacency(model: DiagramModel) -> dict[str, set[str]]:
    graph: dict[str, set[str]] = defaultdict(set)
    for relation in model.relations:
        graph[relation.source_id].add(relation.target_id)
        graph[relation.target_id].add(relation.source_id)
    return graph


def run_rules(model: DiagramModel, rule_configs: list[RuleConfig]) -> list[AnalysisIssue]:
    issues: list[AnalysisIssue] = []
    configs_by_id = {cfg.rule_id: cfg for cfg in rule_configs}

    integration_cfg = configs_by_id.get(RULE_INTEGRATION_ELEMENTS)
    if integration_cfg and integration_cfg.enabled:
        issues.extend(_rule_integrations_via_elements(model))

    security_cfg = configs_by_id.get(RULE_SECURITY_INTEGRATIONS)
    if security_cfg and security_cfg.enabled:
        issues.extend(_rule_security_integrations(model, security_cfg.params or {}))

    return issues


def _rule_integrations_via_elements(model: DiagramModel) -> list[AnalysisIssue]:
    issues: list[AnalysisIssue] = []
    element_by_id = _element_map(model.elements)
    for relation in model.relations:
        source = element_by_id.get(relation.source_id)
        target = element_by_id.get(relation.target_id)
        if not source or not target:
            continue

        if source.element_type == "integration" or target.element_type == "integration":
            continue
        if not (_is_business_element(source.element_type) and _is_business_element(target.element_type)):
            continue

        issues.append(
            AnalysisIssue(
                rule_id=RULE_INTEGRATION_ELEMENTS,
                severity="error",
                message=(
                    f"Интеграция '{source.name} -> {target.name}' обнаружена напрямую. "
                    "По правилу связь должна проходить через интеграционный элемент."
                ),
                details={"source_id": source.element_id, "target_id": target.element_id},
            )
        )

    return issues


def _rule_security_integrations(model: DiagramModel, params: dict) -> list[AnalysisIssue]:
    issues: list[AnalysisIssue] = []
    configured_security_names = [
        _normalize(name)
        for name in params.get("security_systems", [])
        if _normalize(name)
    ]
    if not configured_security_names:
        return issues

    element_by_id = _element_map(model.elements)
    adjacency = _adjacency(model)

    security_elements: list[DiagramElement] = []
    for element in model.elements:
        normalized_name = _normalize(element.name)
        if element.element_type == "security_system" or normalized_name in configured_security_names:
            security_elements.append(element)

    found_security_names = {_normalize(item.name) for item in security_elements}
    for expected_security_name in configured_security_names:
        if expected_security_name not in found_security_names:
            issues.append(
                AnalysisIssue(
                    rule_id=RULE_SECURITY_INTEGRATIONS,
                    severity="warning",
                    message=(
                        f"Система безопасности '{expected_security_name}' не найдена на схеме. "
                        "Проверка связей для нее пропущена."
                    ),
                )
            )

    ignore_external = bool(params.get("ignore_external", True))

    for element in model.elements:
        if not _is_business_element(element.element_type):
            continue
        if ignore_external and element.element_type == "external_system":
            continue

        neighbours = adjacency.get(element.element_id, set())
        connected_security_ids = {
            neighbour_id
            for neighbour_id in neighbours
            if neighbour_id in element_by_id
            and (
                element_by_id[neighbour_id].element_type == "security_system"
                or _normalize(element_by_id[neighbour_id].name) in configured_security_names
            )
        }
        connected_security_names = {_normalize(element_by_id[item].name) for item in connected_security_ids}

        for expected_security_name in configured_security_names:
            if expected_security_name not in connected_security_names:
                issues.append(
                    AnalysisIssue(
                        rule_id=RULE_SECURITY_INTEGRATIONS,
                        severity="error",
                        message=(
                            f"Для элемента '{element.name}' не найдена техническая интеграция "
                            f"с системой безопасности '{expected_security_name}'."
                        ),
                        details={
                            "element_id": element.element_id,
                            "missing_security": expected_security_name,
                        },
                    )
                )

    return issues

