from __future__ import annotations

from c4_auditor.models import AnalysisIssue, DiagramModel


ALLOWED_SCHEMA_TYPES = {"c2", "dd"}

ALLOWED_ELEMENT_TYPES: dict[str, set[str]] = {
    "c2": {
        "person",
        "system",
        "external_system",
        "container",
        "database",
        "integration",
        "security_system",
        "unknown",
    },
    "dd": {
        "node",
        "container_instance",
        "system",
        "external_system",
        "database",
        "integration",
        "security_system",
        "unknown",
    },
}

PRIMARY_TYPES_BY_SCHEMA: dict[str, set[str]] = {
    "c2": {"system", "container", "database", "integration"},
    "dd": {"node", "container_instance", "system", "database"},
}


def validate_notation(model: DiagramModel) -> list[AnalysisIssue]:
    issues: list[AnalysisIssue] = []

    if model.schema_type not in ALLOWED_SCHEMA_TYPES:
        return [
            AnalysisIssue(
                rule_id="c4.schema_type",
                severity="error",
                message=(
                    f"Неподдерживаемый тип схемы '{model.schema_type}'. "
                    f"Разрешены: {', '.join(sorted(ALLOWED_SCHEMA_TYPES))}"
                ),
            )
        ]

    allowed_types = ALLOWED_ELEMENT_TYPES[model.schema_type]
    for element in model.elements:
        if element.element_type not in allowed_types:
            issues.append(
                AnalysisIssue(
                    rule_id="c4.element_type",
                    severity="error",
                    message=(
                        f"Элемент '{element.name}' имеет недопустимый тип "
                        f"'{element.element_type}' для схемы {model.schema_type.upper()}."
                    ),
                    details={"element_id": element.element_id},
                )
            )

    primary_types = PRIMARY_TYPES_BY_SCHEMA[model.schema_type]
    if not any(element.element_type in primary_types for element in model.elements):
        issues.append(
            AnalysisIssue(
                rule_id="c4.primary_elements",
                severity="error",
                message=(
                    "На схеме не найдены обязательные элементы целевого уровня "
                    f"C4 ({model.schema_type.upper()})."
                ),
            )
        )

    if len(model.relations) == 0:
        issues.append(
            AnalysisIssue(
                rule_id="c4.relations",
                severity="warning",
                message="Не обнаружены связи между элементами схемы.",
            )
        )

    unknown_count = sum(1 for element in model.elements if element.element_type == "unknown")
    if model.elements and (unknown_count / len(model.elements) > 0.6):
        issues.append(
            AnalysisIssue(
                rule_id="c4.recognition_quality",
                severity="warning",
                message=(
                    "Большая часть элементов не классифицирована автоматически. "
                    "Рекомендуется улучшить качество изображения или проверить подписи."
                ),
                details={"unknown_elements": unknown_count, "total_elements": len(model.elements)},
            )
        )

    return issues

