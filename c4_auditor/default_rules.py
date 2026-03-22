from __future__ import annotations

from c4_auditor.rules import RULE_INTEGRATION_ELEMENTS, RULE_SECURITY_INTEGRATIONS


def default_rule_templates() -> list[dict]:
    return [
        {
            "rule_id": RULE_INTEGRATION_ELEMENTS,
            "title": "Интеграции через интеграционные элементы",
            "description": (
                "Запрещает прямые интеграции между бизнес-системами/контейнерами. "
                "Связь должна идти через integration-элемент (ESB, API Gateway, Broker и т.д.)."
            ),
            "enabled": True,
            "params": {},
            "ui_schema": [],
        },
        {
            "rule_id": RULE_SECURITY_INTEGRATIONS,
            "title": "Технические интеграции с системами безопасности",
            "description": (
                "Проверяет, что каждый элемент системы имеет прямую техническую интеграцию "
                "с перечисленными системами безопасности."
            ),
            "enabled": True,
            "params": {
                "security_systems": ["IAM", "SIEM"],
                "ignore_external": True,
            },
            "ui_schema": [
                {
                    "field": "security_systems",
                    "type": "list",
                    "label": "Системы безопасности",
                    "placeholder": "IAM, SIEM, WAF",
                },
                {
                    "field": "ignore_external",
                    "type": "boolean",
                    "label": "Не требовать связи для внешних систем",
                },
            ],
        },
    ]

