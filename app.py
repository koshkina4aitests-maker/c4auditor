from __future__ import annotations

import json

from flask import Flask, jsonify, render_template, request

from c4_auditor.analyzer import analyze_diagram_image
from c4_auditor.c4_notation import ALLOWED_SCHEMA_TYPES
from c4_auditor.default_rules import default_rule_templates
from c4_auditor.rules import RuleConfig

app = Flask(__name__)


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/rules/templates")
def rule_templates():
    return jsonify(default_rule_templates())


@app.post("/api/analyze")
def analyze():
    if "file" not in request.files:
        return jsonify({"error": "Файл не передан"}), 400
    image_file = request.files["file"]
    if not image_file.filename:
        return jsonify({"error": "Пустое имя файла"}), 400

    schema_type = request.form.get("schema_type", "c2").strip().lower()
    if schema_type not in ALLOWED_SCHEMA_TYPES:
        return (
            jsonify(
                {
                    "error": (
                        f"Недопустимый schema_type '{schema_type}'. "
                        f"Разрешены: {', '.join(sorted(ALLOWED_SCHEMA_TYPES))}"
                    )
                }
            ),
            400,
        )

    raw_rules = request.form.get("rules_config")
    if raw_rules:
        try:
            decoded = json.loads(raw_rules)
        except json.JSONDecodeError:
            return jsonify({"error": "Некорректный формат rules_config (ожидается JSON)"}), 400
    else:
        decoded = default_rule_templates()

    rule_configs: list[RuleConfig] = []
    for item in decoded:
        rule_configs.append(
            RuleConfig(
                rule_id=item.get("rule_id", ""),
                enabled=bool(item.get("enabled", True)),
                params=item.get("params", {}) or {},
            )
        )

    image_bytes = image_file.read()
    result = analyze_diagram_image(
        image_bytes=image_bytes,
        schema_type=schema_type,
        rule_configs=rule_configs,
    )
    return jsonify(result.to_dict())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)

