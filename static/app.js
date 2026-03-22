const form = document.getElementById("analyze-form");
const statusEl = document.getElementById("status");
const issuesEl = document.getElementById("issues");
const modelEl = document.getElementById("model");
const rulesContainer = document.getElementById("rules-container");

let ruleTemplates = [];

function splitList(value) {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function createRuleUI(rule) {
  const wrapper = document.createElement("div");
  wrapper.className = "rule-card";
  wrapper.dataset.ruleId = rule.rule_id;

  wrapper.innerHTML = `
    <h3 class="rule-title">
      <span>${rule.title}</span>
      <label>
        <input type="checkbox" class="rule-enabled" ${rule.enabled ? "checked" : ""}/>
        Включено
      </label>
    </h3>
    <p class="rule-description">${rule.description}</p>
  `;

  (rule.ui_schema || []).forEach((field) => {
    const fieldWrap = document.createElement("label");
    fieldWrap.className = "field";
    fieldWrap.dataset.field = field.field;
    const value = rule.params?.[field.field];

    if (field.type === "list") {
      fieldWrap.innerHTML = `
        <span>${field.label}</span>
        <textarea rows="2" placeholder="${field.placeholder || ""}">${Array.isArray(value) ? value.join(", ") : ""}</textarea>
      `;
    } else if (field.type === "boolean") {
      fieldWrap.innerHTML = `
        <span>${field.label}</span>
        <label>
          <input type="checkbox" ${value ? "checked" : ""}/>
          Да
        </label>
      `;
    }
    wrapper.appendChild(fieldWrap);
  });

  return wrapper;
}

function collectRulesConfig() {
  return Array.from(rulesContainer.querySelectorAll(".rule-card")).map((ruleCard) => {
    const ruleId = ruleCard.dataset.ruleId;
    const template = ruleTemplates.find((item) => item.rule_id === ruleId);
    const enabled = ruleCard.querySelector(".rule-enabled").checked;
    const params = { ...(template?.params || {}) };

    Array.from(ruleCard.querySelectorAll(".field[data-field]")).forEach((fieldEl) => {
      const fieldName = fieldEl.dataset.field;
      const fieldDef = (template?.ui_schema || []).find((ui) => ui.field === fieldName);
      if (!fieldDef) return;

      if (fieldDef.type === "list") {
        const textarea = fieldEl.querySelector("textarea");
        params[fieldName] = splitList(textarea.value);
      } else if (fieldDef.type === "boolean") {
        const checkbox = fieldEl.querySelector("input[type='checkbox']");
        params[fieldName] = checkbox.checked;
      }
    });

    return {
      rule_id: ruleId,
      enabled,
      params,
    };
  });
}

function renderModel(model) {
  const elementsRows = model.elements
    .map(
      (el) => `
        <tr>
          <td>${el.element_id}</td>
          <td>${el.name}</td>
          <td>${el.element_type}</td>
          <td>${(el.confidence * 100).toFixed(0)}%</td>
        </tr>
      `
    )
    .join("");

  const relationsRows = model.relations
    .map(
      (rel) => `
        <tr>
          <td>${rel.source_id}</td>
          <td>${rel.target_id}</td>
          <td>${(rel.confidence * 100).toFixed(0)}%</td>
        </tr>
      `
    )
    .join("");

  modelEl.innerHTML = `
    <h3>Элементы</h3>
    <table>
      <thead><tr><th>ID</th><th>Название</th><th>Тип</th><th>Confidence</th></tr></thead>
      <tbody>${elementsRows || "<tr><td colspan='4'>Не найдены</td></tr>"}</tbody>
    </table>
    <h3>Связи</h3>
    <table>
      <thead><tr><th>Source</th><th>Target</th><th>Confidence</th></tr></thead>
      <tbody>${relationsRows || "<tr><td colspan='3'>Не найдены</td></tr>"}</tbody>
    </table>
  `;
}

function renderIssues(issues) {
  if (!issues?.length) {
    issuesEl.innerHTML = "<p>Несоответствий не найдено.</p>";
    return;
  }
  issuesEl.innerHTML = issues
    .map(
      (issue) => `
        <div class="issue ${issue.severity}">
          <strong>${issue.message}</strong>
          <span class="pill">${issue.severity}</span>
          <div class="muted">${issue.rule_id}</div>
        </div>
      `
    )
    .join("");
}

async function loadRules() {
  const response = await fetch("/api/rules/templates");
  ruleTemplates = await response.json();
  rulesContainer.innerHTML = "";
  ruleTemplates.forEach((rule) => rulesContainer.appendChild(createRuleUI(rule)));
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  statusEl.textContent = "Идет анализ...";
  issuesEl.innerHTML = "";
  modelEl.innerHTML = "";

  const formData = new FormData(form);
  formData.append("rules_config", JSON.stringify(collectRulesConfig()));

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      body: formData,
    });
    const payload = await response.json();

    if (!response.ok) {
      statusEl.textContent = payload.error || "Ошибка анализа";
      return;
    }

    statusEl.textContent = `Анализ завершен. Найдено несоответствий: ${payload.issues.length}`;
    renderIssues(payload.issues);
    renderModel(payload.model);
  } catch (error) {
    statusEl.textContent = `Ошибка запроса: ${error}`;
  }
});

loadRules().catch((error) => {
  statusEl.textContent = `Не удалось загрузить шаблоны правил: ${error}`;
});

