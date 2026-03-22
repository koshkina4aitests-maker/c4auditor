from __future__ import annotations

import io
import math
import shutil
from dataclasses import dataclass

import numpy as np
from PIL import Image

from c4_auditor.models import AnalysisIssue, DiagramElement, DiagramModel, DiagramRelation

try:
    import cv2  # type: ignore
except ImportError:  # pragma: no cover
    cv2 = None

try:
    import pytesseract  # type: ignore
except ImportError:  # pragma: no cover
    pytesseract = None


KEYWORDS_BY_TYPE: dict[str, tuple[str, ...]] = {
    "integration": (
        "integration",
        "gateway",
        "broker",
        "bus",
        "esb",
        "queue",
        "kafka",
        "rabbit",
        "mq",
        "шина",
        "интеграц",
    ),
    "security_system": (
        "security",
        "iam",
        "sso",
        "oauth",
        "keycloak",
        "waf",
        "siem",
        "vault",
        "soc",
        "ldap",
        "безопас",
    ),
    "database": ("database", "db", "postgres", "oracle", "mysql", "mongo", "redis", "бд"),
    "node": ("node", "host", "server", "vm", "k8s", "kubernetes", "pod"),
    "container_instance": ("container instance", "replica", "deployment"),
    "container": ("service", "api", "backend", "frontend", "microservice", "контейнер"),
    "external_system": ("external", "third party", "partner", "внешн"),
    "system": ("system", "система", "подсистема"),
}


@dataclass
class ParseResult:
    model: DiagramModel
    issues: list[AnalysisIssue]


class OCRExtractor:
    def __init__(self) -> None:
        self.available = bool(pytesseract) and bool(shutil.which("tesseract"))

    def extract_text(self, image_fragment: np.ndarray) -> str:
        if not self.available:
            return ""
        rgb = cv2.cvtColor(image_fragment, cv2.COLOR_BGR2RGB)
        text = pytesseract.image_to_string(rgb, config="--psm 6")
        return " ".join(text.split())

    def warning(self) -> AnalysisIssue | None:
        if self.available:
            return None
        return AnalysisIssue(
            rule_id="parser.ocr",
            severity="warning",
            message=(
                "OCR-движок не найден (tesseract не установлен). "
                "Распознавание подписей ограничено, качество анализа может быть снижено."
            ),
        )


class DiagramImageParser:
    def __init__(self, schema_type: str) -> None:
        self.schema_type = schema_type
        self.ocr = OCRExtractor()

    def parse(self, image_bytes: bytes) -> ParseResult:
        if cv2 is None:
            return ParseResult(
                model=DiagramModel(schema_type=self.schema_type),
                issues=[
                    AnalysisIssue(
                        rule_id="parser.cv2",
                        severity="error",
                        message="OpenCV недоступен. Установите opencv-python-headless.",
                    )
                ],
            )

        np_image = np.frombuffer(image_bytes, np.uint8)
        image = cv2.imdecode(np_image, cv2.IMREAD_COLOR)
        if image is None:
            return ParseResult(
                model=DiagramModel(schema_type=self.schema_type),
                issues=[
                    AnalysisIssue(
                        rule_id="parser.decode",
                        severity="error",
                        message="Не удалось декодировать изображение. Проверьте формат файла.",
                    )
                ],
            )

        elements = self._detect_elements(image)
        relations = self._detect_relations(image, elements)
        model = DiagramModel(schema_type=self.schema_type, elements=elements, relations=relations)

        issues: list[AnalysisIssue] = []
        ocr_warning = self.ocr.warning()
        if ocr_warning:
            issues.append(ocr_warning)
        return ParseResult(model=model, issues=issues)

    def _detect_elements(self, image: np.ndarray) -> list[DiagramElement]:
        gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        blurred = cv2.GaussianBlur(gray, (5, 5), 0)
        edges = cv2.Canny(blurred, threshold1=50, threshold2=150)
        contours, _ = cv2.findContours(edges, cv2.RETR_TREE, cv2.CHAIN_APPROX_SIMPLE)

        boxes: list[tuple[int, int, int, int]] = []
        image_area = image.shape[0] * image.shape[1]
        min_area = max(500, int(image_area * 0.0025))
        for contour in contours:
            perimeter = cv2.arcLength(contour, True)
            approx = cv2.approxPolyDP(contour, 0.04 * perimeter, True)
            if len(approx) != 4:
                continue
            x, y, w, h = cv2.boundingRect(approx)
            if w * h < min_area:
                continue
            if w < 40 or h < 25:
                continue
            boxes.append((x, y, w, h))

        unique_boxes = self._deduplicate_boxes(boxes)
        elements: list[DiagramElement] = []
        for idx, (x, y, w, h) in enumerate(unique_boxes, start=1):
            crop = image[y : y + h, x : x + w]
            text = self.ocr.extract_text(crop)
            name = text if text else f"Element {idx}"
            element_type = self._classify_element_type(name)
            confidence = 0.85 if text else 0.45
            elements.append(
                DiagramElement(
                    element_id=f"e{idx}",
                    name=name,
                    element_type=element_type,
                    bbox=(x, y, w, h),
                    confidence=confidence,
                )
            )

        # Fallback for empty/line-only diagrams: use full-image OCR as pseudo-element source.
        if not elements:
            fallback_items = self._fallback_ocr_elements(image)
            elements.extend(fallback_items)
        return elements

    def _fallback_ocr_elements(self, image: np.ndarray) -> list[DiagramElement]:
        if not self.ocr.available:
            return []
        rgb = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
        data = pytesseract.image_to_data(rgb, output_type=pytesseract.Output.DICT, config="--psm 11")
        elements: list[DiagramElement] = []
        idx = 1
        for text, conf, x, y, w, h in zip(
            data.get("text", []),
            data.get("conf", []),
            data.get("left", []),
            data.get("top", []),
            data.get("width", []),
            data.get("height", []),
        ):
            cleaned = " ".join((text or "").split())
            try:
                confidence = float(conf) / 100.0
            except ValueError:
                confidence = 0.0
            if len(cleaned) < 3 or confidence < 0.35:
                continue
            elements.append(
                DiagramElement(
                    element_id=f"e{idx}",
                    name=cleaned,
                    element_type=self._classify_element_type(cleaned),
                    bbox=(int(x), int(y), int(w), int(h)),
                    confidence=confidence,
                )
            )
            idx += 1
        return elements

    def _detect_relations(self, image: np.ndarray, elements: list[DiagramElement]) -> list[DiagramRelation]:
        if len(elements) < 2:
            return []

        gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        edges = cv2.Canny(gray, threshold1=70, threshold2=180)
        lines = cv2.HoughLinesP(
            edges,
            rho=1,
            theta=np.pi / 180,
            threshold=50,
            minLineLength=35,
            maxLineGap=15,
        )
        if lines is None:
            return []

        relation_pairs: dict[tuple[str, str], float] = {}
        for line in lines:
            x1, y1, x2, y2 = map(int, line[0])
            source_id, source_distance = self._nearest_element((x1, y1), elements)
            target_id, target_distance = self._nearest_element((x2, y2), elements)
            if source_id is None or target_id is None:
                continue
            if source_id == target_id:
                continue
            if source_distance > 120 or target_distance > 120:
                continue

            key = tuple(sorted((source_id, target_id)))
            score = 1.0 - min(1.0, (source_distance + target_distance) / 260.0)
            if key not in relation_pairs or relation_pairs[key] < score:
                relation_pairs[key] = score

        relations: list[DiagramRelation] = []
        for source_id, target_id in relation_pairs:
            relations.append(
                DiagramRelation(
                    source_id=source_id,
                    target_id=target_id,
                    confidence=relation_pairs[(source_id, target_id)],
                )
            )
        return relations

    def _nearest_element(
        self,
        point: tuple[int, int],
        elements: list[DiagramElement],
    ) -> tuple[str | None, float]:
        px, py = point
        best_id: str | None = None
        best_dist = float("inf")
        for element in elements:
            if not element.bbox:
                continue
            x, y, w, h = element.bbox
            cx = x + w / 2.0
            cy = y + h / 2.0
            distance = math.dist((px, py), (cx, cy))
            if distance < best_dist:
                best_dist = distance
                best_id = element.element_id
        return best_id, best_dist

    @staticmethod
    def _deduplicate_boxes(boxes: list[tuple[int, int, int, int]]) -> list[tuple[int, int, int, int]]:
        unique: list[tuple[int, int, int, int]] = []
        for candidate in sorted(boxes, key=lambda item: item[2] * item[3], reverse=True):
            if all(DiagramImageParser._iou(candidate, existing) < 0.65 for existing in unique):
                unique.append(candidate)
        return unique

    @staticmethod
    def _iou(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> float:
        ax, ay, aw, ah = a
        bx, by, bw, bh = b
        x1 = max(ax, bx)
        y1 = max(ay, by)
        x2 = min(ax + aw, bx + bw)
        y2 = min(ay + ah, by + bh)
        intersection = max(0, x2 - x1) * max(0, y2 - y1)
        area_a = aw * ah
        area_b = bw * bh
        union = area_a + area_b - intersection
        if union <= 0:
            return 0.0
        return intersection / union

    def _classify_element_type(self, name: str) -> str:
        value = (name or "").lower()
        for element_type, keywords in KEYWORDS_BY_TYPE.items():
            if any(keyword in value for keyword in keywords):
                if self.schema_type == "c2" and element_type == "node":
                    return "container"
                if self.schema_type == "dd" and element_type == "container":
                    return "container_instance"
                return element_type
        return "unknown"


def image_dimensions(image_bytes: bytes) -> tuple[int, int] | None:
    try:
        with Image.open(io.BytesIO(image_bytes)) as image:
            return image.width, image.height
    except Exception:
        return None

