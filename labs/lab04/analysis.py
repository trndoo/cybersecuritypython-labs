"""Перевірка відповіді NVD і застосування правила варіанта 15."""

import math
from typing import Any

# Правило варіанта 15:
#   score >= 8.0  і  cvssData["attackComplexity"] == "HIGH"

VARIANT = 15
THRESHOLD = 8.0
FIELD = "attackComplexity"
EXPECTED = "HIGH"

# допустимі значення поля attackComplexity.
ALLOWED_VALUES = frozenset({"LOW", "HIGH"})


class NVDDataError(ValueError):
    """Відповідь NVD порушує очікуваний контракт (неправильна структура)."""


# Потрібна, щоб відрізнити ВІДСУТНЄ поле від поля зі значенням null (None):
# відсутнє поле = брак даних, а null = помилка даних.
_MISSING = object()


def _optional_string(container: dict[str, Any], key: str, where: str) -> str | None:
    """Необов'язкове рядкове поле: відсутнє -> None, наявне -> непорожній рядок."""
    value = container.get(key, _MISSING)
    if value is _MISSING:
        return None  # поля немає — це дозволено
    if not isinstance(value, str) or not value.strip():
        # поле є, але це не рядок або порожній рядок — помилка
        raise NVDDataError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _is_valid_score(value: Any) -> bool:
    """baseScore: скінченне число від 0 до 10, але не bool."""
    # У Python True/False — підклас int, тому bool відсікаємо окремо.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    # math.isfinite відкидає NaN і нескінченність.
    return math.isfinite(value) and 0 <= value <= 10


def _select_description(cve: dict[str, Any]) -> str | None:
    """Повертає перший непорожній англійський опис або None."""
    descriptions = cve.get("descriptions", _MISSING)
    if descriptions is _MISSING:
        return None  # поле необов'язкове
    if not isinstance(descriptions, list):
        raise NVDDataError("cve.descriptions має бути списком")

    selected = None
    for item in descriptions:
        # кожен елемент має бути словником із рядками lang і value.
        if not (
            isinstance(item, dict)
            and isinstance(item.get("lang"), str)
            and isinstance(item.get("value"), str)
        ):
            raise NVDDataError("елементи descriptions мають містити рядки lang і value")
        # запам'ятовуємо лише ПЕРШИЙ непорожній опис англійською.
        if selected is None and item["lang"] == "en" and item["value"].strip():
            selected = item["value"]
    return selected


def _select_cvss(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибирає оцінку CVSS v3.1. None = оцінки немає (брак даних)."""
    # Крок 4 завдання 2: metrics і cvssMetricV31.
    metrics = cve.get("metrics", _MISSING)
    if metrics is _MISSING:
        return None  # metrics відсутній — оцінки немає
    if not isinstance(metrics, dict):
        raise NVDDataError("cve.metrics має бути словником")  # null теж сюди

    v31 = metrics.get("cvssMetricV31", _MISSING)
    if v31 is _MISSING:
        return None
    if not isinstance(v31, list):
        raise NVDDataError("metrics.cvssMetricV31 має бути списком")
    if not v31:
        return None  # порожній список — оцінки немає
    if not all(isinstance(item, dict) for item in v31):
        raise NVDDataError("елементи cvssMetricV31 мають бути словниками")

    # перша оцінка з type="Primary"; якщо такої немає — перша у списку.
    chosen = next((item for item in v31 if item.get("type") == "Primary"), v31[0])

    # Крок 5: cvssData і baseScore вибраної оцінки.
    cvss_data = chosen.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise NVDDataError("cvssData вибраної оцінки має бути словником")
    score = cvss_data.get("baseScore")
    if not _is_valid_score(score):
        raise NVDDataError("baseScore має бути скінченним числом від 0 до 10")

    # Крок 6: version, vectorString, source — відсутні -> None.
    version = _optional_string(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise NVDDataError('cvssData.version має дорівнювати "3.1"')

    return {
        "score": score,
        "source": _optional_string(chosen, "source", "cvssMetricV31[]"),
        "version": version,
        "vector": _optional_string(cvss_data, "vectorString", "cvssData"),
        # копія cvssData: поле варіанта перевірить build_report.
        # копіюємо, щоб випадково не змінити вихідний payload.
        "data": dict(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    None означає, що пошук повернув порожній список (запис не знайдено).

    "cvss" дорівнює None, якщо оцінки v3.1 немає, а також якщо статус
    відсутній або дорівнює "Rejected" (тоді оцінки не аналізуються).
    """
    # Крок 1: обгортка відповіді.
    if not isinstance(payload, dict):
        raise NVDDataError("відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise NVDDataError("vulnerabilities має бути списком")
    if not vulnerabilities:
        return None  # порожній результат пошуку = not_found
    if len(vulnerabilities) > 1:
        raise NVDDataError("для одного CVE очікується не більше одного запису")

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise NVDDataError("елемент vulnerabilities має містити словник cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise NVDDataError("cve.id не збігається із запитаним ідентифікатором")

    # Крок 2: статус і опис.
    status = _optional_string(cve, "vulnStatus", "cve")
    description = _select_description(cve)

    # Крок 3: для Rejected і відсутнього статусу оцінки НЕ аналізуємо.
    cvss = None
    if status is not None and status != "Rejected":
        cvss = _select_cvss(cve)

    return {"vuln_status": status, "description": description, "cvss": cvss}


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта 15 і повертає словник звіту.

    Стани перевіряються в порядку:
    not_found -> rejected -> insufficient_data -> review / other.
    """
    # type(...) is int відкидає і bool, і дробові числа
    if type(variant) is not int or variant != VARIANT:
        raise ValueError(f"реалізовано правило лише для варіанта {VARIANT}")

    # Звіт завжди має всі ключі; невідомі значення — None (у JSON це null).
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": THRESHOLD, "field": FIELD, "expected": EXPECTED},
        "observed": None,
        "decision": None,
    }

    # 1) Запис не знайдено.
    if record is None:
        report["decision"] = "not_found"
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]

    # 2) Відхилений запис — без аналізу оцінок.
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report

    # 3) Немає статусу або немає оцінки v3.1 — брак даних.
    cvss = record["cvss"]
    if record["vuln_status"] is None or cvss is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = cvss["version"]
    report["score"] = cvss["score"]
    report["score_source"] = cvss["source"]
    report["vector"] = cvss["vector"]

    # 3) Поля attackComplexity немає — теж брак даних.
    observed = cvss["data"].get(FIELD, _MISSING)
    if observed is _MISSING:
        report["decision"] = "insufficient_data"
        return report
    # Поле є, але null або недопустиме значення — помилка даних.
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES:
        raise NVDDataError(f"cvssData.{FIELD} має недопустиме значення")
    report["observed"] = observed

    # 4–5) Саме правило: обидві умови з ОДНІЄЇ вибраної оцінки.
    if cvss["score"] >= THRESHOLD and observed == EXPECTED:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
