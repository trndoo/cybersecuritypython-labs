"""Модульні тести перевірки даних і правила варіанта 15 (analysis.py)"""

# правило варіанта 15: score >= 8.0 і attackComplexity == "HIGH".

import copy
import math

import pytest

from labs.lab04.analysis import build_report, extract_record
from labs.lab04.tests.helpers import (
    CVE_ID,
    DESCRIPTION,
    VECTOR,
    empty_payload,
    make_metric,
    make_payload,
)

VARIANT = 15
# Очікуване правило задаємо в тесті явно (а не беремо з analysis.py),
# щоб тест не повторив можливу помилку реалізації.
RULE = {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"}


def report_for(payload: dict) -> dict:
    """Повний шлях аналізу: перевірка відповіді + формування звіту."""
    return build_report(extract_record(payload, CVE_ID), CVE_ID, VARIANT)


def cvss_data_of(payload: dict) -> dict:
    """Доступ до cvssData першої оцінки."""
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]


# Межа порога


@pytest.mark.parametrize(
    ("score", "decision"),
    [
        (7.9, "other"),  # нижче порога
        (8.0, "review"),  # рівно на порозі: ловить помилку ">" замість ">="
        (8.5, "review"),  # вище порога
    ],
    ids=["below", "equal", "above"],
)
def test_threshold_boundary(sample_payload, score, decision):
    cvss_data = cvss_data_of(sample_payload)
    cvss_data["baseScore"] = score
    cvss_data["attackComplexity"] = "HIGH"
    report = report_for(sample_payload)
    assert report["score"] == score
    assert report["observed"] == "HIGH"
    assert report["decision"] == decision


def test_high_score_with_low_complexity_is_other(sample_payload):
    # Оцінка максимальна, але ознака не та (у файлі LOW) -> правило не виконується.
    cvss_data_of(sample_payload)["baseScore"] = 10.0
    report = report_for(sample_payload)
    assert report["observed"] == "LOW"
    assert report["decision"] == "other"


# синтетичний файл і повний формат звіту


def test_sample_file_gives_other(sample_payload):
    # У nvd_sample.json attackComplexity = "LOW", тому для варіанта 15 -> other.
    report = report_for(sample_payload)
    assert report["score"] == 9.8
    assert report["observed"] == "LOW"
    assert report["decision"] == "other"


def test_full_report_format_review():
    assert report_for(make_payload(attackComplexity="HIGH")) == {
        "cve_id": CVE_ID,
        "variant": 15,
        "description": DESCRIPTION,
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": VECTOR,
        "rule": RULE,
        "observed": "HIGH",
        "decision": "review",
    }


# стани not_found, rejected, insufficient_data


def test_not_found_keeps_only_id_variant_and_rule():
    record = extract_record(empty_payload(), CVE_ID)
    assert record is None
    assert build_report(record, CVE_ID, VARIANT) == {
        "cve_id": CVE_ID,
        "variant": 15,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": RULE,
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score():
    # за оцінки 10.0 і HIGH відхилений запис дає rejected.
    payload = make_payload(status="Rejected", baseScore=10.0, attackComplexity="HIGH")
    report = report_for(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == DESCRIPTION
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_metrics():
    # оцінки відхиленого запису не аналізуються, навіть якщо вони зламані.
    payload = make_payload(status="Rejected")
    payload["vulnerabilities"][0]["cve"]["metrics"] = None
    assert report_for(payload)["decision"] == "rejected"


def test_missing_status_is_insufficient_data():
    payload = make_payload()
    del payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    report = report_for(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == DESCRIPTION
    assert report["score"] is None


def test_missing_metrics_is_insufficient_data():
    payload = make_payload()
    del payload["vulnerabilities"][0]["cve"]["metrics"]
    report = report_for(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"


def test_missing_cvss_v31_is_insufficient_data():
    # Є лише CVSS v2 — це не означає наявності оцінки v3.1.
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["metrics"] = {"cvssMetricV2": []}
    assert report_for(payload)["decision"] == "insufficient_data"


def test_empty_cvss_v31_is_insufficient_data():
    assert report_for(make_payload(metrics_v31=[]))["decision"] == "insufficient_data"


def test_missing_attack_complexity_is_insufficient_data():
    metric = make_metric(baseScore=10.0)
    del metric["cvssData"]["attackComplexity"]
    report = report_for(make_payload(metrics_v31=[metric]))
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 10.0  # оцінка є, бракує лише ознаки
    assert report["observed"] is None


# некоректні дані -> ValueError


@pytest.mark.parametrize("bad_value", [None, "MEDIUM", "high", 1, True])
def test_invalid_attack_complexity_raises(bad_value):
    # null, невідоме значення, інший регістр або не рядок — помилка даних.
    record = extract_record(make_payload(attackComplexity=bad_value), CVE_ID)
    with pytest.raises(ValueError):
        build_report(record, CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "bad_score",
    ["9.8", True, False, None, math.nan, math.inf, -math.inf, -0.1, 10.1, [9.8]],
)
def test_invalid_base_score_raises(bad_score):
    # некоректну оцінку не замінюємо нулем — піднімаємо помилку.
    with pytest.raises(ValueError):
        extract_record(make_payload(baseScore=bad_score), CVE_ID)


def test_missing_base_score_raises():
    metric = make_metric()
    del metric["cvssData"]["baseScore"]
    with pytest.raises(ValueError):
        extract_record(make_payload(metrics_v31=[metric]), CVE_ID)


@pytest.mark.parametrize("score", [0, 0.0, 10, 10.0])
def test_score_range_edges_are_valid(score):
    assert report_for(make_payload(baseScore=score))["score"] == score


# вибір оцінки


def test_primary_has_priority_over_earlier_secondary():
    # Secondary стоїть першою і сама дала б review, але береться Primary.
    secondary = make_metric(
        source="secondary@example.org",
        metric_type="Secondary",
        baseScore=9.9,
        attackComplexity="HIGH",
    )
    primary = make_metric(
        source="nvd@nist.gov",
        metric_type="Primary",
        baseScore=5.0,
        attackComplexity="LOW",
    )
    report = report_for(make_payload(metrics_v31=[secondary, primary]))
    assert report["score"] == 5.0
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "LOW"
    assert report["decision"] == "other"


def test_first_metric_is_used_without_primary():
    first = make_metric(
        source="first@example.org",
        metric_type="Secondary",
        baseScore=8.1,
        attackComplexity="HIGH",
    )
    second = make_metric(
        source="second@example.org",
        metric_type="Secondary",
        baseScore=3.0,
        attackComplexity="LOW",
    )
    report = report_for(make_payload(metrics_v31=[first, second]))
    assert report["score"] == 8.1
    assert report["score_source"] == "first@example.org"
    assert report["decision"] == "review"


def test_optional_report_fields_absent_become_none():
    metric = make_metric()
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]
    report = report_for(make_payload(metrics_v31=[metric]))
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None


# структура відповіді


def _cve(payload):
    return payload["vulnerabilities"][0]["cve"]


def _payload_with(**cve_fields):
    """Відповідь, у якій поля cve замінено на передані."""
    payload = make_payload()
    _cve(payload).update(cve_fields)
    return payload


@pytest.mark.parametrize(
    "broken",
    [
        pytest.param([], id="payload-not-dict"),
        pytest.param({}, id="no-vulnerabilities"),
        pytest.param({"vulnerabilities": None}, id="vulnerabilities-null"),
        pytest.param({"vulnerabilities": ["x"]}, id="item-not-dict"),
        pytest.param({"vulnerabilities": [{}]}, id="no-cve"),
        pytest.param(
            {"vulnerabilities": [{"cve": {"id": CVE_ID}}, {"cve": {"id": CVE_ID}}]},
            id="two-items",
        ),
        pytest.param(_payload_with(id="CVE-2099-99999"), id="other-id"),
        pytest.param(_payload_with(vulnStatus=""), id="status-empty"),
        pytest.param(_payload_with(vulnStatus=None), id="status-null"),
        pytest.param(_payload_with(descriptions={}), id="desc-not-list"),
        pytest.param(
            _payload_with(descriptions=[{"lang": "en", "value": 1}]),
            id="desc-value-not-str",
        ),
        pytest.param(_payload_with(metrics=None), id="metrics-null"),
        pytest.param(_payload_with(metrics={"cvssMetricV31": None}), id="v31-null"),
        pytest.param(_payload_with(metrics={"cvssMetricV31": {}}), id="v31-not-list"),
        pytest.param(make_payload(metrics_v31=["x"]), id="metric-not-dict"),
        pytest.param(
            make_payload(metrics_v31=[{"type": "Primary", "cvssData": None}]),
            id="cvssData-null",
        ),
        pytest.param(make_payload(version="3.0"), id="version-not-3.1"),
        pytest.param(make_payload(vectorString=""), id="vector-empty"),
        pytest.param(
            make_payload(metrics_v31=[make_metric(source="")]), id="source-empty"
        ),
    ],
)
def test_invalid_structure_raises(broken):
    with pytest.raises(ValueError):
        extract_record(broken, CVE_ID)


def test_description_first_non_empty_english():
    payload = make_payload()
    _cve(payload)["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},  # порожній — пропускаємо
        {"lang": "en", "value": "First real description."},
        {"lang": "en", "value": "Second description."},
    ]
    assert report_for(payload)["description"] == "First real description."


def test_no_english_description_is_none():
    payload = make_payload()
    _cve(payload)["descriptions"] = [{"lang": "uk", "value": "Опис"}]
    assert report_for(payload)["description"] is None


def test_payload_is_not_modified(sample_payload):
    # Функції аналізу не повинні змінювати отриманий payload.
    original = copy.deepcopy(sample_payload)
    report_for(sample_payload)
    assert sample_payload == original


@pytest.mark.parametrize("variant", [1, 14, 16, 0, True, 15.0, "15", None])
def test_build_report_rejects_other_variants(variant):
    with pytest.raises(ValueError):
        build_report(None, CVE_ID, variant)
