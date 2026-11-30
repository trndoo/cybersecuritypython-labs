"""Побудова синтетичних відповідей NVD для тестів.

Кожен виклик створює новий словник, тому тести не впливають один на одного.
"""

from pathlib import Path
from typing import Any

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
CVE_ID = "CVE-2099-10001"
DESCRIPTION = "Synthetic vulnerability for offline API testing."
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def make_cvss_data(**overrides: Any) -> dict[str, Any]:
    """cvssData як у синтетичному файлі; overrides замінюють поля."""
    data = {
        "version": "3.1",
        "vectorString": VECTOR,
        "baseScore": 9.8,
        "baseSeverity": "CRITICAL",
        "attackVector": "NETWORK",
        "attackComplexity": "LOW",
        "privilegesRequired": "NONE",
        "userInteraction": "NONE",
        "scope": "UNCHANGED",
        "confidentialityImpact": "HIGH",
        "integrityImpact": "HIGH",
        "availabilityImpact": "HIGH",
    }
    data.update(overrides)
    return data


def make_metric(
    source: str = "nvd@nist.gov", metric_type: str = "Primary", **cvss: Any
) -> dict:
    """Один елемент cvssMetricV31."""
    return {"source": source, "type": metric_type, "cvssData": make_cvss_data(**cvss)}


def make_payload(
    metrics_v31: Any = None, status: Any = "Analyzed", **cvss: Any
) -> dict:
    """Відповідь NVD з одним записом.

    metrics_v31=None означає одну оцінку Primary з полями cvss.
    """
    if metrics_v31 is None:
        metrics_v31 = [make_metric(**cvss)]
    cve = {
        "id": CVE_ID,
        "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": DESCRIPTION}],
        "metrics": {"cvssMetricV31": metrics_v31},
    }
    return {"startIndex": 0, "totalResults": 1, "vulnerabilities": [{"cve": cve}]}


def empty_payload() -> dict:
    """Відповідь пошуку без результатів."""
    return {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
