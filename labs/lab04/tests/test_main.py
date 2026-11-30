"""Тести командного інтерфейсу (main.py) з capsys, tmp_path і monkeypatch."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main
from labs.lab04.tests.helpers import CVE_ID, SAMPLE_PATH, empty_payload, make_payload

EXPECTED_VARIANT_15 = {
    "cve_id": "CVE-2099-10001",
    "variant": 15,
    "description": "Synthetic vulnerability for offline API testing.",
    "vuln_status": "Analyzed",
    "cvss_version": "3.1",
    "score": 9.8,
    "score_source": "nvd@nist.gov",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "rule": {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
    "observed": "LOW",
    "decision": "other",
}


def forbid_fetch(*args, **kwargs):
    """Двійник, який падає, якщо програма спробує піти в мережу."""
    raise AssertionError("у локальному режимі мережевий запит не дозволено")


@pytest.fixture
def variant(monkeypatch):
    """Фіксує номер варіанта в модулі main."""

    def set_variant(value):
        monkeypatch.setattr(main, "VARIANT_NUMBER", value)

    set_variant(15)
    return set_variant


def write_json(tmp_path, payload) -> str:
    """Записує payload у тимчасовий файл (tmp_path) і повертає шлях."""
    path = tmp_path / "response.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


# локальний режим


def test_local_run_prints_report(monkeypatch, capsys, variant):
    # локальний режим: звіт з файла, мережа заборонена (forbid_fetch).
    monkeypatch.setattr(api_client, "fetch_response", forbid_fetch)

    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()  # окремо stdout і stderr

    assert code == 0
    assert json.loads(captured.out) == EXPECTED_VARIANT_15
    assert captured.err == ""


def test_local_run_review(monkeypatch, tmp_path, capsys, variant):
    # attackComplexity = "HIGH" -> review.
    monkeypatch.setattr(api_client, "fetch_response", forbid_fetch)
    path = write_json(tmp_path, make_payload(attackComplexity="HIGH"))

    assert main.main(["--cve", CVE_ID, "--input", path]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


def test_local_not_found_is_success(tmp_path, capsys, variant):
    # порожній результат пошуку — це звіт not_found з кодом 0, а не помилка.
    path = write_json(tmp_path, empty_payload())
    assert main.main(["--cve", CVE_ID, "--input", path]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_output_keeps_non_ascii(tmp_path, capsys, variant):
    # кирилиця у звіті не перетворюється на \uXXXX.
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "en", "value": "Тест ✓"}
    ]
    path = write_json(tmp_path, payload)
    assert main.main(["--cve", CVE_ID, "--input", path]) == 0
    assert "Тест ✓" in capsys.readouterr().out  # ensure_ascii=False


def test_missing_file(tmp_path, capsys, variant):
    # Файла немає -> код 1, повідомлення в stderr, без трасування стека.
    code = main.main(["--cve", CVE_ID, "--input", str(tmp_path / "missing.json")])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "не вдалося прочитати файл" in captured.err
    assert "Traceback" not in captured.err


def test_invalid_json_file(tmp_path, capsys, variant):
    # Обірваний JSON -> код 1.
    path = tmp_path / "broken.json"
    path.write_text('{"vulnerabilities": [', encoding="utf-8")
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "некоректний JSON" in captured.err


def test_non_utf8_file(tmp_path, capsys, variant):
    # Файл у кодуванні cp1251 замість UTF-8 -> код 1.
    path = tmp_path / "cp1251.json"
    path.write_bytes('{"a": "тест"}'.encode("cp1251"))
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    assert "UTF-8" in capsys.readouterr().err


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"foo": 1}, id="no-vulnerabilities"),
        pytest.param(None, id="json-null"),
        pytest.param(make_payload(baseScore="9.8"), id="score-string"),
        pytest.param(make_payload(attackComplexity=None), id="field-null"),
    ],
)
def test_invalid_data_structure(tmp_path, capsys, variant, payload):
    # JSON коректний, але структура не та -> ValueError з analysis -> код 1.
    path = write_json(tmp_path, payload)
    code = main.main(["--cve", CVE_ID, "--input", path])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "некоректна структура даних" in captured.err


def test_cve_mismatch_with_file(capsys, variant):
    # У файлі інший CVE, ніж запитано в --cve -> код 1.
    assert main.main(["--cve", "CVE-2021-44228", "--input", str(SAMPLE_PATH)]) == 1
    assert "не збігається" in capsys.readouterr().err


# аргументи


@pytest.mark.parametrize(
    "argv",
    [
        pytest.param([], id="no-cve"),
        pytest.param(["--cve", "cve-2021-44228"], id="lowercase"),
        pytest.param(["--cve", "CVE-21-44228"], id="short-year"),
        pytest.param(["--cve", "CVE-2021-123"], id="short-number"),
        pytest.param(["--cve", "CVE-2021-44228x"], id="trailing-char"),
        pytest.param(["--cve", " CVE-2021-44228"], id="leading-space"),
        pytest.param(["--cve", "CVE-٢٠٢١-44228"], id="non-ascii-digits"),
    ],
)
def test_invalid_arguments_exit_2(capsys, variant, argv):
    # argparse сам виходить через SystemExit(2) і пише помилку в stderr.
    with pytest.raises(SystemExit) as exc_info:
        main.main(argv)
    assert exc_info.value.code == 2
    assert capsys.readouterr().err != ""


@pytest.mark.parametrize("bad_variant", [0, 16, -3, True, "15", 15.0, None])
def test_invalid_variant_returns_2(capsys, variant, bad_variant):
    # Не ціле число 1–15 (або bool) -> код 2.
    variant(bad_variant)
    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "VARIANT_NUMBER" in captured.err


@pytest.mark.parametrize("other_variant", [1, 8, 14])
def test_other_valid_variant_returns_2(capsys, variant, other_variant):
    # Коректний номер, але правило реалізовано лише для 15 -> код 2.
    variant(other_variant)
    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "лише для варіанта 15" in captured.err


# Мережевий режим: підмінюємо функцію клієнта (взаємодія модулів)


def test_network_mode_uses_client(monkeypatch, capsys, variant, sample_payload):
    # Без --input main викликає api_client.fetch_response
    fake_fetch = Mock(return_value=sample_payload)
    monkeypatch.setattr(api_client, "fetch_response", fake_fetch)

    assert main.main(["--cve", CVE_ID]) == 0
    fake_fetch.assert_called_once_with(CVE_ID)
    assert json.loads(capsys.readouterr().out) == EXPECTED_VARIANT_15


def _http_error(status: int) -> requests.exceptions.HTTPError:
    """HTTPError з відповіддю, що має заданий статус."""
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret body text", response=response)


@pytest.mark.parametrize(
    ("exc", "message"),
    [
        (requests.exceptions.ConnectTimeout("t"), "час очікування"),
        (requests.exceptions.ReadTimeout("t"), "час очікування"),
        (requests.exceptions.ConnectionError("c"), "з'єднатися"),
        (_http_error(404), "статус 404"),
        (_http_error(503), "статус 503"),
        (api_client.UnexpectedStatusError(301), "неочікуваний HTTP-статус 301"),
        (requests.exceptions.JSONDecodeError("Invalid", "{", 1), "не є коректним JSON"),
        (requests.exceptions.TooManyRedirects("r"), "не вдалося виконати"),
    ],
)
def test_network_errors_exit_1(monkeypatch, capsys, variant, exc, message):
    # Кожна мережева помилка -> код 1 і своє повідомлення.
    monkeypatch.setenv("NVD_API_KEY", "fake-secret-key")
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=exc))

    code = main.main(["--cve", CVE_ID])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert message in captured.err
    # Не виводимо ключ, текст винятку чи трасування стека.
    assert "fake-secret-key" not in captured.err
    assert "secret body text" not in captured.err
    assert "Traceback" not in captured.err


def test_http_404_is_not_not_found(monkeypatch, capsys, variant):
    # HTTP 404 — помилка запиту.
    monkeypatch.setattr(
        api_client, "fetch_response", Mock(side_effect=_http_error(404))
    )
    assert main.main(["--cve", CVE_ID]) == 1
    assert "not_found" not in capsys.readouterr().out
