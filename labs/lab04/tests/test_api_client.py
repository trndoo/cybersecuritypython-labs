"""Тести HTTP-клієнта: підмінюємо requests.get, а клієнт викликаємо справжній."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client
from labs.lab04.tests.helpers import CVE_ID, empty_payload, make_payload

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def make_response(status_code: int = 200, payload=None) -> Mock:
    """Двійник requests.Response з успішним raise_for_status()."""
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    return response


def install_get(monkeypatch, response=None, side_effect=None) -> Mock:
    """Підміняє requests.get там, де його шукає api_client."""
    fake_get = Mock(return_value=response, side_effect=side_effect)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    return fake_get


# --- Заголовки ---


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_fake_key_are_stripped(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key",
    }


@pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
def test_blank_key_means_no_key(monkeypatch, blank):
    monkeypatch.setenv("NVD_API_KEY", blank)
    assert api_client.build_headers() == {"Accept": "application/json"}


# --- Успішний запит ---


def test_fetch_uses_expected_request(monkeypatch):
    payload = empty_payload()
    response = make_response(payload=payload)
    fake_get = install_get(monkeypatch, response)

    assert api_client.fetch_response(CVE_ID) == payload
    fake_get.assert_called_once_with(
        URL,
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_key_in_header_not_url(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-test-key")
    fake_get = install_get(monkeypatch, make_response(payload=make_payload()))

    api_client.fetch_response(CVE_ID)
    _, kwargs = fake_get.call_args
    assert kwargs["headers"]["apiKey"] == "fake-test-key"
    assert kwargs["params"] == {"cveId": CVE_ID}
    assert "fake-test-key" not in fake_get.call_args.args[0]


# --- Помилки ---


@pytest.mark.parametrize(
    "exc",
    [
        requests.exceptions.ConnectionError("no route"),
        requests.exceptions.ConnectTimeout("connect timeout"),
        requests.exceptions.ReadTimeout("read timeout"),
    ],
)
def test_network_errors_propagate(monkeypatch, exc):
    install_get(monkeypatch, side_effect=exc)
    with pytest.raises(type(exc)):
        api_client.fetch_response(CVE_ID)


@pytest.mark.parametrize("status", [404, 500, 503])
def test_http_error_propagates(monkeypatch, status):
    response = make_response(status_code=status)
    # Mock не має логіки справжнього raise_for_status(): задаємо виняток явно.
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        response=response
    )
    install_get(monkeypatch, response)

    with pytest.raises(requests.exceptions.HTTPError) as exc_info:
        api_client.fetch_response(CVE_ID)
    assert exc_info.value.response.status_code == status
    response.json.assert_not_called()


@pytest.mark.parametrize("status", [204, 301, 302])
def test_non_200_status_raises(monkeypatch, status):
    install_get(monkeypatch, make_response(status_code=status))
    with pytest.raises(api_client.UnexpectedStatusError) as exc_info:
        api_client.fetch_response(CVE_ID)
    assert exc_info.value.status_code == status


def test_invalid_json_propagates(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    install_get(monkeypatch, response)
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)


def test_real_network_is_blocked():
    # Перевірка самої фікстури isolated_environment: справжній запит неможливий.
    with pytest.raises(AttributeError):
        api_client.fetch_response(CVE_ID)
