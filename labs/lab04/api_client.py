"""Клієнт NVD CVE API 2.0: формування заголовків і один GET-запит."""

import os
from typing import Any

import requests

# Фіксована адреса API: довільну адресу з командного рядка не приймаємо.
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# (час на встановлення з'єднання, час очікування між порціями даних), секунди.
TIMEOUT = (3.05, 10)


class UnexpectedStatusError(Exception):
    """Сервер відповів без помилки 4xx/5xx, але статус не дорівнює 200.

    Наприклад, 3xx-перенаправлення (ми їх вимикаємо) або 204 No Content.
    """

    def __init__(self, status_code: int) -> None:
        super().__init__(f"неочікуваний HTTP-статус {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повертає HTTP-заголовки запиту до NVD.

    Ключ читається зі змінної середовища NVD_API_KEY саме під час виклику
    (а не під час імпорту модуля). Відсутнє, порожнє або пробільне значення
    означає запит без ключа. Ключ передається у заголовку ``apiKey``,
    а не в URL і не через схему Bearer.
    """
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує один GET-запит до NVD і повертає декодований JSON.

    Винятки не перехоплюються тут, а передаються викликачу (main.py):
      * requests.exceptions.Timeout / ConnectionError — мережеві помилки;
      * requests.exceptions.HTTPError — статус 4xx або 5xx;
      * UnexpectedStatusError — інший статус, ніж 200 (наприклад, 3xx);
      * requests.exceptions.JSONDecodeError — тіло не є коректним JSON.
    Перевірку структури даних виконує analysis.extract_record().
    """
    response = requests.get(
        NVD_URL,
        params={"cveId": cve_id},  # Requests сам закодує параметр у URL
        headers=build_headers(),
        timeout=TIMEOUT,
        allow_redirects=False,  # перенаправлення не приймаємо
    )
    # raise_for_status() піднімає HTTPError лише для 4xx/5xx.
    response.raise_for_status()
    # 3xx (бо перенаправлення вимкнено) та інші 2xx сюди теж можуть дійти.
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
