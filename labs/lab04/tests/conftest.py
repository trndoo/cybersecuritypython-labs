"""Спільні фікстури тестів ЛР №4."""

import json

import pytest

from labs.lab04.tests.helpers import SAMPLE_PATH


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Перед кожним тестом: прибрати успадкований ключ і заборонити мережу."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload():
    """Нова копія синтетичної відповіді NVD для кожного тесту."""
    with SAMPLE_PATH.open(encoding="utf-8") as file:
        return json.load(file)
