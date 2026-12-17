from pathlib import Path

import pandas as pd
from bs4 import BeautifulSoup

# файли, які читаємо, і порядок читання (важливий для пошуку дублікатів:
# "перша поява" — спочатку page_1.html, потім page_2.html).
PAGE_FILES = ("page_1.html", "page_2.html")

# CSS-селектори. Шукаємо картки ЛИШЕ всередині main#measurements

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"

# порядок стовпців первинної таблиці.
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


# помилка: на сторінці немає контейнера або карток
class PageStructureError(ValueError):
    pass


def _field_text(card, selector: str) -> str:
    # текст елемента в картці або "", якщо елемента немає
    element = card.select_one(selector)
    if element is None:  # немає збігу -> None
        return ""
    return element.get_text(" ", strip=True)  # без пробілів на краях


def parse_page(html: str, source_file: str) -> list[dict]:
    # HTML -> первинні записи (x і y лишаються текстом)
    soup = BeautifulSoup(html, "html.parser")

    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"{source_file}: не знайдено контейнер {CONTAINER_SELECTOR}"
        )

    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток {CARD_SELECTOR}"
        )

    records = []
    # номер картки у файлі з 1
    for card_index, card in enumerate(cards, start=1):
        # усі поля беремо з однієї картки
        time_element = card.select_one("time")
        observed_at = "" if time_element is None else time_element.get("datetime", "")

        records.append(
            {
                "source_file": source_file,
                "card_index": card_index,
                "record_id": card.get("data-id", "").strip(),  # ID з data-id
                "observed_at": observed_at.strip(),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records


def load_raw_table(input_dir: Path) -> pd.DataFrame:
    # читаємо обидві сторінки; помилки обробляє main.py
    records: list[dict] = []
    for file_name in PAGE_FILES:
        path = Path(input_dir) / file_name
        html = path.read_text(encoding="utf-8")
        records.extend(parse_page(html, file_name))

    # кожен словник стає рядком таблиці
    return pd.DataFrame(records, columns=RAW_COLUMNS)
