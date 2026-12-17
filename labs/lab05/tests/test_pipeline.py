import pandas as pd
import pytest

from labs.lab05.analysis import (
    clean_data,
    group_summary,
    numpy_summary,
    pearson_result,
)
from labs.lab05.parsing import parse_page


def make_card(record_id="T-001", date="2026-10-19", group="group-1", x="1", y="10"):
    # будує HTML однієї картки у форматі сторінок варіанта
    return f"""
    <article class="measurement" data-id="{record_id}">
      <h2>Observation <span>1</span></h2>
      <time datetime="{date}">Date: {date}</time>
      <span class="group"> {group} </span>
      <span class="x"> {x} </span>
      <span class="y"> {y} </span>
    </article>"""


def make_page(*cards: str) -> str:
    # сторінка з елементом поза контейнером, який НЕ має стати записом
    return (
        "<html><body>"
        '<aside><span class="y">999999</span>Це не запис.</aside>'
        f'<main id="measurements">{"".join(cards)}</main>'
        "</body></html>"
    )


def make_raw(rows: list[dict]) -> pd.DataFrame:
    # первинна таблиця з мінімальним набором полів (рядкові x та y)
    base = {
        "source_file": "page_1.html",
        "observed_at": "2026-10-19",
        "group": "group-1",
    }
    records = []
    for index, row in enumerate(rows, start=1):
        record = {**base, "card_index": index, "record_id": f"T-{index:03d}"}
        record.update(row)
        records.append(record)
    return pd.DataFrame(records)


# Розбір HTML


def test_parse_keeps_card_in_container_and_skips_outside_element():
    records = parse_page(make_page(make_card(y="12,5")), "page_1.html")

    assert len(records) == 1  # aside з 999999 пропущено
    assert records[0] == {
        "source_file": "page_1.html",
        "card_index": 1,
        "record_id": "T-001",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": "1",
        "y": "12,5",  # у первинній таблиці y залишається рядком із комою
    }


# очищення


def test_cleaning_comma_missing_and_bad_y():
    raw = make_raw(
        [
            {"x": "1", "y": "12,5"},  # десяткова кома -> 12.5
            {"x": "2", "y": "—"},  # дозволений пропуск -> рядок зберігається
            {"x": "3", "y": "abc"},  # помилка -> рядок відхиляється
        ]
    )
    result = clean_data(raw)

    assert result.clean["y"].iloc[0] == pytest.approx(12.5)
    assert result.clean["record_id"].tolist() == ["T-001", "T-002"]
    assert pd.isna(result.clean["y"].iloc[1])
    assert result.rejected["record_id"].tolist() == ["T-003"]
    assert result.rejected["reason"].iloc[0] != ""
    assert result.quality["missing_y_count"] == 1


# повторення ID


def test_duplicate_id_keeps_first_valid_record():
    raw = make_raw(
        [
            {"record_id": "D-1", "x": "1", "y": "10"},
            {"record_id": "D-1", "x": "999", "y": "999", "source_file": "page_2.html"},
            {"record_id": "D-2", "x": "2", "y": "20"},
        ]
    )
    result = clean_data(raw)

    first = result.clean[result.clean["record_id"] == "D-1"].iloc[0]
    assert first["x"] == 1
    assert first["source_file"] == "page_1.html"
    assert result.quality == {
        "raw_count": 3,
        "rejected_count": 0,
        "duplicate_count": 1,
        "clean_count": 2,
        "missing_y_count": 0,
    }


# контрольний приклад розділу 6.2


def test_control_example_from_section_6_2():
    raw = make_raw(
        [
            {"x": "1", "y": "10"},
            {"x": "2", "y": ""},
            {"x": "3", "y": "30"},
        ]
    )
    clean = clean_data(raw).clean

    summary = group_summary(clean, threshold=30)
    row = summary.iloc[0]
    assert row["group"] == "group-1"
    assert row["rows"] == 3
    assert row["known_y"] == 2
    assert row["missing_y"] == 1
    assert row["mean_y"] == pytest.approx(20)
    assert row["median_y"] == pytest.approx(20)
    assert row["above_count"] == 1  # y = 30 досягає порога (>=)

    assert numpy_summary(clean) == {
        "mean_y": pytest.approx(20.0),
        "std_y": pytest.approx(10.0),
    }
    assert pearson_result(clean["x"], clean["y"]) == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


# кореляція


def test_perfect_negative_correlation():
    result = pearson_result(pd.Series([1, 2, 3]), pd.Series([3, 2, 1]))
    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1.0)
