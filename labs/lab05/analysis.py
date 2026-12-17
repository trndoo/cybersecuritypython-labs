from dataclasses import dataclass

import numpy as np
import pandas as pd
from scipy import stats

# дозволені позначення груп
VALID_GROUPS = ("group-1", "group-2", "group-3", "group-4")

# текст y, який означає ДОЗВОЛЕНИЙ пропуск: порожній рядок або тире "—".
# (Відсутній елемент парсер уже перетворив на "".)
MISSING_Y_MARKERS = ("", "—")

# дата має бути точно у форматі YYYY-MM-DD.
DATE_PATTERN = r"\d{4}-\d{2}-\d{2}"

# мінімальна кількість повних пар для кореляції
MIN_PAIRS = 3


class AnalysisError(Exception):
    """Помилка обчислення або відсутність придатних даних."""


@dataclass
class CleaningResult:
    """Результат очищення: чиста таблиця, відхилені рядки та показники якості."""

    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict


# завдання 2. Очищення


def to_number(text: pd.Series) -> pd.Series:
    # Текст -> число: прибирає пробіли, кому міняє на крапку
    normalized = text.fillna("").astype(str).str.strip().str.replace(",", ".")
    # Не число ("помилка", "—") -> NaN; пропуск від помилки відрізняє в clean_data
    return pd.to_numeric(normalized, errors="coerce")


def _is_good_number(numbers: pd.Series) -> pd.Series:
    # True для скінченних невід'ємних чисел (0 дозволено; NaN, inf, -5 — ні)
    return pd.Series(
        np.isfinite(numbers.to_numpy(dtype=float)), index=numbers.index
    ) & (numbers >= 0)


def clean_data(raw: pd.DataFrame) -> CleaningResult:
    # застосовує правила розділу 3.3 у вказаному порядку.
    raw = raw.reset_index(drop=True)

    # правило 1: обов'язкові поля
    record_id = raw["record_id"].fillna("").astype(str).str.strip()
    date_text = raw["observed_at"].fillna("").astype(str).str.strip()
    group = raw["group"].fillna("").astype(str).str.strip()

    id_ok = record_id != ""
    # format="%Y-%m-%d" + errors="coerce": неіснуюча дата (2026-02-30) -> NaT.
    dates = pd.to_datetime(date_text, format="%Y-%m-%d", errors="coerce")
    date_ok = date_text.str.fullmatch(DATE_PATTERN) & dates.notna()
    group_ok = group.isin(VALID_GROUPS)

    # правило 2: числа x та y
    x_num = to_number(raw["x"])
    x_ok = _is_good_number(x_num)  # x обов'язковий, пропуск x — помилка

    y_text = raw["y"].fillna("").astype(str).str.strip()
    y_missing = y_text.isin(MISSING_Y_MARKERS)  # дозволений пропуск
    y_num = to_number(raw["y"])
    # y придатний, якщо він або дозволено пропущений
    y_ok = y_missing | _is_good_number(y_num)

    # правило 3: причина відхилення
    # np.select бере ПЕРШУ умову, що виконалась, — тому для рядка з кількома
    # проблемами запишеться одна (перша) конкретна причина.
    conditions = [~id_ok, ~date_ok, ~group_ok, ~x_ok, ~y_ok]
    reasons = [
        "порожній record_id",
        "неправильна або неіснуюча дата observed_at",
        "невідома група",
        "x не є скінченним невід'ємним числом",
        "y не є скінченним невід'ємним числом і не є дозволеним пропуском",
    ]
    reason = pd.Series(np.select(conditions, reasons, default=""), index=raw.index)
    is_rejected = reason != ""

    rejected = raw[is_rejected].copy()
    rejected["reason"] = reason[is_rejected]

    # придатні рядки: беремо первинні службові поля + перетворені значення.
    valid = pd.DataFrame(
        {
            "source_file": raw["source_file"],
            "card_index": raw["card_index"],
            "record_id": record_id,
            "observed_at": dates,
            "group": group,
            "x": x_num,
            # пропуск y залишаємо NaN — НЕ заповнюємо нулем чи середнім.
            "y": y_num.where(~y_missing),
        }
    )[~is_rejected]

    # правило 4: дублікати за record_id
    # рядки вже стоять у порядку page_1 -> page_2, тому keep="first"
    # залишає першу появу. source_file/card_index у ключ НЕ входять.
    clean = valid.drop_duplicates(subset="record_id", keep="first").reset_index(
        drop=True
    )

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": len(valid) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }

    # обов'язкова перевірка балансу: кожна картка кудись потрапила.
    balance = (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    )
    if quality["raw_count"] != balance:
        raise AnalysisError(
            f"Порушено баланс: raw_count={quality['raw_count']}, "
            f"а rejected + duplicate + clean = {balance}"
        )

    if clean.empty:
        raise AnalysisError("Після очищення не залишилось жодного придатного рядка")

    return CleaningResult(
        clean=clean, rejected=rejected.reset_index(drop=True), quality=quality
    )


# завдання 3. Зведення pandas та обчислення NumPy

SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    # Зведення по групах для group_summary.csv
    # Позначаємо y >= T (пропуск NaN дає False)
    data = clean.assign(above=clean["y"] >= threshold)

    summary = (
        data.groupby("group")
        .agg(
            rows=("y", "size"),  # усі рядки групи
            known_y=("y", "count"),  # лише відомі y
            mean_y=("y", "mean"),  # середнє без пропусків
            median_y=("y", "median"),  # медіана без пропусків
            above_count=("above", "sum"),  # скільки y >= T
        )
        .reset_index()
        .sort_values("group")
    )
    # Пропуски = усі рядки - відомі y
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary["above_count"] = summary["above_count"].astype(int)
    return summary[SUMMARY_COLUMNS].reset_index(drop=True)


def numpy_summary(clean: pd.DataFrame) -> dict:
    # Середнє та std для всіх відомих y
    values = clean["y"].dropna().to_numpy(dtype=float)
    # Немає відомих y -> null у JSON
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise AnalysisError("Масив y містить нескінченні значення")

    mean_y = np.mean(values)
    std_y = np.std(values, ddof=0)  # ділимо на N
    # NaN або нескінченність -> помилка
    if not (np.isfinite(mean_y) and np.isfinite(std_y)):
        raise AnalysisError("Середнє або стандартне відхилення не є скінченним числом")

    # float() -> звичайне число Python для JSON
    return {"mean_y": float(mean_y), "std_y": float(std_y)}


# завдання 4. Кореляція Пірсона


def pearson_result(x: pd.Series, y: pd.Series) -> dict:
    # кореляція Пірсона для повних пар (x, y)
    # одна маска -> x і y кожної пари з одного рядка
    mask = x.notna() & y.notna()
    pairs = int(mask.sum())

    # менше 3 пар -> insufficient_data
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}

    xs = x[mask].to_numpy(dtype=float)
    ys = y[mask].to_numpy(dtype=float)

    # сталий стовпець -> constant_input
    if np.all(xs == xs[0]) or np.all(ys == ys[0]):
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    # беремо лише коефіцієнт r
    r = stats.pearsonr(xs, ys).statistic
    if not np.isfinite(r):
        raise AnalysisError("pearsonr повернув нескінченне або невизначене значення")
    return {"pairs": pairs, "r": float(r), "status": "ok"}


def correlation_report(clean: pd.DataFrame) -> dict:
    # кореляція для всього набору і для кожної групи
    by_group = {
        name: pearson_result(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }
    return {
        "overall": pearson_result(clean["x"], clean["y"]),
        "by_group": by_group,
    }


# увесь аналіз разом


@dataclass
class AnalysisResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    group_summary: pd.DataFrame
    summary: dict  # вміст summary.json


def analyze(raw: pd.DataFrame, variant: int, threshold: float) -> AnalysisResult:
    # Повний аналіз без запису на диск
    cleaning = clean_data(raw)
    summary = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": cleaning.quality,
        "numpy_summary": numpy_summary(cleaning.clean),
        "correlation": correlation_report(cleaning.clean),
    }
    return AnalysisResult(
        clean=cleaning.clean,
        rejected=cleaning.rejected,
        group_summary=group_summary(cleaning.clean, threshold),
        summary=summary,
    )
