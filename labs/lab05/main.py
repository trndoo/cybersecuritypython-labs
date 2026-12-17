import argparse
import json
import sys
from pathlib import Path

from labs.lab05.analysis import AnalysisError, AnalysisResult, analyze
from labs.lab05.parsing import PageStructureError, load_raw_table
from shared.student import VARIANT_NUMBER

THRESHOLDS = {15: 500}  # Кібербезпека: час відповіді вебсервісу, мс

OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="ЛР5: HTML-сторінки -> очищені дані та аналітичний звіт"
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help="каталог з page_1.html і page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="новий або порожній каталог результатів",
    )
    return parser.parse_args(argv)


# захист попередніх результатів: каталог має бути новим або порожнім
def check_output_dir(output_dir: Path) -> None:
    if output_dir.exists():
        if not output_dir.is_dir():
            raise FileExistsError(f"{output_dir} існує і не є каталогом")
        if any(output_dir.iterdir()):
            raise FileExistsError(
                f"Каталог результатів {output_dir} непорожній — виберіть новий "
                "або порожній каталог (наприклад, results/run_02)"
            )


def write_outputs(result: AnalysisResult, output_dir: Path) -> None:
    # записує чотири вихідні файли
    output_dir.mkdir(parents=True, exist_ok=True)

    clean = result.clean.copy()
    # дату записуємо точно як YYYY-MM-DD; пропущений y (NaN) -> порожньо
    clean["observed_at"] = clean["observed_at"].dt.strftime("%Y-%m-%d")
    clean.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")

    # порожній rejected.csv матиме заголовки (стовпці в DataFrame є).
    result.rejected.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
    result.group_summary.to_csv(
        output_dir / "group_summary.csv", index=False, encoding="utf-8"
    )

    # allow_nan=False: якщо раптом трапиться NaN/inf — буде помилка, а не
    # некоректний JSON. ensure_ascii=False зберігає кирилицю читабельною.
    text = json.dumps(result.summary, ensure_ascii=False, indent=2, allow_nan=False)
    (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    # повертає код завершення: 0 — успіх, 1 — помилка
    args = parse_args(argv)

    if VARIANT_NUMBER not in THRESHOLDS:
        print(f"Помилка: невідомий номер варіанта {VARIANT_NUMBER}", file=sys.stderr)
        return 1
    threshold = THRESHOLDS[VARIANT_NUMBER]

    # 1. читає, перевіряє та аналізує ВСІ дані — без запису файлів.
    try:
        check_output_dir(args.output_dir)
        raw = load_raw_table(args.input_dir)
        result = analyze(raw, VARIANT_NUMBER, threshold)
    except FileNotFoundError as error:
        print(f"Помилка: файл не знайдено: {error.filename}", file=sys.stderr)
        return 1
    except FileExistsError as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        print(f"Помилка: файл у {args.input_dir} не є коректним UTF-8", file=sys.stderr)
        return 1
    except PageStructureError as error:
        print(f"Помилка структури сторінки: {error}", file=sys.stderr)
        return 1
    except AnalysisError as error:
        print(f"Помилка аналізу: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Помилка читання: {error}", file=sys.stderr)
        return 1

    # 2. записує результати.
    try:
        write_outputs(result, args.output_dir)
    except (OSError, ValueError) as error:
        print(
            f"Помилка запису в {args.output_dir}: {error}. Результат неповний.",
            file=sys.stderr,
        )
        return 1

    # 3. повідомлення про успіх — тільки після запису всіх файлів.
    quality = result.summary["quality"]
    print(f"Варіант {VARIANT_NUMBER}, поріг T = {threshold}")
    print(
        f"Карток: {quality['raw_count']}, відхилено: {quality['rejected_count']}, "
        f"дублікатів: {quality['duplicate_count']}, чистих: {quality['clean_count']}, "
        f"пропусків y: {quality['missing_y_count']}"
    )
    print(f"Готово. Файли {', '.join(OUTPUT_FILES)} записано в {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
