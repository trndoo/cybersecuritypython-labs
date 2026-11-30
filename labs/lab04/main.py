"""звіт про CVE з NVD або з локального файла.

Запуск з кореня репозиторію:
    python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
    python -m labs.lab04.main --cve CVE-2021-44228

Коди завершення: 0 — звіт сформовано; 1 — помилка отримання, читання чи
перевірки даних; 2 — неправильні аргументи або номер варіанта.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

# Шаблон ідентифікатора: CVE-, 4 цифри року, дефіс, щонайменше 4 цифри.
# [0-9] замість \d, бо \d пропускає й нелатинські цифри (наприклад, арабські).
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

# Позначка невдалого отримання даних (JSON null теж є можливим вмістом файла).
FAILED = object()


def cve_id_type(value: str) -> str:
    """Тип аргументу --cve: повний збіг із шаблоном, регістр має значення."""
    if CVE_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            f"некоректний ідентифікатор {value!r}; очікується формат CVE-РРРР-NNNN"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE у NVD і застосування правила варіанта.",
    )
    parser.add_argument(
        "--cve", required=True, type=cve_id_type, help="ідентифікатор CVE"
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="локальний JSON-файл із відповіддю NVD (без мережевого запиту)",
    )
    return parser


def load_response(path: Path | str) -> Any:
    """Читає UTF-8 JSON-файл із відповіддю NVD і повертає декодований об'єкт.

    Може підняти OSError (файл недоступний), UnicodeDecodeError (не UTF-8)
    або json.JSONDecodeError (некоректний JSON).
    """
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text)


def is_valid_variant(value: Any) -> bool:
    """Номер варіанта — ціле число (15), але не bool."""
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


def error(message: str) -> None:
    """Виводить повідомлення про помилку у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


def get_payload(args: argparse.Namespace) -> Any:
    """Отримує відповідь із файла або з NVD; у разі помилки повертає FAILED.

    Повідомлення не містять ключа, заголовків, тексту мережевого винятку
    чи тіла помилкової відповіді.
    """
    # Локальний режим: читаємо файл і НЕ звертаємося до мережі.
    if args.input is not None:
        try:
            return load_response(args.input)
        except UnicodeDecodeError:
            error(f"файл {args.input} не є текстом у кодуванні UTF-8")
        except json.JSONDecodeError as exc:
            error(f"файл {args.input} містить некоректний JSON (рядок {exc.lineno})")
        except OSError:
            error(f"не вдалося прочитати файл {args.input}")
        return FAILED

    # Мережевий режим. Порядок except важливий: Timeout перевіряємо раніше
    # за ConnectionError, а загальний RequestException — останнім.
    try:
        return api_client.fetch_response(args.cve)
    except requests.exceptions.Timeout:
        error("перевищено час очікування відповіді від NVD")
    except requests.exceptions.ConnectionError:
        error("не вдалося з'єднатися з NVD")
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        error(f"NVD повернув HTTP-помилку, статус {status}")
    except api_client.UnexpectedStatusError as exc:
        error(f"NVD повернув неочікуваний HTTP-статус {exc.status_code}")
    except requests.exceptions.JSONDecodeError:
        error("відповідь NVD не є коректним JSON")
    except requests.exceptions.RequestException:
        error("запит до NVD не вдалося виконати")
    return FAILED


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI. Повертає код завершення (0, 1 або 2)."""
    if not is_valid_variant(VARIANT_NUMBER):
        error("shared.student.VARIANT_NUMBER має бути цілим числом від 1 до 15")
        return 2
    if VARIANT_NUMBER != analysis.VARIANT:
        error(f"ця програма реалізує правило лише для варіанта {analysis.VARIANT}")
        return 2

    # За неправильних аргументів argparse сам друкує повідомлення у stderr
    # і піднімає SystemExit(2).
    args = build_parser().parse_args(argv)

    # Отримання даних (файл або NVD).
    payload = get_payload(args)
    if payload is FAILED:
        return 1

    # Перевірка структури і застосування правила варіанта.
    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        error(f"некоректна структура даних NVD: {exc}")
        return 1

    # Звіт — у stdout; ensure_ascii=False зберігає кирилицю як є.
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
