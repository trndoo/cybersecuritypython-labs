# Лабораторна робота №5 — Прикладні бібліотеки Python для аналізу даних та парсингу

**Варіант 15.** Кібербезпека: вимірювання вебсервісу.

- `x` — кількість запитів за хвилину;
- `y` — час відповіді, мс;
- поріг відбору: `y >= T`, де **T = 500 мс**.

Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER`).

## Встановлення

З кореня репозиторію, в активованому віртуальному середовищі (Python 3.12+):

```bash
pip install -r requirements.txt
```

Нові залежності роботи: `beautifulsoup4`, `numpy`, `pandas`, `scipy`.

## Запуск

```bash
python -m labs.lab05.main --input-dir labs/lab05/data/variant_15 --output-dir labs/lab05/results/run_01
```

Каталог результатів має бути новим або порожнім — інакше програма завершиться
з повідомленням і нічого не перезапише. Для повторного запуску використайте,
наприклад, `labs/lab05/results/run_02`.

## Структура

| Файл | Призначення |
|---|---|
| `main.py` | аргументи командного рядка, порядок виконання, запис файлів, обробка помилок |
| `parsing.py` | HTML → первинні записи (Beautiful Soup, `html.parser`) |
| `analysis.py` | очищення, групові зведення (pandas), середнє та std (NumPy), кореляція (SciPy) |
| `tests/test_pipeline.py` | автоматизовані перевірки pytest |

## Вихідні файли

| Файл | Вміст |
|---|---|
| `clean.csv` | чисті рядки без дублікатів; пропущений `y` — порожня комірка |
| `rejected.csv` | відхилені рядки з первинними полями та колонкою `reason` |
| `group_summary.csv` | зведення за групами: rows, known_y, missing_y, mean_y, median_y, above_count |
| `summary.json` | варіант, поріг, показники якості, середнє/std та результати кореляції |

## Перевірки

```bash
python -m pytest labs/lab05/tests -q
ruff check labs/lab05
ruff format --check labs/lab05
```
