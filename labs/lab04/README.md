# ЛР №4. Інтеграція з NVD API та автоматизоване тестування

Консольна утиліта шукає запис CVE у National Vulnerability Database (NVD CVE API 2.0),
застосовує правило варіанта до оцінки CVSS v3.1 і друкує JSON-звіт.

## Варіант

Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER`).

- Варіант: **15**
- Правило: `score >= 8.0` і `cvssData.attackComplexity == "HIGH"` в одній вибраній оцінці

## Встановлення

З кореня репозиторію, в активованому віртуальному середовищі (Python 3.12+):

```bash
pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі, синтетичний запис):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Запит до NVD (лише поодинокі ручні запити):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Необов'язковий ключ API передається через змінну середовища (у файли його не зберігати):

```bash
export NVD_API_KEY="..."        # Linux/macOS
$env:NVD_API_KEY = "..."        # Windows PowerShell
```

Коди завершення: `0` — звіт сформовано (зокрема `not_found`, `insufficient_data`);
`1` — помилка отримання, читання чи перевірки даних; `2` — неправильні аргументи або
номер варіанта.

## Формат звіту

| Ключ | Значення |
|---|---|
| `cve_id` | запитаний ідентифікатор |
| `variant` | номер варіанта |
| `description` | англійський опис або `null` |
| `vuln_status` | статус NVD або `null` |
| `cvss_version` | `"3.1"` або `null` |
| `score` | вибрана оцінка (`baseScore`) або `null` |
| `score_source` | джерело вибраної оцінки або `null` |
| `vector` | `vectorString` вибраної оцінки або `null` |
| `rule` | `{threshold, field, expected}` варіанта |
| `observed` | значення `rule.field` у вибраній оцінці або `null` |
| `decision` | `not_found`, `rejected`, `insufficient_data`, `review` або `other` |

Вибір оцінки: перша з `type="Primary"` у `metrics.cvssMetricV31`, інакше перша у списку.

## Структура

- `api_client.py` — заголовки (`build_headers`) і один GET-запит (`fetch_response`);
- `analysis.py` — перевірка відповіді (`extract_record`) і правило варіанта (`build_report`);
- `main.py` — аргументи, читання файла (`load_response`), повідомлення, коди завершення;
- `data/nvd_sample.json` — синтетичний запис `CVE-2099-10001`;
- `tests/` — тести аналізу, клієнта та CLI (без справжніх мережевих запитів).

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```