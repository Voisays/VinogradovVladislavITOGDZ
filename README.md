# Threat Monitor

Автоматизированный мониторинг и реагирование на угрозы.

## Источники данных
- Логи Suricata (`data/suricata_eve.json`)
- VirusTotal API (проверка IP)
- Vulners API (поиск уязвимостей)

## Запуск

```bash
pip install -r requirements.txt
cp .env.example .env
python main.py --logs data/suricata_eve.json --dns-freq-threshold 2
pytest -q
```

## Задание повышенной сложности

### Блок А. Корреляция данных и оценка риска
- IP-адреса из логов Suricata сопоставляются с VirusTotal API.
- Сигнатуры алертов сопоставляются с Vulners API (поиск уязвимостей).
- При отсутствии API-ключей используется имитация по `severity` из логов Suricata.
- Формула оценки риска:
  `score = 0.6 * CVSS + 0.25 * min(vt_malicious, 10) + 0.15 * min(freq/10, 1) * 10`
- Уровни риска:
  - `critical` >= 8.5
  - `high` >= 6.0
  - `medium` >= 3.0
  - `low` < 3.0
- Реагирование:
  - `critical` — имитация блокировки IP + уведомление;
  - `high` — уведомление;
  - `medium` / `low` — запись события в журнал.
- В отчёт сохраняются `risk_score` и `risk_level`.
- Дополнительный график распределения по уровням риска: `output/risk_levels.png`.

### Блок Б. Надёжность и качество кода
- Ключи и настройки вынесены в `.env` (в репозитории только `.env.example`).
- Поддержка CLI-параметров через `argparse`: `--logs`, `--cvss-threshold`, `--dns-freq-threshold`, `--report`.
- Обработка ошибок API (таймауты, HTTP 429/не-200) и повреждённых/отсутствующих логов без аварийного завершения.
- Логирование через модуль `logging` (`output/threat_monitor.log`).
- Автотесты (`tests/`): 3 файла, 5 тестов, запуск `pytest -q`.

### Команды запуска (повышенная сложность)

```bash
python main.py --logs data/suricata_eve.json --dns-freq-threshold 2
pytest -q
```
