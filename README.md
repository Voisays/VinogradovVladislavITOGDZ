# Monitor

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
