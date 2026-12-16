import json
from pathlib import Path
from typing import List

from logger import setup_logger

log = setup_logger(__name__)


def load_suricata_events(path: str) -> List[dict]:
    """Загружает события Suricata EVE JSON. Возвращает [] при ошибке."""
    p = Path(path)
    if not p.exists():
        log.error("Файл логов не найден: %s", path)
        return []

    events = []
    with p.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as e:
                log.warning("Строка %d: некорректный JSON (%s). Пропущено.", i, e)
    log.info("Загружено событий Suricata: %d", len(events))
    return events
