import requests
from typing import List

from logger import setup_logger

log = setup_logger(__name__)
VULNERS_URL = "https://vulners.com/api/v3/search/lucene/"


def search_vulns(query: str, api_key: str, limit: int = 5, timeout: int = 10) -> List[dict]:
    """Ищет уязвимости по строке (например, 'openssh'). Возвращает [] при ошибке."""
    if not api_key:
        log.warning("Vulners API key не задан — пропускаю поиск '%s'", query)
        return []

    headers = {"X-Api-Key": api_key, "Content-Type": "application/json"}
    body = {"query": query, "size": limit}
    try:
        r = requests.post(VULNERS_URL, json=body, headers=headers, timeout=timeout)
        if r.status_code == 429:
            log.warning("Vulners: превышен лимит запросов (429)")
            return []
        if r.status_code != 200:
            log.warning("Vulners: HTTP %s для '%s'", r.status_code, query)
            return []

        hits = r.json().get("data", {}).get("search", [])
        results = []
        for h in hits:
            src = h.get("_source", {})
            results.append({
                "id": src.get("id", ""),
                "title": src.get("title", ""),
                "cvss": float(src.get("cvss", {}).get("score", 0.0) or 0.0),
            })
        return results
    except requests.RequestException as e:
        log.error("Vulners: ошибка запроса для '%s': %s", query, e)
        return []
