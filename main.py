import argparse
import sys

from analysis.analyzer import analyze
from config import get_config
from logger import setup_logger
from reports.report import plot_risk_levels, plot_top_ips, save_report
from sources.suricata_logs import load_suricata_events

log = setup_logger("threat_monitor")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Автоматизированный мониторинг и реагирование на угрозы")
    p.add_argument("--logs", help="Путь к логам Suricata EVE JSON")
    p.add_argument("--cvss-threshold", type=float, help="Порог CVSS")
    p.add_argument("--dns-freq-threshold", type=int, help="Порог частоты DNS/событий")
    p.add_argument("--report", help="Путь к JSON-отчёту")
    return p


def react(threat: dict) -> None:
    """Имитация реагирования в зависимости от уровня риска."""
    level = threat["risk_level"]
    indicator = threat["indicator"]

    if level == "critical":
        log.critical("КРИТИЧЕСКАЯ УГРОЗА: %s (score=%.2f). Имитация блокировки IP + уведомление.",
                     indicator, threat["risk_score"])
    elif level == "high":
        log.warning("ВЫСОКАЯ УГРОЗА: %s (score=%.2f). Отправка уведомления.",
                    indicator, threat["risk_score"])
    elif level == "medium":
        log.info("Средняя угроза: %s (score=%.2f). Запись в журнал.",
                 indicator, threat["risk_score"])
    else:
        log.info("Низкая угроза: %s (score=%.2f).", indicator, threat["risk_score"])


def main() -> int:
    args = build_parser().parse_args()
    cfg = get_config()

    if args.logs:
        cfg.suricata_log_path = args.logs
    if args.cvss_threshold is not None:
        cfg.cvss_threshold = args.cvss_threshold
    if args.dns_freq_threshold is not None:
        cfg.dns_freq_threshold = args.dns_freq_threshold
    if args.report:
        cfg.report_path = args.report

    cfg.ensure_dirs()

    try:
        events = load_suricata_events(cfg.suricata_log_path)
        if not events:
            log.error("Нет данных для анализа — выходим.")
            return 1

        threats = analyze(events, cfg)

        for t in threats:
            react(t)

        save_report(threats, cfg.report_path)
        plot_top_ips(threats, cfg.graph_top_ips)
        plot_risk_levels(threats, cfg.graph_risk_levels)
        log.info("Готово. Угроз: %d", len(threats))
        return 0
    except Exception as e:  # noqa: BLE001
        log.exception("Критическая ошибка: %s", e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
