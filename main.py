from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import logging
import os
from pathlib import Path
import sys
import threading
import time
import webview
from checker import Checker
from config import config


logger = logging.getLogger("lockin")


class Api:
    def __init__(self, window_ref=None):
        self._window_ref = window_ref
        self._emit_lock = threading.Lock()
        self._last_emit_ts = 0.0

    def _emit(self, event_name: str, data: dict, force: bool = False):
        if not self._window_ref:
            return
        with self._emit_lock:
            now = time.monotonic()
            if not force and (now - self._last_emit_ts) < 0.08:
                return
            self._last_emit_ts = now
            try:
                payload = json.dumps(data, ensure_ascii=False)
                script = (
                    f"window.dispatchEvent(new CustomEvent({json.dumps(event_name)}, "
                    f"{{ detail: {payload} }}));"
                )
                self._window_ref.evaluate_js(script)
            except Exception:
                pass

    def run_check(self, port: int = 7897, group: str = "PROXY", mode: str = "direct"):
        proxy_url = f"http://127.0.0.1:{int(port)}"
        checker = Checker(mode=mode, proxy_url=proxy_url)

        self._emit(
            "check-progress",
            {
                "step": "ip",
                "message": f"Получение IP ({mode}, {group})...",
                "progress": 10,
            },
            force=True,
        )

        ip_raw = checker.get_ip_info()
        if ip_raw.get("success"):
            ip_info = {
                "success": True,
                "ip": ip_raw.get("ip"),
                "city": ip_raw.get("city"),
                "country": ip_raw.get("country"),
                "asn": ip_raw.get("org"),
                "latency": ip_raw.get("latency_ms"),
            }
        else:
            raw_error = ip_raw.get("raw_error")
            if raw_error:
                logger.warning("Не удалось получить IP: %s", raw_error)
            ip_info = {
                "success": False,
                "error": ip_raw.get("error", "Не удалось определить IP"),
            }

        self._emit(
            "check-progress",
            {
                "step": "ip_done",
                "message": "IP проверен, проверяю DNS...",
                "progress": 25,
                "ip_info": ip_info,
            },
            force=True,
        )

        self._emit(
            "check-progress",
            {
                "step": "dns",
                "message": "Проверка DNS (через прокси или напрямую)...",
                "progress": 28,
            },
            force=True,
        )

        try:
            dns_raw = checker.check_dns()
        except Exception as e:
            # check_dns() сам не бросает исключения, но run_check не должен падать.
            logger.warning("DNS-проверка не выполнена: %s", type(e).__name__)
            dns_raw = {
                "success": False,
                "status": "Ошибка",
                "mode": "proxy" if mode in ("proxy", "all") else "direct",
                "mode_label": "—",
                "resolver": "—",
                "latency_ms": None,
                "detail": "DNS-проверка не выполнена",
                "error": "DNS-проверка не выполнена",
            }

        if not isinstance(dns_raw, dict):
            dns_raw = {}

        dns_raw_error = dns_raw.get("raw_error")
        if dns_raw_error:
            logger.warning(
                "DNS-проверка (%s): %s",
                dns_raw.get("status") or "Ошибка",
                dns_raw_error,
            )

        dns_info = {
            "success": bool(dns_raw.get("success")),
            "status": dns_raw.get("status")
            or ("OK" if dns_raw.get("success") else "Ошибка"),
            "mode": dns_raw.get("mode"),
            "mode_label": dns_raw.get("mode_label") or "—",
            "resolver": dns_raw.get("resolver") or "—",
            "system_resolver": dns_raw.get("system_resolver"),
            "latency": dns_raw.get("latency_ms"),
            "detail": dns_raw.get("detail")
            or dns_raw.get("error")
            or "Нет данных",
            "error": dns_raw.get("error"),
        }

        self._emit(
            "dns-result",
            {
                "dns_info": dns_info,
                "message": f"DNS: {dns_info['status']}",
                "progress": 38,
            },
            force=True,
        )

        services = list(config.SERVICES)
        total = len(services)
        results_by_id = {}
        completed = 0

        def format_result(res: dict) -> dict:
            # Полный технический текст — только в лог, в UI уходит короткий error.
            raw_error = res.get("raw_error")
            if raw_error:
                logger.warning(
                    "Проверка %s (%s): %s",
                    res.get("name") or res.get("id"),
                    res.get("status_code", 0),
                    raw_error,
                )

            if res.get("success"):
                code = res.get("status_code")
                unlocked = bool(res.get("unlocked"))

                if code == 401:
                    status_str = "Доступен (auth)"
                    badge = "badge-warning"
                elif code == 403:
                    status_str = "Заблокирован / Ограничен"
                    badge = "badge-danger"
                elif code in (200, 204) or unlocked:
                    status_str = "Доступен"
                    badge = "badge-success"
                elif code is None or code == 0:
                    status_str = "Ошибка соединения"
                    badge = "badge-danger"
                else:
                    status_str = f"Статус {code}"
                    badge = "badge-warning"

                return {
                    "id": res.get("id"),
                    "name": res.get("name"),
                    "status": status_str,
                    "badge": badge,
                    "code": code if code is not None else 0,
                    "latency": res.get("latency_ms"),
                    "reason": res.get("explanation"),
                    "unlocked": unlocked,
                }

            return {
                "id": res.get("id"),
                "name": res.get("name"),
                "status": "Ошибка соединения",
                "badge": "badge-danger",
                "code": 0,
                "latency": res.get("latency_ms"),
                "error": res.get("error") or res.get("explanation") or "Ошибка соединения",
                "unlocked": False,
            }

        if total > 0:
            with ThreadPoolExecutor(max_workers=min(6, total)) as pool:
                futures = {pool.submit(checker.check_service, cfg): cfg for cfg in services}
                for future in as_completed(futures):
                    cfg = futures[future]
                    try:
                        raw_res = future.result()
                    except Exception as e:
                        logger.exception(
                            "Сервис %s: необработанная ошибка проверки", cfg.get("id")
                        )
                        raw_res = {
                            "id": cfg.get("id"),
                            "name": cfg.get("name", cfg.get("id")),
                            "success": False,
                            "unlocked": False,
                            "status_code": 0,
                            "latency_ms": None,
                            "error": "Внутренняя ошибка проверки — подробности в логе",
                            "raw_error": f"{type(e).__name__}: {e}",
                        }

                    formatted = format_result(raw_res)
                    results_by_id[formatted["id"]] = formatted
                    completed += 1
                    progress_pct = 40 + int(60 * (completed / total))

                    self._emit(
                        "service-result",
                        {
                            "service": formatted,
                            "progress": progress_pct,
                        },
                        force=(completed == total),
                    )

        ordered_results = [
            results_by_id[cfg["id"]] for cfg in services if cfg["id"] in results_by_id
        ]

        return {
            "ip_info": ip_info,
            "dns_info": dns_info,
            "results": ordered_results,
        }


def resource_path(relative_path: str) -> str:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return str(base / relative_path)


APP_NAME = "LOCK.IN"
DATA_DIR_NAME = "qtw_data"


def app_dir() -> Path:
    """Папка программы: рядом с .exe в сборке, иначе рядом с main.py."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def get_data_dir() -> Path:
    """Рабочая папка вне каталога программы.

    Основной вариант: %LOCALAPPDATA%\\LOCK.IN\\qtw_data, чтобы не мусорить
    рядом с .exe (и не требовать прав на запись в Program Files).
    Если LOCALAPPDATA не задана или папку не удалось создать — .qtw_data
    рядом с программой.
    """
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidate = Path(local_app_data) / APP_NAME / DATA_DIR_NAME
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            return candidate
        except OSError:
            pass

    fallback = app_dir() / ".qtw_data"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--no-sandbox")
    data_dir = Path(os.environ.get("QTWEBENGINE_DATA_PATH") or get_data_dir())
    data_dir.mkdir(parents=True, exist_ok=True)
    os.environ["QTWEBENGINE_DATA_PATH"] = str(data_dir)

    html_path = resource_path(os.path.join("web", "index.html"))
    if not os.path.exists(html_path):
        print(f"[ERROR] Frontend file not found at: {html_path}", file=sys.stderr)
        sys.exit(1)

    html_uri = Path(html_path).resolve().as_uri()
    api = Api()

    window = webview.create_window(
        title="LOCK.IN",
        url=html_uri,
        js_api=api,
        width=1150,
        height=820,
        min_size=(900, 650),
        background_color="#0a0d14",
    )

    api._window_ref = window
    webview.start(gui="qt", debug=False)


if __name__ == "__main__":
    main()