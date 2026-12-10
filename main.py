from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import logging
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Dict, List, Optional

import webview

from checker import Checker
from config import config


logger = logging.getLogger("lockin")

APP_NAME = "LOCK.IN"
APP_USER_MODEL_ID = "LOCK.IN.IPInspector"
DATA_DIR_NAME = "qtw_data"
ICON_FILENAME = "app.ico"


class Api:
    def __init__(self, window_ref=None):
        self._window_ref = window_ref
        self._emit_lock = threading.Lock()
        self._last_emit_ts = 0.0
        # Активная проверка: нужна, чтобы перед новым запуском закрыть
        # сессии предыдущего и не оставить сокеты на старом маршруте TUN.
        self._check_lock = threading.Lock()
        self._active_checker: Optional[Checker] = None

    def _emit(
        self,
        event_name: str,
        data: dict,
        force: bool = False,
        run_id: str = "",
    ):
        if not self._window_ref:
            return
        payload_data = dict(data)
        if run_id:
            # UI отбрасывает события опоздавшего предыдущего запуска.
            payload_data["run_id"] = run_id
        with self._emit_lock:
            now = time.monotonic()
            if not force and (now - self._last_emit_ts) < 0.08:
                return
            self._last_emit_ts = now
            try:
                payload = json.dumps(payload_data, ensure_ascii=False, default=str)
                script = (
                    f"window.dispatchEvent(new CustomEvent({json.dumps(event_name)}, "
                    f"{{ detail: {payload} }}));"
                )
                self._window_ref.evaluate_js(script)
            except Exception:
                logger.debug("Не удалось отправить событие %s в UI", event_name)

    @staticmethod
    def _fatal_summary(message: str) -> Dict[str, Any]:
        return {
            "level": "error",
            "ok": False,
            "title": "Проверка не выполнена",
            "message": message,
            "detail": message,
            "errors": [{"kind": "fatal", "text": message}],
            "warnings": [],
        }

    @staticmethod
    def _build_summary(
        ip_info: Dict[str, Any],
        dns_info: Dict[str, Any],
        results: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Короткая сводка для плашки в верхней части окна."""
        errors: List[Dict[str, str]] = []
        warnings: List[Dict[str, str]] = []

        if not ip_info.get("success"):
            errors.append(
                {
                    "kind": "ip",
                    "text": f"IP: {ip_info.get('error') or 'не удалось определить'}",
                }
            )

        dns_status = dns_info.get("status") or ""
        if dns_info.get("success") is False:
            errors.append(
                {
                    "kind": "dns",
                    "text": "DNS: "
                    + (
                        dns_info.get("detail")
                        or dns_info.get("error")
                        or "ошибка проверки"
                    ),
                }
            )
        elif dns_status == Checker.DNS_STATUS_LEAK:
            warnings.append(
                {
                    "kind": "dns",
                    "text": "DNS: "
                    + (dns_info.get("detail") or "возможна утечка DNS"),
                }
            )

        service_failures: List[tuple[str, str]] = []
        blocked_services: List[str] = []
        for item in results:
            if item.get("badge") != "badge-danger":
                continue
            name = str(item.get("name") or item.get("id") or "Сервис")
            if item.get("code"):
                blocked_services.append(name)
            else:
                service_failures.append(
                    (name, str(item.get("error") or "ошибка соединения"))
                )

        if service_failures:
            total_services = len(results)
            failed_names = [name for name, _ in service_failures]
            unique_errors = {text for _, text in service_failures}
            if len(unique_errors) == 1:
                reason = next(iter(unique_errors))
            else:
                reason = "; ".join(
                    f"{name}: {text}" for name, text in service_failures[:2]
                )
                if len(service_failures) > 2:
                    reason += f"; и ещё {len(service_failures) - 2}"

            if len(service_failures) == total_services and total_services > 0:
                text = (
                    f"Сервисы: {len(service_failures)} из {total_services} "
                    f"недоступны — {reason}"
                )
            else:
                text = f"Сервисы: {', '.join(failed_names)} — {reason}"
            errors.append({"kind": "services", "text": text})

        if blocked_services:
            warnings.append(
                {
                    "kind": "services",
                    "text": "Заблокированы: " + ", ".join(blocked_services),
                }
            )

        if errors:
            level = "error"
            title = "Проверка завершилась с ошибкой"
        elif warnings:
            level = "warning"
            title = "Проверка завершена с замечаниями"
        else:
            level = "ok"
            title = "Проверка успешно завершена"

        detail_parts = [item["text"] for item in errors + warnings]
        detail = " · ".join(detail_parts) or "Все проверки прошли успешно"

        return {
            "level": level,
            "ok": not errors,
            "title": title,
            "message": title,
            "detail": detail,
            "errors": errors,
            "warnings": warnings,
        }

    def run_check(
        self,
        port: int = 7897,
        group: str = "PROXY",
        mode: str = "direct",
        run_token: str = "",
    ):
        """Точка входа из UI. Никогда не отдаёт сырой трейсбэк в интерфейс.

        run_token приходит из интерфейса и уходит обратно в каждом событии,
        чтобы UI мог отбросить опоздавшие события предыдущего запуска.
        """
        token = str(run_token or "")
        checker: Optional[Checker] = None
        try:
            _proxy_port, proxy_url, mode = self._prepare_target(port, mode)
            checker = Checker(mode=mode, proxy_url=proxy_url)
            self._activate_checker(checker)
            return self._run_check(checker, group, mode, token)
        except Exception:
            logger.exception("Проверка прервана необработанной ошибкой")
            message = (
                "Проверка не выполнена из-за внутренней ошибки — "
                "подробности в логе приложения"
            )
            summary = self._fatal_summary(message)
            self._emit(
                "check-finished",
                {"summary": summary},
                force=True,
                run_id=token,
            )
            return {
                "run_id": token,
                "ip_info": {"success": False, "error": message},
                "dns_info": {
                    "success": False,
                    "status": Checker.DNS_STATUS_ERROR,
                    "mode": mode,
                    "mode_label": "—",
                    "resolver": "—",
                    "latency": None,
                    "detail": message,
                    "error": message,
                },
                "results": [],
                "summary": summary,
            }
        finally:
            if checker is not None:
                self._deactivate_checker(checker)

    @staticmethod
    def _prepare_target(port, mode):
        try:
            proxy_port = int(port)
        except (TypeError, ValueError):
            proxy_port = 7897
        proxy_port = max(1, min(65535, proxy_port))
        if mode not in ("direct", "proxy", "all"):
            mode = "direct"
        return proxy_port, f"http://127.0.0.1:{proxy_port}", mode

    def _activate_checker(self, checker: Checker) -> None:
        """Закрывает сессии предыдущего запуска перед новым.

        Так в окне не остаётся keep-alive сокетов, установленных на старом
        маршруте TUN: новая проверка начинает с чистого сетевого состояния.
        """
        with self._check_lock:
            previous = self._active_checker
            self._active_checker = checker
        if previous is not None and previous is not checker:
            previous.close()

    def _deactivate_checker(self, checker: Checker) -> None:
        with self._check_lock:
            if self._active_checker is checker:
                self._active_checker = None
        checker.close()

    def cancel_check(self) -> bool:
        """Закрывает соединения текущей проверки (вызывается из UI)."""
        with self._check_lock:
            checker = self._active_checker
        if checker is None or getattr(checker, "closed", False):
            return False
        checker.close()
        return True

    def shutdown(self) -> None:
        self.cancel_check()

    def _run_check(
        self,
        checker: Checker,
        group: str,
        mode: str,
        run_token: str,
    ):
        self._emit(
            "check-progress",
            {
                "step": "ip",
                "message": f"Получение IP ({mode}, {group})...",
                "progress": 10,
            },
            force=True,
            run_id=run_token,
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
            # Сбой IP виден сразу, не дожидаясь конца всей проверки.
            self._emit(
                "check-alert",
                {
                    "level": "error",
                    "title": "Не удалось определить IP",
                    "message": ip_info["error"],
                },
                force=True,
                run_id=run_token,
            )

        self._emit(
            "check-progress",
            {
                "step": "ip_done",
                "message": "IP проверен, проверяю DNS...",
                "progress": 25,
                "ip_info": ip_info,
            },
            force=True,
            run_id=run_token,
        )

        self._emit(
            "check-progress",
            {
                "step": "dns",
                "message": "Проверка DNS (через прокси или напрямую)...",
                "progress": 28,
            },
            force=True,
            run_id=run_token,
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

        if dns_info["success"] is False:
            self._emit(
                "check-alert",
                {
                    "level": "error",
                    "title": "Ошибка проверки DNS",
                    "message": dns_info["detail"],
                },
                force=True,
                run_id=run_token,
            )

        self._emit(
            "dns-result",
            {
                "dns_info": dns_info,
                "message": f"DNS: {dns_info['status']}",
                "progress": 38,
            },
            force=True,
            run_id=run_token,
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
                        run_id=run_token,
                    )

        ordered_results = [
            results_by_id[cfg["id"]] for cfg in services if cfg["id"] in results_by_id
        ]

        summary = self._build_summary(ip_info, dns_info, ordered_results)
        self._emit(
            "check-finished",
            {"summary": summary, "progress": 100},
            force=True,
            run_id=run_token,
        )

        return {
            "run_id": run_token,
            "ip_info": ip_info,
            "dns_info": dns_info,
            "results": ordered_results,
            "summary": summary,
        }


def resource_path(relative_path: str) -> str:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return str(base / relative_path)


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


def _icon_candidates() -> List[Path]:
    """Все места, где может лежать app.ico.

    Порядок: распакованные данные PyInstaller (_MEIPASS), папка .exe,
    _internal рядом с .exe (onedir), папка main.py (запуск из исходников).
    """
    candidates: List[Path] = []

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / ICON_FILENAME)

    executable = Path(sys.executable)
    try:
        executable = executable.resolve()
    except OSError:
        pass
    candidates.append(executable.parent / ICON_FILENAME)
    candidates.append(executable.parent / "_internal" / ICON_FILENAME)
    candidates.append(Path(__file__).resolve().parent / ICON_FILENAME)

    return candidates


def find_app_icon() -> Optional[str]:
    """Возвращает первый существующий app.ico или None."""
    seen = set()
    for candidate in _icon_candidates():
        try:
            resolved = candidate.resolve()
        except OSError:
            resolved = candidate
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            if resolved.is_file():
                return str(resolved)
        except OSError:
            continue
    return None


def _set_windows_app_id() -> None:
    """Стабильный AppUserModelID: без него панель задач может брать чужую иконку."""
    if os.name != "nt":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            APP_USER_MODEL_ID
        )
    except Exception:
        logger.debug("Не удалось задать AppUserModelID", exc_info=True)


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

    icon_path = find_app_icon()
    if icon_path:
        logger.info("Иконка окна: %s", icon_path)
    else:
        logger.warning(
            "app.ico не найден рядом с программой — окно запустится без иконки"
        )

    _set_windows_app_id()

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
    # icon= поддерживается Qt-бэкендом pywebview: иконка ставится до показа
    # окна, поэтому видна и в заголовке, и на панели задач.
    try:
        webview.start(
            gui="qt",
            debug=False,
            icon=icon_path,
            storage_path=str(data_dir),
        )
    finally:
        # При закрытии окна не оставляем сокеты активной проверки.
        api.shutdown()


if __name__ == "__main__":
    main()
