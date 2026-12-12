from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import platform
import sys
import threading
import time
from typing import Any, Dict, List, Optional

import webview

from checker import Checker, normalize_region, resolve_service_country
from config import APP_VERSION, config, validated_services
from proxy_port import detect_open_proxy_port, proxy_target, resolve_proxy_port


logger = logging.getLogger("lockin")

APP_NAME = "LOCK.IN"
APP_USER_MODEL_ID = "LOCK.IN.IPInspector"
DATA_DIR_NAME = "qtw_data"
LOG_DIR_NAME = "logs"
LOG_FILENAME = "lockin.log"
LOG_MAX_BYTES = 1_000_000
LOG_BACKUP_COUNT = 3
ICON_FILENAME = "app.ico"
# Минимальный интервал между необязательными событиями UI для одного запуска.
# Ограничение действует отдельно для каждого run_id: события параллельных
# проверок не должны глушить друг друга. Итоговые события отправляются с
# force=True и под ограничение не попадают.
EVENT_MIN_INTERVAL = 0.08

# Ограниченный пул массовой проверки сервисов. Константа модуля, а не атрибут
# Checker: в тестах класс Checker подменяется заглушкой, и атрибут-заглушка
# сломала бы min() в ThreadPoolExecutor.
SERVICE_MAX_WORKERS = 6


def effective_mode(mode: Any) -> str:
    """Нормализует режим проверки для UI, логов и диагностики.

    «All Nodes» не реализован и отключён в интерфейсе, поэтому историческое
    значение "all" трактуется как обычный Proxy, а неизвестное — как Direct.
    """
    if mode == "all":
        return "proxy"
    return mode if mode in ("direct", "proxy") else "direct"


class Api:
    def __init__(self, window_ref=None):
        self._window_ref = window_ref
        self._emit_lock = threading.Lock()
        # Ограничение частоты событий — отдельное окно на каждый запуск.
        # Общий таймстамп заставлял параллельные проверки глушить события
        # друг друга (потеря промежуточных обновлений service-result).
        self._emit_ts: Dict[str, float] = {}
        # Активная проверка: нужна, чтобы перед новым запуском закрыть
        # сессии предыдущего и не оставить сокеты на старом маршруте TUN.
        self._check_lock = threading.Lock()
        self._active_checker: Optional[Checker] = None
        # Последние данные для отчёта диагностики: что и куда проверяли.
        self._last_target: Optional[Dict[str, Any]] = None
        self._last_summary: Optional[Dict[str, Any]] = None
        self._last_error: Optional[str] = None
        self._last_detection: Optional[Dict[str, Any]] = None
        # Данные последнего полного прогона: нужны для точечного ретеста,
        # чтобы обновить только одну строку и пересчитать сводку.
        self._last_ip_info: Optional[Dict[str, Any]] = None
        self._last_dns_info: Optional[Dict[str, Any]] = None
        self._last_results: List[Dict[str, Any]] = []
        # Точечные ретесты не должны идти одновременно: они обновляют общий
        # снимок последнего прогона и пересчитывают сводку.
        self._retest_lock = threading.Lock()
        # Поколение снимка защищает от записи устаревшего/отменённого
        # прогона поверх свежего ретеста.
        self._snapshot_lock = threading.Lock()
        self._snapshot_generation = 0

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
        key = run_id or ""
        with self._emit_lock:
            now = time.monotonic()
            last_ts = self._emit_ts.get(key, 0.0)
            if not force and (now - last_ts) < EVENT_MIN_INTERVAL:
                return
            try:
                payload = json.dumps(payload_data, ensure_ascii=False, default=str)
                script = (
                    f"window.dispatchEvent(new CustomEvent({json.dumps(event_name)}, "
                    f"{{ detail: {payload} }}));"
                )
                self._window_ref.evaluate_js(script)
            except Exception:
                logger.debug("Не удалось отправить событие %s в UI", event_name)
                return
            # Окно обновляем только после успешной отправки: сбой evaluate_js
            # не должен глушить следующие события этого запуска.
            self._emit_ts[key] = now

    def _release_emit_state(self, run_id: str) -> None:
        """Убирает состояние ограничения частоты завершённого запуска."""
        with self._emit_lock:
            self._emit_ts.pop(run_id or "", None)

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
                    + (dns_info.get("detail") or "утечка DNS обнаружена"),
                }
            )
        elif dns_status == Checker.DNS_STATUS_SUSPECT:
            warnings.append(
                {
                    "kind": "dns",
                    "text": "DNS: "
                    + (
                        dns_info.get("detail")
                        or "есть признаки возможной утечки DNS"
                    ),
                }
            )

        service_failures: List[tuple[str, str]] = []
        unconfirmed_services: List[str] = []
        auth_services: List[str] = []
        region_services: List[str] = []
        for item in results:
            name = str(item.get("name") or item.get("id") or "Сервис")
            availability = item.get("availability")
            responded = item.get("http_response_received")

            # Нет HTTP-ответа: это слой сети/соединения, а не статус сервиса.
            if responded is False or availability in (
                Checker.AVAILABILITY_TIMEOUT,
                Checker.AVAILABILITY_CONNECTION_ERROR,
                Checker.AVAILABILITY_REQUEST_ERROR,
                Checker.AVAILABILITY_INVALID_CONFIG,
                Checker.AVAILABILITY_INTERNAL_ERROR,
            ):
                service_failures.append(
                    (
                        name,
                        str(
                            item.get("error")
                            or item.get("reason")
                            or "ошибка соединения"
                        ),
                    )
                )
            elif (
                availability == Checker.AVAILABILITY_AUTH_REQUIRED
                and item.get("auth_challenge")
            ):
                # Сервер сам запросил вход (например, OpenAI API без ключа):
                # это полученный HTTP-ответ, а не сетевая ошибка/блокировка.
                code = item.get("code")
                suffix = f" (HTTP {code})" if code not in (None, 0) else ""
                auth_services.append(f"{name}{suffix}")
            elif availability == Checker.AVAILABILITY_REGION_BLOCKED:
                # Сервис ответил, но сам сообщил, что недоступен по стране.
                # Это не сетевая ошибка и не подтверждённая доступность.
                code = item.get("code")
                suffix = f" (HTTP {code})" if code not in (None, 0) else ""
                region_services.append(f"{name}{suffix}")
            elif availability and availability != Checker.AVAILABILITY_AVAILABLE:
                # HTTP-ответ получен, но доступность сервиса не подтверждена.
                status_text = str(
                    item.get("status")
                    or f"HTTP {item.get('code') or '—'}"
                )
                unconfirmed_services.append(f"{name}: {status_text}")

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

        if unconfirmed_services:
            warnings.append(
                {
                    "kind": "services",
                    "text": "HTTP-ответ получен, но доступность не подтверждена: "
                    + ", ".join(unconfirmed_services),
                }
            )

        if auth_services:
            warnings.append(
                {
                    "kind": "services_auth",
                    "text": "Сервис отвечает, но требует авторизацию "
                    "(доступ без входа не проверялся): "
                    + ", ".join(auth_services),
                }
            )

        if region_services:
            warnings.append(
                {
                    "kind": "services_region",
                    "text": "Ограничено по региону (доступность не "
                    "подтверждена): "
                    + ", ".join(region_services),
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

    @staticmethod
    def _format_service_result(
        res: Dict[str, Any], route_country: Optional[str]
    ) -> Dict[str, Any]:
        """Преобразует технический результат checker в строку для UI.

        Используется и полным прогоном, и точечным ретестом: правила
        честного статуса (2xx — доступен, 401/403/429/5xx — не доступен,
        геоблок — отдельно) должны совпадать в обоих путях.
        """
        # Полный технический текст — только в лог, в UI уходит короткий error.
        raw_error = res.get("raw_error")
        if raw_error:
            logger.warning(
                "Проверка %s (%s): %s",
                res.get("name") or res.get("id"),
                res.get("status_code", 0),
                raw_error,
            )

        # Страну сервиса показываем честно: приоритет у ответа сервиса
        # (заголовок/редирект/страна в теле), затем — страна IP-маршрута.
        # Если HTTP-ответ не получен, страну не выдумываем.
        country_info = resolve_service_country(
            res.get("country"),
            route_country,
            response_received=bool(res.get("http_response_received")),
        )

        if res.get("success"):
            code = res.get("status_code")
            availability = res.get("availability")
            unlocked = bool(
                res.get("availability_confirmed", res.get("unlocked"))
            )

            # 2xx — единственный статус, подтверждающий доступность.
            # Остальные ответы показываем отдельно, не выдавая их за
            # успешный доступ и не называя 403 сетевой блокировкой.
            if availability == Checker.AVAILABILITY_AVAILABLE:
                status_str = "Доступен"
                badge = "badge-success"
            elif availability == Checker.AVAILABILITY_REDIRECT:
                status_str = f"Редирект (HTTP {code})"
                badge = "badge-warning"
            elif availability == Checker.AVAILABILITY_AUTH_REQUIRED:
                if res.get("auth_challenge"):
                    # 401 — штатный запрос входа защищённой конечной
                    # точкой (например, OpenAI API), а не сетевая ошибка.
                    status_str = "Сервис отвечает, нужен вход (401)"
                else:
                    status_str = "Требуется авторизация (401)"
                badge = "badge-warning"
            elif availability == Checker.AVAILABILITY_BOT_CHALLENGE:
                status_str = f"Антибот-проверка (HTTP {code})"
                badge = "badge-warning"
            elif availability == Checker.AVAILABILITY_REGION_BLOCKED:
                # Сервис сам сообщил в теле/редиректе, что недоступен в
                # стране: HTTP-ответ получен, но доступность не подтверждена.
                status_str = f"Ограничено по региону (HTTP {code})"
                badge = "badge-warning"
            elif availability == Checker.AVAILABILITY_RATE_LIMITED:
                status_str = f"Ограничение запросов (HTTP {code})"
                badge = "badge-warning"
            elif availability == Checker.AVAILABILITY_ACCESS_DENIED:
                if res.get("bot_challenge"):
                    status_str = "Антибот-проверка (HTTP 403)"
                else:
                    status_str = "Доступ запрещён сервисом (403)"
                badge = "badge-warning"
            elif availability == Checker.AVAILABILITY_NOT_FOUND:
                status_str = "Ресурс не найден (404)"
                badge = "badge-warning"
            elif availability == Checker.AVAILABILITY_SERVER_ERROR:
                status_str = f"Ошибка сервера (HTTP {code})"
                badge = "badge-danger"
            elif availability == Checker.AVAILABILITY_HTTP_ERROR:
                status_str = f"HTTP {code}"
                badge = "badge-warning"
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
                "primary_status_code": res.get("primary_status_code"),
                "fallback_url": res.get("fallback_url"),
                "secondary_status_code": res.get("secondary_status_code"),
                "secondary_url": res.get("secondary_url"),
                "country": country_info["country"],
                "country_source": country_info["country_source"],
                "bot_challenge": bool(res.get("bot_challenge")),
                "auth_challenge": bool(res.get("auth_challenge")),
                "region_blocked": bool(res.get("region_blocked")),
                "latency": res.get("latency_ms"),
                "reason": res.get("explanation"),
                "availability": availability,
                "connection": res.get("connection"),
                "http_response_received": True,
                "availability_confirmed": unlocked,
                "unlocked": unlocked,
            }

        availability = res.get("availability")
        if availability == Checker.AVAILABILITY_TIMEOUT:
            status_str = "Тайм-аут"
        elif availability == Checker.AVAILABILITY_CONNECTION_ERROR:
            status_str = "Ошибка соединения"
        elif availability == Checker.AVAILABILITY_REQUEST_ERROR:
            status_str = "Ошибка запроса"
        elif availability == Checker.AVAILABILITY_INVALID_CONFIG:
            status_str = "Некорректная запись сервиса"
        elif availability == Checker.AVAILABILITY_INTERNAL_ERROR:
            status_str = "Внутренняя ошибка"
        else:
            status_str = "Ошибка соединения"

        return {
            "id": res.get("id"),
            "name": res.get("name"),
            "status": status_str,
            "badge": "badge-danger",
            "code": 0,
            "latency": res.get("latency_ms"),
            "country": country_info["country"],
            "country_source": country_info["country_source"],
            "error": res.get("error")
            or res.get("explanation")
            or "Ошибка соединения",
            "availability": availability,
            "connection": res.get("connection") or Checker.CONNECTION_ERROR,
            "http_response_received": False,
            "availability_confirmed": False,
            "unlocked": False,
            "region_blocked": False,
        }

    def run_check(
        self,
        port: Optional[int] = None,
        group: str = "",
        mode: str = "direct",
        run_token: str = "",
    ):
        """Точка входа из UI. Никогда не отдаёт сырой трейсбэк в интерфейс.

        run_token приходит из интерфейса и уходит обратно в каждом событии,
        чтобы UI мог отбросить опоздавшие события предыдущего запуска.

        port=None (или 0) означает «порт не выбран явно»: выполняется
        безопасный автоподбор локального прокси, а при неудаче остаётся
        10809 из конфига.
        """
        token = str(run_token or "")
        checker: Optional[Checker] = None
        target: Optional[Dict[str, Any]] = None
        try:
            _proxy_port, proxy_url, mode, target = self._prepare_target(port, mode)
            self._last_target = target
            self._last_summary = None
            self._last_error = None

            using_proxy = mode == "proxy"
            logger.info(
                "Старт проверки: режим=%s, прокси=%s, группа=%s, run=%s",
                target.get("mode_label"),
                target.get("proxy_label") if using_proxy else "—",
                group or "не используется",
                token or "—",
            )
            if using_proxy and target.get("port_open") is False:
                logger.warning(
                    "Локальный прокси %s не отвечает: %s",
                    target.get("proxy_label"),
                    target.get("message"),
                )

            checker = Checker(mode=mode, proxy_url=proxy_url)
            self._activate_checker(checker)
            return self._run_check(checker, group, mode, token, target)
        except Exception:
            logger.exception("Проверка прервана необработанной ошибкой")
            message = (
                "Проверка не выполнена из-за внутренней ошибки — "
                "подробности в логе приложения"
            )
            self._last_error = message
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
                    "evidence": {},
                },
                "results": [],
                "summary": summary,
                "target": target,
            }
        finally:
            if checker is not None:
                self._deactivate_checker(checker)
            self._release_emit_state(token)

    def retest_service(
        self,
        service_id: str,
        port: Optional[int] = None,
        mode: str = "direct",
        run_token: str = "",
    ) -> Dict[str, Any]:
        """Повторно проверяет один сервис, не затирая остальные строки.

        Возвращает обновлённую строку и пересчитанную сводку. Глобальные
        события запуска не отправляются: UI получает результат этого вызова
        и обновляет только одну строку таблицы.
        """
        token = str(run_token or "")
        if not isinstance(service_id, str) or not service_id.strip():
            return {
                "ok": False,
                "run_id": token,
                "error": "Не указан сервис для повторной проверки",
            }
        wanted_id = service_id.strip()
        services = validated_services(config.SERVICES)
        service_cfg = next(
            (item for item in services if item["id"] == wanted_id), None
        )
        if service_cfg is None:
            return {
                "ok": False,
                "run_id": token,
                "error": f"Сервис {wanted_id!r} не найден в конфигурации",
            }

        checker: Optional[Checker] = None
        target: Optional[Dict[str, Any]] = None
        if not self._retest_lock.acquire(blocking=False):
            return {
                "ok": False,
                "run_id": token,
                "error": "Повторная проверка уже выполняется — дождитесь завершения",
            }
        with self._check_lock:
            active_checker = self._active_checker
        if active_checker is not None and not getattr(
            active_checker, "closed", False
        ):
            self._retest_lock.release()
            return {
                "ok": False,
                "run_id": token,
                "error": "Проверка уже выполняется — дождитесь завершения",
            }
        with self._snapshot_lock:
            self._snapshot_generation += 1
            snapshot_generation = self._snapshot_generation
        try:
            _proxy_port, proxy_url, mode, target = self._prepare_target(port, mode)
            logger.info(
                "Точечная проверка сервиса %s: режим=%s, run=%s",
                wanted_id,
                target.get("mode_label"),
                token or "—",
            )
            checker = Checker(mode=mode, proxy_url=proxy_url)
            self._activate_checker(checker)
            raw_res = checker.check_service(service_cfg)

            route_country = None
            if (
                self._same_route_target(self._last_target, target)
                and self._last_ip_info
                and self._last_ip_info.get("success")
            ):
                route_country = self._last_ip_info.get("country")
            formatted = self._format_service_result(raw_res, route_country)

            with self._snapshot_lock:
                previous = {
                    item.get("id"): item for item in (self._last_results or [])
                }
                previous[wanted_id] = formatted
                ordered = [
                    previous[item["id"]]
                    for item in services
                    if item["id"] in previous
                ]
                summary = self._build_summary(
                    self._last_ip_info or {},
                    self._last_dns_info or {},
                    ordered,
                )
                if self._snapshot_generation == snapshot_generation:
                    self._last_results = ordered
                    self._last_summary = summary
            return {
                "ok": True,
                "run_id": token,
                "service": formatted,
                "summary": summary,
                "target": target,
            }
        except Exception:
            logger.exception(
                "Точечная проверка сервиса %s не выполнена", wanted_id
            )
            return {
                "ok": False,
                "run_id": token,
                "target": target,
                "error": "Повторная проверка не выполнена — подробности в логе",
            }
        finally:
            if checker is not None:
                self._deactivate_checker(checker)
            self._retest_lock.release()

    @staticmethod
    def _same_route_target(
        previous: Optional[Dict[str, Any]], current: Optional[Dict[str, Any]]
    ) -> bool:
        """Относится ли прошлый прогон к тому же маршруту, что и текущий.

        Страну egress-IP нельзя переносить на другой режим/порт: после
        переключения Proxy↔Direct или смены порта без нового прогона она
        была бы выдумкой. Если данных о прошлом маршруте нет (например,
        _run_check вызван напрямую в тестах), считаем маршрут тем же.
        """
        if not isinstance(previous, dict) or not isinstance(current, dict):
            return True
        if previous.get("mode") != current.get("mode"):
            return False
        if current.get("mode") != "proxy":
            return True
        if previous.get("proxy_url") and current.get("proxy_url"):
            return previous.get("proxy_url") == current.get("proxy_url")
        return (
            previous.get("host") == current.get("host")
            and previous.get("port") == current.get("port")
        )

    @staticmethod
    def _prepare_target(port, mode):
        """Определяет режим, порт и адрес прокси, не затирая выбор пользователя."""
        mode = effective_mode(mode)
        target = proxy_target(port, host=config.PROXY_HOST, mode=mode)
        return target["port"], target["proxy_url"], mode, target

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

    def detect_proxy_port(self) -> Dict[str, Any]:
        """Автоподбор локального прокси по популярным портам.

        Всегда безопасен: проверяется только loopback и короткий список
        кандидатов. Результат пишется в лог для разбора проблем с TUN.
        """
        result = detect_open_proxy_port(host=config.PROXY_HOST)
        self._last_detection = result
        return result

    def probe_proxy_port(self, port: Optional[int] = None) -> Dict[str, Any]:
        """Проверяет конкретный порт, не подменяя его найденным.

        Нужен интерфейсу, чтобы показать состояние явно выбранного порта.
        """
        result = resolve_proxy_port(port, host=config.PROXY_HOST, probe=True)
        self._last_detection = result
        return result

    def get_app_info(self) -> Dict[str, Any]:
        """Настройки по умолчанию для интерфейса."""
        target = proxy_target(None, host=config.PROXY_HOST, mode="direct")
        default_mode = effective_mode(config.MODE)
        return {
            "app_name": APP_NAME,
            "version": APP_VERSION,
            "default_port": int(getattr(config, "DEFAULT_PROXY_PORT", 10809)),
            "proxy_host": target["host"],
            "proxy_port": int(getattr(config, "PROXY_PORT", 10809)),
            "port_from_env": bool(getattr(config, "PROXY_PORT_FROM_ENV", False)),
            "candidates": list(getattr(config, "PROXY_PORT_CANDIDATES", ())),
            "default_mode": default_mode,
            "log_path": str(get_log_path()),
            "data_dir": str(get_data_dir()),
            "frozen": bool(getattr(sys, "frozen", False)),
        }

    def get_diagnostics_report(self) -> str:
        """Текстовый отчёт для кнопки «Диагностика и логи»."""
        return build_diagnostics_report(
            last_target=self._last_target,
            last_summary=self._last_summary,
            last_error=self._last_error,
            last_detection=self._last_detection,
        )

    def open_log_folder(self) -> bool:
        """Открывает папку с логом в проводнике Windows."""
        log_dir = get_log_dir()
        try:
            if not hasattr(os, "startfile"):
                logger.warning("Открытие папки логов не поддерживается на этой ОС")
                return False
            os.startfile(str(log_dir))
            logger.info("Открыта папка логов: %s", log_dir)
            return True
        except OSError as exc:
            logger.warning("Не удалось открыть папку логов %s: %s", log_dir, exc)
            return False

    def _run_check(
        self,
        checker: Checker,
        group: str,
        mode: str,
        run_token: str,
        target: Optional[Dict[str, Any]] = None,
    ):
        with self._snapshot_lock:
            self._snapshot_generation += 1
            snapshot_generation = self._snapshot_generation
        route_label = (
            target.get("proxy_label")
            if target and target.get("mode") == "proxy"
            else "Direct"
        )
        self._emit(
            "check-progress",
            {
                "step": "ip",
                "message": f"Получение IP ({route_label})...",
                "progress": 10,
                "target": target,
            },
            force=True,
            run_id=run_token,
        )

        ip_raw = checker.get_ip_info()
        if ip_raw.get("success"):
            # Регион нормализуется отдельно: пустые/некорректные поля не должны
            # превращаться в ложные «N/A» или ломать карточку IP.
            region_info = normalize_region(ip_raw)
            ip_info = {
                "success": True,
                "ip": region_info["ip"] or ip_raw.get("ip"),
                "city": region_info["city"],
                "region": region_info["region"],
                "country": region_info["country"],
                "asn": (
                    ip_raw.get("org")
                    if region_info["provider"]
                    else None
                ),
                "provider": region_info["provider"],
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
                "mode": "proxy" if mode == "proxy" else "direct",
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
            or (
                Checker.DNS_STATUS_OK
                if dns_raw.get("success")
                else Checker.DNS_STATUS_ERROR
            ),
            "mode": dns_raw.get("mode"),
            "mode_label": dns_raw.get("mode_label") or "—",
            "resolver": dns_raw.get("resolver") or "—",
            "system_resolver": dns_raw.get("system_resolver"),
            "latency": dns_raw.get("latency_ms"),
            "detail": dns_raw.get("detail")
            or dns_raw.get("error")
            or "Нет данных",
            "error": dns_raw.get("error"),
            "evidence": dns_raw.get("evidence") or {},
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

        # Битая запись SERVICES не должна ронять проверку остальных сервисов.
        services = validated_services(config.SERVICES)
        total = len(services)
        results_by_id = {}
        completed = 0
        # Страна маршрута — честный фолбэк, если сервис сам не сообщил страну.
        route_country = ip_info.get("country") if ip_info.get("success") else None

        if total > 0:
            with ThreadPoolExecutor(
                max_workers=min(SERVICE_MAX_WORKERS, total)
            ) as pool:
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
                            "connection": Checker.CONNECTION_NOT_CHECKED,
                            "connection_ok": False,
                            "http_response_received": False,
                            "status_group": None,
                            "availability": Checker.AVAILABILITY_INTERNAL_ERROR,
                            "availability_confirmed": False,
                            "expected_status_match": False,
                            "explanation": "Внутренняя ошибка проверки — подробности в логе",
                            "evidence": "Необработанная ошибка проверки сервиса",
                            "error": "Внутренняя ошибка проверки — подробности в логе",
                            "raw_error": f"{type(e).__name__}: {e}",
                        }

                    formatted = self._format_service_result(raw_res, route_country)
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
        # Снимок полного прогона нужен точечному ретесту: он обновляет одну
        # строку и пересчитывает сводку по остальным, не затирая их. Если за
        # время прогона стартовал более новый ретест/прогон, устаревший
        # снимок не записываем.
        with self._snapshot_lock:
            if self._snapshot_generation == snapshot_generation:
                self._last_summary = summary
                self._last_ip_info = ip_info
                self._last_dns_info = dns_info
                self._last_results = ordered_results
        logger.info(
            "Проверка завершена: %s (прокси: %s)",
            summary.get("detail"),
            route_label,
        )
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
            "target": target,
        }


def resource_path(relative_path: str) -> str:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return str(base / relative_path)


def app_dir() -> Path:
    """Папка программы: рядом с .exe в сборке, иначе рядом с main.py."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _try_mkdir(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        return True
    except OSError:
        return False


def _local_app_root() -> Optional[Path]:
    """%LOCALAPPDATA%\\LOCK.IN или None, если папку создать нельзя."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        return None
    root = Path(local_app_data) / APP_NAME
    return root if _try_mkdir(root) else None


def get_data_dir() -> Path:
    """Рабочая папка вне каталога программы.

    Основной вариант: %LOCALAPPDATA%\\LOCK.IN\\qtw_data, чтобы не мусорить
    рядом с .exe (и не требовать прав на запись в Program Files).
    Если LOCALAPPDATA не задана или папку не удалось создать — .qtw_data
    рядом с программой.
    """
    root = _local_app_root()
    if root is not None:
        candidate = root / DATA_DIR_NAME
        if _try_mkdir(candidate):
            return candidate

    fallback = app_dir() / ".qtw_data"
    _try_mkdir(fallback)
    return fallback


def get_log_dir() -> Path:
    """Папка логов: %LOCALAPPDATA%\\LOCK.IN\\logs.

    Логи лежат отдельно от qtw_data, чтобы пользователь мог удалить кеш
    WebEngine, не теряя историю диагностики.
    """
    root = _local_app_root()
    if root is not None:
        candidate = root / LOG_DIR_NAME
        if _try_mkdir(candidate):
            return candidate

    fallback = app_dir() / ".qtw_data" / LOG_DIR_NAME
    _try_mkdir(fallback)
    return fallback


def get_log_path() -> Path:
    return get_log_dir() / LOG_FILENAME


def setup_logging() -> Optional[Path]:
    """Логирует в консоль и в ротируемый файл в LocalAppData.

    Возвращает путь к файлу лога или None, если файл открыть не удалось.
    """
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )

    # Повторный вызов (например, из тестов) не должен плодить обработчики.
    for handler in list(root.handlers):
        if getattr(handler, "_lockin_handler", False):
            root.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass

    console = logging.StreamHandler()
    console.setFormatter(formatter)
    console._lockin_handler = True  # type: ignore[attr-defined]
    root.addHandler(console)

    log_path = get_log_path()
    try:
        file_handler = RotatingFileHandler(
            log_path,
            maxBytes=LOG_MAX_BYTES,
            backupCount=LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        file_handler._lockin_handler = True  # type: ignore[attr-defined]
        root.addHandler(file_handler)
        return log_path
    except OSError as exc:
        logger.warning("Не удалось открыть файл лога %s: %s", log_path, exc)
        return None


def _tail_text(path: Path, max_lines: int = 120, max_chars: int = 20000) -> str:
    try:
        if not path.is_file():
            return ""
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return ""

    tail = "".join(lines[-max_lines:])
    if len(tail) > max_chars:
        tail = tail[-max_chars:]
    return tail.rstrip()


def _json_block(value: Any) -> str:
    if not value:
        return "—"
    try:
        return json.dumps(value, ensure_ascii=False, indent=2, default=str)
    except (TypeError, ValueError):
        return str(value)


def build_diagnostics_report(
    last_target: Optional[Dict[str, Any]] = None,
    last_summary: Optional[Dict[str, Any]] = None,
    last_error: Optional[str] = None,
    last_detection: Optional[Dict[str, Any]] = None,
) -> str:
    """Понятный отчёт: настройки, последний маршрут, итог и хвост лога."""
    log_path = get_log_path()
    candidates = ", ".join(
        str(port) for port in getattr(config, "PROXY_PORT_CANDIDATES", ())
    )
    lines = [
        f"LOCK.IN {APP_VERSION} — отчёт диагностики",
        f"Время: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"Платформа: {platform.platform()}",
        f"Python: {sys.version.split()[0]}",
        f"Сборка PyInstaller: {'да' if getattr(sys, 'frozen', False) else 'нет'}",
        "",
        f"Папка программы: {app_dir()}",
        f"Данные WebEngine: {get_data_dir()}",
        f"Файл лога: {log_path}",
        "",
        "--- Настройки прокси ---",
        f"Режим по умолчанию: {effective_mode(config.MODE)}",
        f"Прокси по умолчанию: {config.PROXY_HOST}:{config.PROXY_PORT}",
        f"Порт задан через CLASH_PROXY_PORT: "
        f"{'да' if getattr(config, 'PROXY_PORT_FROM_ENV', False) else 'нет'}",
        f"Порты-кандидаты: {candidates}",
        "",
        "--- Последний маршрут проверки ---",
        _json_block(last_target),
        "",
        "--- Последний автоподбор порта ---",
        _json_block(last_detection),
        "",
        "--- Итог последней проверки ---",
        _json_block(last_summary),
        "",
        f"Последняя ошибка: {last_error or '—'}",
        "",
        f"--- Последние строки лога ({log_path.name}) ---",
        _tail_text(log_path) or "(лог пуст или ещё не создан)",
    ]
    return "\n".join(lines)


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
    log_path = setup_logging()

    os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--no-sandbox")
    data_dir = Path(os.environ.get("QTWEBENGINE_DATA_PATH") or get_data_dir())
    data_dir.mkdir(parents=True, exist_ok=True)
    os.environ["QTWEBENGINE_DATA_PATH"] = str(data_dir)

    logger.info("=" * 64)
    logger.info("LOCK.IN %s — запуск", APP_VERSION)
    logger.info(
        "Сборка PyInstaller: %s; Python: %s",
        "да" if getattr(sys, "frozen", False) else "нет",
        sys.version.split()[0],
    )
    logger.info("Папка программы: %s", app_dir())
    logger.info("Данные WebEngine: %s", data_dir)
    logger.info("Файл лога: %s", log_path or "только консоль (файл недоступен)")
    logger.info(
        "Прокси по умолчанию: %s:%s; кандидаты: %s",
        config.PROXY_HOST,
        config.PROXY_PORT,
        ", ".join(str(port) for port in config.PROXY_PORT_CANDIDATES),
    )
    if getattr(config, "PROXY_PORT_FROM_ENV", False):
        logger.info("Порт прокси переопределён через CLASH_PROXY_PORT")
    if log_path is None:
        logger.warning("Файл лога недоступен — сообщения только в консоль")

    html_path = resource_path(os.path.join("web", "index.html"))
    if not os.path.exists(html_path):
        print(f"[ERROR] Frontend file not found at: {html_path}", file=sys.stderr)
        logger.error("Не найден frontend: %s", html_path)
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
        background_color="#06080b",
    )

    api._window_ref = window
    logger.info("Открываю окно pywebview (Qt)...")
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
        logger.info("Окно закрыто, приложение завершает работу")


if __name__ == "__main__":
    main()
