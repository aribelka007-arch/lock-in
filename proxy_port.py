"""Быстрый и безопасный автоподбор локального HTTP-прокси.

Сканируются только петлевые адреса: 127.0.0.1 (или другой loopback из
конфига). Проверка — короткий TCP-connect по небольшому списку популярных
портов и один ограниченный по времени HTTP CONNECT-запрос к уже открытому
порту. Запрос нужен, чтобы отличить настоящий HTTP-прокси от любого другого
приложения, которое просто принимает TCP-соединения. Диапазоны не сканируются.
"""

import ipaddress
import logging
import re
import socket
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from config import ProxyPortError, config, validate_proxy_port


logger = logging.getLogger("lockin.proxy_port")

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_PROBE_TIMEOUT = 0.3
# Дополнительные статусы HTTP-прокси на CONNECT-запрос: запрет, требование
# авторизации и ошибки вышестоящего соединения. Успешный туннель (2xx)
# проверяется отдельно. Ответы обычного HTTP-сервера (400/404/405/501) сюда
# не входят.
HTTP_PROXY_STATUS_CODES = frozenset({403, 407, 502, 503, 504})
_HTTP_RESPONSE_LIMIT = 2048
_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s|$)")


def default_proxy_port() -> int:
    """Порт по умолчанию из конфига (10809, если конфиг повреждён)."""
    try:
        port = validate_proxy_port(getattr(config, "DEFAULT_PROXY_PORT", 10809))
    except ProxyPortError:
        return 10809
    return port if port is not None else 10809


def normalize_host(host: Optional[str]) -> str:
    """Разрешает сканировать только петлевой адрес.

    Сканировать внешние адреса приложение не должно: это и медленно, и
    выглядит как сетевая атака. Любой не-loopback адрес заменяется на
    127.0.0.1.
    """
    raw = str(host or "").strip()
    if not raw:
        return LOOPBACK_HOST
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1].strip()
    if not raw:
        return LOOPBACK_HOST
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return LOOPBACK_HOST
    return raw if address.is_loopback else LOOPBACK_HOST


def format_proxy_host(host: Optional[str]) -> str:
    """Хост для URL: IPv6-адрес оборачивается в квадратные скобки.

    Без скобок `http://::1:10809` разбирается как некорректный URL, и вместо
    понятной сетевой ошибки requests может вернуть внутреннюю ошибку разбора.
    """
    raw = str(host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if not raw:
        return LOOPBACK_HOST
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    return f"[{raw}]" if address.version == 6 else raw


def format_proxy_url(host: Optional[str], port: Any) -> str:
    """URL HTTP-прокси с корректной записью IPv6-адреса."""
    return f"http://{format_proxy_host(host)}:{port}"


def format_proxy_label(host: Optional[str], port: Any) -> str:
    """Короткая подпись `host:port` с корректной записью IPv6."""
    return f"{format_proxy_host(host)}:{port}"


def _clamp_port(value: Any) -> Optional[int]:
    """Порт по единым правилам config.validate_proxy_port или None."""
    try:
        return validate_proxy_port(value, allow_auto=False)
    except ProxyPortError:
        return None


def _safe_timeout(timeout: Any) -> float:
    try:
        value = float(timeout)
    except (TypeError, ValueError):
        return DEFAULT_PROBE_TIMEOUT
    return min(5.0, max(0.05, value))


def candidate_ports(candidates: Optional[Iterable[Any]] = None) -> List[int]:
    """Уникальный список портов в порядке приоритета."""
    source = (
        candidates
        if candidates is not None
        else getattr(config, "PROXY_PORT_CANDIDATES", ())
    )
    ports: List[int] = []
    seen: set[int] = set()
    for raw in source or ():
        port = _clamp_port(raw)
        if port is None or port in seen:
            continue
        seen.add(port)
        ports.append(port)
    if not ports:
        ports = [default_proxy_port()]
    return ports


def probe_port(host: str, port: int, timeout: float = DEFAULT_PROBE_TIMEOUT) -> Dict[str, Any]:
    """Проверяет, принимает ли TCP-соединения конкретный порт."""
    safe_host = normalize_host(host)
    safe_port = _clamp_port(port)
    safe_timeout = _safe_timeout(timeout)

    if safe_port is None:
        return {
            "host": safe_host,
            "port": None,
            "open": False,
            "latency_ms": None,
            "error": "Некорректный порт",
        }

    started = time.monotonic()
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((safe_host, safe_port), timeout=safe_timeout)
        latency_ms = round((time.monotonic() - started) * 1000, 1)
        return {
            "host": safe_host,
            "port": safe_port,
            "open": True,
            "latency_ms": latency_ms,
            "error": None,
        }
    except OSError as exc:
        latency_ms = round((time.monotonic() - started) * 1000, 1)
        return {
            "host": safe_host,
            "port": safe_port,
            "open": False,
            "latency_ms": latency_ms,
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _closed_loopback_port(host: str) -> Optional[int]:
    """Свободный (закрытый) порт на том же loopback для CONNECT-проверки.

    Прокси, получив CONNECT на заведомо закрытый локальный адрес, отвечает
    своим специфичным кодом (обычно 502), не обращаясь во внешнюю сеть.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.bind((host, 0))
        return int(sock.getsockname()[1])
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _parse_http_status(response: bytes) -> Tuple[Optional[int], str]:
    """Возвращает код из первой строки ответа или (None, строку)."""
    text = response.decode("iso-8859-1", "replace")
    first_line = text.split("\r\n", 1)[0].split("\n", 1)[0].strip()
    match = _STATUS_LINE_RE.match(first_line)
    if match is None:
        return None, first_line
    return int(match.group(1)), first_line


def verify_http_proxy(
    host: str,
    port: int,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> Dict[str, Any]:
    """Проверяет, что порт отвечает именно как HTTP-прокси.

    Отправляется минимальный CONNECT-запрос на закрытый loopback-адрес.
    Настоящий прокси отвечает HTTP-статусом, характерным для прокси
    (2xx/403/407/502/503/504). Обычный открытый TCP-порт, обычный HTTP-сервер
    или SOCKS-порт подтверждением не считаются.

    Общее время проверки жёстко ограничено timeout; любые сетевые ошибки,
    таймауты и некорректные ответы возвращаются как результат, а не исключение.
    """
    safe_host = normalize_host(host)
    safe_port = _clamp_port(port)
    safe_timeout = _safe_timeout(timeout)

    if safe_port is None:
        return {
            "host": safe_host,
            "port": None,
            "http_proxy": False,
            "status_code": None,
            "latency_ms": None,
            "error": "Некорректный порт",
        }

    target_port = _closed_loopback_port(safe_host) or 9
    authority = format_proxy_label(safe_host, target_port)
    request = (
        f"CONNECT {authority} HTTP/1.1\r\n"
        f"Host: {authority}\r\n"
        "Proxy-Connection: close\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii", "replace")

    started = time.monotonic()
    deadline = started + safe_timeout
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((safe_host, safe_port), timeout=safe_timeout)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("deadline exceeded")
        sock.settimeout(remaining)
        sock.sendall(request)

        response = b""
        while len(response) < _HTTP_RESPONSE_LIMIT:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("deadline exceeded")
            sock.settimeout(remaining)
            chunk = sock.recv(1024)
            if not chunk:
                break
            response += chunk
            if b"\r\n\r\n" in response or b"\n\n" in response:
                break

        latency_ms = round((time.monotonic() - started) * 1000, 1)
        if not response:
            return {
                "host": safe_host,
                "port": safe_port,
                "http_proxy": False,
                "status_code": None,
                "latency_ms": latency_ms,
                "error": "Соединение закрыто без HTTP-ответа",
            }

        status_code, status_line = _parse_http_status(response)
        if status_code is None:
            preview = status_line[:80] or "пустой ответ"
            return {
                "host": safe_host,
                "port": safe_port,
                "http_proxy": False,
                "status_code": None,
                "latency_ms": latency_ms,
                "error": f"Ответ не похож на HTTP: {preview}",
            }

        # Эвристика намеренно узкая: 2xx — установленный туннель, остальные
        # коды типичны именно для прокси. Обычный HTTP-сервер на CONNECT обычно
        # отвечает 400/404/405/501 и подтверждением не считается.
        is_proxy = (200 <= status_code < 300) or status_code in HTTP_PROXY_STATUS_CODES
        error = None
        if not is_proxy:
            error = (
                f"Порт отвечает по HTTP (код {status_code}), "
                "но не как HTTP-прокси"
            )
        return {
            "host": safe_host,
            "port": safe_port,
            "http_proxy": is_proxy,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "error": error,
        }
    except socket.timeout:
        latency_ms = round((time.monotonic() - started) * 1000, 1)
        return {
            "host": safe_host,
            "port": safe_port,
            "http_proxy": False,
            "status_code": None,
            "latency_ms": latency_ms,
            "error": "Таймаут проверки HTTP-прокси",
        }
    except OSError as exc:
        latency_ms = round((time.monotonic() - started) * 1000, 1)
        return {
            "host": safe_host,
            "port": safe_port,
            "http_proxy": False,
            "status_code": None,
            "latency_ms": latency_ms,
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _verify_open_port(
    probe: Dict[str, Any],
    host: str,
    port: int,
    timeout: float,
) -> bool:
    """Дополняет TCP-пробу результатом HTTP-проверки и возвращает вердикт."""
    if not probe.get("open"):
        probe["http"] = None
        probe["http_proxy"] = False
        probe["http_status"] = None
        probe["http_error"] = None
        return False
    check = verify_http_proxy(host, port, timeout)
    probe["http"] = check
    probe["http_proxy"] = bool(check["http_proxy"])
    probe["http_status"] = check["status_code"]
    probe["http_error"] = check["error"]
    return bool(check["http_proxy"])


def detect_open_proxy_port(
    host: Optional[str] = None,
    candidates: Optional[Iterable[Any]] = None,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> Dict[str, Any]:
    """Ищет первый локальный порт, подтверждённый как HTTP-прокси.

    Открытый TCP-порт без корректного ответа HTTP-прокси пропускается и
    поиск продолжается по остальным кандидатам.

    Возвращает словарь, пригодный для передачи в UI:
    port — найденный порт или порт по умолчанию, found — подтверждён ли прокси,
    probes — что именно проверялось (для диагностики).
    """
    safe_host = normalize_host(host)
    ports = candidate_ports(candidates)
    safe_timeout = _safe_timeout(timeout)
    fallback = default_proxy_port()

    probes: List[Dict[str, Any]] = []
    open_port: Optional[int] = None

    def _check(port: int) -> bool:
        probe = probe_port(safe_host, port, safe_timeout)
        probes.append(probe)
        return _verify_open_port(probe, safe_host, port, safe_timeout)

    for port in ports:
        if _check(port):
            open_port = port
            break

    # Fallback-порт проверяется даже если его нет в списке кандидатов:
    # иначе рабочий прокси на 10809 мог быть молча пропущен.
    if open_port is None and fallback not in ports:
        if _check(fallback):
            open_port = fallback

    chosen = open_port if open_port is not None else fallback
    if open_port is not None:
        message = f"Локальный прокси найден: {format_proxy_label(safe_host, open_port)}"
        logger.info("Автоопределение порта: %s", message)
    else:
        scanned = ", ".join(str(probe["port"]) for probe in probes)
        message = (
            f"Локальный прокси не найден на {format_proxy_host(safe_host)} "
            f"(проверены порты: {scanned}). Оставлен порт {fallback}: "
            "проверьте порт в клиенте или выберите режим Direct."
        )
        unconfirmed = [
            str(probe.get("port"))
            for probe in probes
            if probe.get("open") and not probe.get("http_proxy")
        ]
        if unconfirmed:
            message += (
                " Порты открыты, но не подтверждены как HTTP-прокси: "
                f"{', '.join(unconfirmed)}."
            )
        logger.warning("Автоопределение порта: %s", message)

    return {
        "host": safe_host,
        "port": chosen,
        "open_port": open_port,
        "found": open_port is not None,
        "auto": True,
        "proxy_url": format_proxy_url(safe_host, chosen),
        "proxy_label": format_proxy_label(safe_host, chosen),
        "message": message,
        "candidates": [probe["port"] for probe in probes],
        "probes": probes,
    }


def _describe_explicit_port(
    host: str,
    port: int,
    timeout: float,
    probe: bool,
) -> Dict[str, Any]:
    if not probe:
        return {
            "host": host,
            "port": port,
            "open_port": None,
            "found": None,
            "auto": False,
            "proxy_url": format_proxy_url(host, port),
            "proxy_label": format_proxy_label(host, port),
            "message": None,
            "candidates": [port],
            "probes": [],
        }

    result = probe_port(host, port, timeout)
    verified = _verify_open_port(result, host, port, timeout)
    label = format_proxy_label(host, port)
    if verified:
        message = f"Порт {label} открыт — локальный прокси отвечает"
        logger.info(message)
    elif result["open"]:
        message = (
            f"Порт {label} открыт, но не отвечает как HTTP-прокси. "
            "Проверьте порт в клиенте или выберите режим Direct."
        )
        logger.warning(message)
    else:
        message = (
            f"Порт {label} не отвечает — локальный прокси не найден. "
            "Проверьте порт в клиенте или выберите режим Direct."
        )
        logger.warning(message)
    return {
        "host": host,
        "port": port,
        "open_port": port if verified else None,
        "found": verified,
        "auto": False,
        "proxy_url": format_proxy_url(host, port),
        "proxy_label": format_proxy_label(host, port),
        "message": message,
        "candidates": [port],
        "probes": [result],
    }


def _invalid_port_result(host: str, value: Any, error: str) -> Dict[str, Any]:
    """Явный отказ для некорректного явно заданного порта.

    Автопоиск здесь не запускается: пользователь (или CLASH_PROXY_PORT) задал
    порт явно, поэтому ошибка должна быть видна, а не подменена найденным
    портом.
    """
    logger.error("Порт %r не принят: %s", value, error)
    return {
        "host": host,
        "port": None,
        "open_port": None,
        "found": False,
        "auto": False,
        "error": error,
        "proxy_url": None,
        "proxy_label": "некорректный порт",
        "message": error,
        "candidates": [],
        "probes": [],
    }


def resolve_proxy_port(
    port: Any = None,
    host: Optional[str] = None,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    probe: bool = True,
) -> Dict[str, Any]:
    """Определяет рабочий порт, не затирая явно выбранный пользователем.

    Пустое значение (None / пустая строка) — автопоиск. Некорректное явно
    заданное значение (0, нечисловое, вне диапазона 1..65535) — явный отказ
    без автопоиска. Явно заданный корректный порт возвращается как есть, даже
    если он закрыт: решение об изменении принимает пользователь.
    """
    safe_host = normalize_host(host)
    safe_timeout = _safe_timeout(timeout)

    try:
        explicit = validate_proxy_port(port, allow_auto=True)
    except ProxyPortError as exc:
        return _invalid_port_result(safe_host, port, str(exc))

    if explicit is None:
        if not probe:
            # Direct: порт нужен только для отображения, сокет не трогаем.
            fallback = default_proxy_port()
            return {
                "host": safe_host,
                "port": fallback,
                "open_port": None,
                "found": None,
                "auto": False,
                "proxy_url": format_proxy_url(safe_host, fallback),
                "proxy_label": format_proxy_label(safe_host, fallback),
                "message": None,
                "candidates": [fallback],
                "probes": [],
            }
        return detect_open_proxy_port(
            host=safe_host,
            timeout=safe_timeout,
        )
    return _describe_explicit_port(safe_host, explicit, safe_timeout, probe)


def proxy_target(port: Any = None, host: Optional[str] = None, mode: str = "proxy") -> Dict[str, Any]:
    """Короткое описание активного маршрута для UI.

    Для Direct сокет не проверяется: пользователь сознательно не использует
    локальный прокси, и предупреждение о закрытом порте было бы шумом.

    Исторический режим "all" (All Nodes) не перебирает узлы и отключён в UI:
    он трактуется как обычный Proxy, чтобы не показывать несуществующий выбор.
    """
    if mode == "all":
        mode = "proxy"
    safe_mode = mode if mode in ("direct", "proxy") else "direct"
    using_proxy = safe_mode == "proxy"
    resolution = resolve_proxy_port(
        port,
        host=host,
        probe=using_proxy,
    )
    labels = {
        "direct": "Direct (напрямую)",
        "proxy": "Proxy (через локальный прокси)",
    }
    return {
        "mode": safe_mode,
        "mode_label": labels[safe_mode],
        "port": resolution["port"],
        "host": resolution["host"],
        "proxy_url": resolution["proxy_url"],
        "proxy_label": resolution["proxy_label"],
        "port_open": resolution["found"],
        "auto": resolution["auto"],
        "message": resolution["message"],
        "error": resolution.get("error"),
    }
