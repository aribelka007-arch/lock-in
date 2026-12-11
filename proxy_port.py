"""Быстрый и безопасный автоподбор локального HTTP-прокси.

Сканируются только петлевые адреса: 127.0.0.1 (или другой loopback из
конфига). Проверка — короткий TCP-connect по небольшому списку популярных
портов, без HTTP-запросов и без сканирования диапазонов. Этого достаточно,
чтобы понять, слушает ли Mihomo / Clash / Happ / INCY ожидаемый порт.
"""

import ipaddress
import logging
import socket
import time
from typing import Any, Dict, Iterable, List, Optional

from config import ProxyPortError, config, validate_proxy_port


logger = logging.getLogger("lockin.proxy_port")

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_PROBE_TIMEOUT = 0.3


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


def detect_open_proxy_port(
    host: Optional[str] = None,
    candidates: Optional[Iterable[Any]] = None,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> Dict[str, Any]:
    """Ищет первый открытый локальный порт из списка кандидатов.

    Возвращает словарь, пригодный для передачи в UI:
    port — найденный порт или порт по умолчанию, found — найден ли прокси,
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
        return bool(probe["open"])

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
    label = format_proxy_label(host, port)
    if result["open"]:
        message = f"Порт {label} открыт — локальный прокси отвечает"
        logger.info(message)
    else:
        message = (
            f"Порт {label} не отвечает — локальный прокси не найден. "
            "Проверьте порт в клиенте или выберите режим Direct."
        )
        logger.warning(message)
    return {
        "host": host,
        "port": port,
        "open_port": port if result["open"] else None,
        "found": result["open"],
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
    """
    safe_mode = mode if mode in ("direct", "proxy", "all") else "direct"
    using_proxy = safe_mode in ("proxy", "all")
    resolution = resolve_proxy_port(
        port,
        host=host,
        probe=using_proxy,
    )
    labels = {
        "direct": "Direct (напрямую)",
        "proxy": "Proxy (через локальный прокси)",
        "all": "All Nodes (как Proxy)",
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
