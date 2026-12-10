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

from config import config


logger = logging.getLogger("lockin.proxy_port")

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_PROBE_TIMEOUT = 0.3


def default_proxy_port() -> int:
    """Порт по умолчанию из конфига (10809, если конфиг повреждён)."""
    try:
        port = int(getattr(config, "DEFAULT_PROXY_PORT", 10809))
    except (TypeError, ValueError):
        return 10809
    return port if 1 <= port <= 65535 else 10809


def normalize_host(host: Optional[str]) -> str:
    """Разрешает сканировать только петлевой адрес.

    Сканировать внешние адреса приложение не должно: это и медленно, и
    выглядит как сетевая атака. Любой не-loopback адрес заменяется на
    127.0.0.1.
    """
    raw = str(host or "").strip()
    if not raw:
        return LOOPBACK_HOST
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return LOOPBACK_HOST
    return raw if address.is_loopback else LOOPBACK_HOST


def _clamp_port(value: Any) -> Optional[int]:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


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

    probes: List[Dict[str, Any]] = []
    open_port: Optional[int] = None
    for port in ports:
        probe = probe_port(safe_host, port, safe_timeout)
        probes.append(probe)
        if probe["open"]:
            open_port = port
            break

    fallback = default_proxy_port()
    chosen = open_port if open_port is not None else fallback
    if open_port is not None:
        message = f"Локальный прокси найден: {safe_host}:{open_port}"
        logger.info("Автоопределение порта: %s", message)
    else:
        scanned = ", ".join(str(port) for port in ports)
        message = (
            f"Локальный прокси не найден на {safe_host} "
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
        "proxy_url": f"http://{safe_host}:{chosen}",
        "proxy_label": f"{safe_host}:{chosen}",
        "message": message,
        "candidates": ports,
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
            "proxy_url": f"http://{host}:{port}",
            "proxy_label": f"{host}:{port}",
            "message": None,
            "candidates": [port],
            "probes": [],
        }

    result = probe_port(host, port, timeout)
    if result["open"]:
        message = f"Порт {host}:{port} открыт — локальный прокси отвечает"
        logger.info(message)
    else:
        message = (
            f"Порт {host}:{port} не отвечает — локальный прокси не найден. "
            "Проверьте порт в клиенте или выберите режим Direct."
        )
        logger.warning(message)
    return {
        "host": host,
        "port": port,
        "open_port": port if result["open"] else None,
        "found": result["open"],
        "auto": False,
        "proxy_url": f"http://{host}:{port}",
        "proxy_label": f"{host}:{port}",
        "message": message,
        "candidates": [port],
        "probes": [result],
    }


def resolve_proxy_port(
    port: Any = None,
    host: Optional[str] = None,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    probe: bool = True,
) -> Dict[str, Any]:
    """Определяет рабочий порт, не затирая явно выбранный пользователем.

    port=None / 0 / пустая строка — автоопределение. Явно заданный порт
    возвращается как есть, даже если он закрыт: решение об изменении
    принимает пользователь.
    """
    safe_host = normalize_host(host)
    safe_timeout = _safe_timeout(timeout)

    explicit = _clamp_port(port)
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
                "proxy_url": f"http://{safe_host}:{fallback}",
                "proxy_label": f"{safe_host}:{fallback}",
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
    }
