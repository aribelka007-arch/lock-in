from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import ipaddress
import logging
import math
import re
import threading
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from config import (
    ServiceConfigError,
    config,
    validate_service_entry,
    validated_services,
)
from proxy_port import format_proxy_label, format_proxy_url


logger = logging.getLogger("lockin.checker")


# Значения, которыми ipinfo.io и подобные сервисы обозначают отсутствие данных.
# Внимание: одиночные «NA» (Намибия) и «None» (город в Италии) сюда не входят —
# это реальные значения, а не маркеры отсутствия данных.
_UNKNOWN_REGION_VALUES = {
    "",
    "-",
    "—",
    "n/a",
    "null",
    "unknown",
    "нет данных",
}


# Заголовки, которыми CDN/сервис сообщает страну клиента (ISO 3166-1
# alpha-2). Список намеренно короткий: страну показываем только по явному
# заголовку сервиса, а не по догадке из произвольного поля ответа.
SERVICE_COUNTRY_HEADERS = (
    "cf-ipcountry",
    "x-vercel-ip-country",
    "x-country-code",
    "x-ip-country",
    "x-ip-country-code",
    "x-geo-country",
    "x-geoip-country-code",
    "x-client-country",
    "x-country",
)

# Значения, которые встречаются в этих заголовках, но страной не являются:
# Cloudflare отдаёт XX/T1, MaxMind — служебные A1/A2/O1, EU/UN — объединения.
_UNKNOWN_COUNTRY_CODES = {
    "XX",
    "T1",
    "ZZ",
    "AP",
    "A1",
    "A2",
    "O1",
    "EU",
    "UN",
}


def _region_text(value: Any) -> Optional[str]:
    """Приводит поле региона к строке, отбрасывая пустые и «неизвестные» значения."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (Mapping, list, tuple, set)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    text = str(value).strip()
    if not text or text.lower() in _UNKNOWN_REGION_VALUES:
        return None
    return text


def normalize_country_code(value: Any) -> Optional[str]:
    """Приводит значение к ISO 3166-1 alpha-2 или возвращает ``None``.

    Страну считаем известной только при двух ASCII-буквах: длинные названия
    («Germany»), трёхбуквенные коды и служебные маркеры (``XX``, ``T1``)
    не угадываются и не превращаются в выдуманный код.
    """
    text = _region_text(value)
    if not text:
        return None
    # Проверяем исходную строку до upper(): иначе, например, «ß» станет «SS».
    if len(text) != 2 or not text.isascii() or not text.isalpha():
        return None
    code = text.upper()
    if code in _UNKNOWN_COUNTRY_CODES:
        return None
    return code


def service_country_from_headers(headers: Any) -> Optional[str]:
    """Страна клиента из заголовков ответа сервиса (если сервис её сообщил).

    CDN вроде Cloudflare добавляют ``cf-ipcountry``, Vercel —
    ``x-vercel-ip-country``. Порядок проверки фиксирован: первый валидный
    заголовок выигрывает, невалидные значения пропускаются.
    """
    if not isinstance(headers, Mapping):
        return None
    try:
        lowered = {
            str(name).strip().lower(): value for name, value in headers.items()
        }
    except Exception:
        return None
    for name in SERVICE_COUNTRY_HEADERS:
        if name not in lowered:
            continue
        code = normalize_country_code(lowered[name])
        if code:
            return code
    return None


def resolve_service_country(
    reported: Any,
    route_country: Any,
    response_received: bool = True,
) -> Dict[str, Optional[str]]:
    """Определяет страну сервиса и честно помечает источник.

    * ``service`` — страну сообщил сам сервис заголовком ответа;
    * ``route`` — сервис страну не сообщил, показана страна egress-IP по
      данным ipinfo.io; обычно это тот же маршрут, что и у сервисов, но при
      rule-based маршрутизации узлы могут различаться;
    * ``None`` — данных нет. Если HTTP-ответ не получен, страну не
      подставляем: сервис не видел запрос, и это была бы выдумка.
    """
    if not response_received:
        return {"country": None, "country_source": None}
    code = normalize_country_code(reported)
    if code:
        return {"country": code, "country_source": "service"}
    route_code = normalize_country_code(route_country)
    if route_code:
        return {"country": route_code, "country_source": "route"}
    return {"country": None, "country_source": None}


def parse_provider(value: Any) -> Optional[Dict[str, Optional[str]]]:
    """Разбирает провайдера из строки вида «AS15169 Google LLC».

    Возвращает словарь ``{"asn": ..., "name": ...}``; любая из частей может
    быть ``None``. Пустые и некорректные значения дают ``None`` без исключений.
    """
    text = _region_text(value) if isinstance(value, str) else None
    if not text:
        return None
    match = re.match(r"^(AS\d+)\s*(.*)$", text, re.IGNORECASE)
    if match:
        name = match.group(2).strip()
        return {"asn": match.group(1).upper(), "name": name or None}
    return {"asn": None, "name": text}


def _region_provider(value: Any) -> Optional[Dict[str, Optional[str]]]:
    """Провайдер из сырой строки ipinfo или из уже нормализованного словаря."""
    if isinstance(value, Mapping):
        asn = _region_text(value.get("asn"))
        name = _region_text(value.get("name"))
        if not asn and not name:
            return None
        return {"asn": asn, "name": name}
    return parse_provider(value)


def normalize_region(data: Any) -> Dict[str, Any]:
    """Нормализует ответ ipinfo.io в сведения о регионе маршрута.

    Функция не ходит в сеть и не бросает исключений: неполные, пустые и
    некорректные ответы дают поля ``None`` и список ``missing``. Это позволяет
    показывать регион честно, не падая на неожиданном JSON.

    Нормализация идемпотентна: результат можно передать повторно — провайдер
    читается и из ключа ``org`` (сырой ipinfo), и из ключа ``provider``
    (нормализованный результат).
    """
    empty = {
        "ip": None,
        "country": None,
        "region": None,
        "city": None,
        "provider": None,
        "complete": False,
        "missing": ["country", "region", "city", "provider"],
    }
    if not isinstance(data, Mapping):
        return empty

    country = _region_text(data.get("country"))
    if country and len(country) == 2 and country.isalpha():
        country = country.upper()

    provider = _region_provider(data.get("org"))
    if provider is None:
        provider = _region_provider(data.get("provider"))

    result = {
        "ip": _region_text(data.get("ip")),
        "country": country,
        "region": _region_text(data.get("region")),
        "city": _region_text(data.get("city")),
        "provider": provider,
    }
    missing = [
        key
        for key in ("country", "region", "city", "provider")
        if not result[key]
    ]
    result["missing"] = missing
    result["complete"] = not missing
    return result


def _provider_text(provider: Optional[Dict[str, Optional[str]]]) -> str:
    """Короткое текстовое представление провайдера для отчёта."""
    if not provider:
        return "—"
    parts = [provider.get("asn"), provider.get("name")]
    text = " ".join(part for part in parts if part)
    return text or "—"


def compare_regions(first: Any, second: Any) -> Dict[str, Any]:
    """Сравнивает регион двух маршрутов/IP по данным ipinfo.io.

    Итоговый ``status``:
    * ``match`` — страна совпадает и нет известных расхождений города/региона;
    * ``partial`` — страна та же, но город или регион отличаются;
    * ``mismatch`` — страны различаются;
    * ``unknown`` — данных не хватает для сравнения.

    Отсутствующие поля не считаются расхождением: соответствующее сравнение
    получает ``None``, а не ложное «не совпадает».

    Страны сравниваются текстом (ожидается ISO 3166 alpha-2 от ipinfo.io):
    длинные названия вроде «Germany» и код «DE» считаются разными, потому что
    без справочника их сопоставление было бы догадкой.
    """
    left = normalize_region(first)
    right = normalize_region(second)

    def same(field: str) -> Optional[bool]:
        a, b = left[field], right[field]
        if not a or not b:
            return None
        if field == "provider":
            if a.get("asn") and b.get("asn"):
                return a["asn"] == b["asn"]
            return (a.get("name") or "").casefold() == (
                b.get("name") or ""
            ).casefold()
        return a.casefold() == b.casefold()

    same_country = same("country")
    same_region = same("region")
    same_city = same("city")
    same_provider = same("provider")

    if same_country is False:
        status = "mismatch"
        summary = f"Регион не совпадает: {left['country']} → {right['country']}"
    elif same_country is None:
        status = "unknown"
        summary = "Недостаточно данных, чтобы сравнить регион маршрутов"
    elif same_city is False or same_region is False:
        status = "partial"
        summary = "Страна совпадает, но город или регион отличаются"
    else:
        status = "match"
        summary = "Регион маршрутов совпадает"

    labels = {
        "country": "Страна",
        "region": "Регион",
        "city": "Город",
        "provider": "Провайдер",
    }
    differences: List[str] = []
    for field in ("country", "region", "city", "provider"):
        if left[field] is None or right[field] is None:
            continue
        if field == "provider":
            if same_provider is not False:
                continue
            left_text = _provider_text(left[field])
            right_text = _provider_text(right[field])
        else:
            if left[field].casefold() == right[field].casefold():
                continue
            left_text, right_text = left[field], right[field]
        differences.append(f"{labels[field]}: {left_text} → {right_text}")

    return {
        "status": status,
        "summary": summary,
        "same_country": same_country,
        "same_region": same_region,
        "same_city": same_city,
        "same_provider": same_provider,
        "differences": differences,
        "left": left,
        "right": right,
    }


class Checker:
    """Проверка IP и доступности сервисов напрямую или через прокси."""

    # Эхо-сервис, который сообщает, каким резолвером его DNS-запрос был виден.
    DNS_ECHO_URL = "https://edns.ip-api.com/json"
    # Формулировки статусов намеренно разделяют подтверждённую утечку,
    # косвенные признаки и отсутствие признаков. Совпадение резолверов,
    # одна подсеть или общий DNS-провайдер сами по себе не доказывают утечку.
    DNS_STATUS_OK = "Признаков утечки не обнаружено"
    DNS_STATUS_SUSPECT = "Есть признаки возможной утечки"
    DNS_STATUS_LEAK = "Утечка обнаружена"
    DNS_STATUS_ERROR = "Ошибка"

    # Сравнение разных резолверов по подсети: IPv4 /24, IPv6 /64. Для IPv6
    # префикс /24 был бы слишком широким и давал ложные совпадения.
    DNS_IPV4_COMPARE_PREFIX = 24
    DNS_IPV6_COMPARE_PREFIX = 64

    # Ответы, которые при смене ноды в TUN бывают кратковременными:
    # шлюз ещё не переключил маршрут и отвечает 502/503/504.
    RETRYABLE_STATUS_CODES = (502, 503, 504)

    # P0.3: предохранитель от неограниченного чтения тела ответа. Тело
    # читается потоково кусками не больше BODY_CHUNK_SIZE и обрезается на
    # MAX_RESPONSE_BYTES (значение по умолчанию, если конфиг недоступен).
    # Лимит нужен только для защиты памяти: классификация HTTP-статуса
    # выполняется по коду ответа и от полноты тела не зависит.
    DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024
    BODY_CHUNK_SIZE = 64 * 1024

    # Массовая проверка сервисов выполняется конкурентно ограниченным пулом:
    # это ускоряет прогон, но не открывает десятки соединений разом.
    SERVICE_MAX_WORKERS = 6

    # Браузерные заголовки для проверки страниц сервисов: часть сайтов
    # отвечает иначе на «голый» requests. Заголовки не обходят защиту, но
    # убирают ложные отказы, вызванные неполным клиентским запросом.
    BROWSER_HEADERS = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,*/*;q=0.8"
        ),
        "Accept-Language": "en-US,en;q=0.9",
        "Upgrade-Insecure-Requests": "1",
    }

    # Признаки антибот-проверки (в первую очередь Cloudflare). Такой 403
    # означает, что сервер ответил и сеть доступна, но страницу защищает
    # JS/капча. Это не доказательство сетевой блокировки сервиса.
    BOT_CHALLENGE_HEADER_MARKERS = ("challenge", "manage")
    BOT_CHALLENGE_BODY_MARKERS = (
        "just a moment",
        "enable javascript and cookies",
        "checking your browser",
        "challenge-platform",
        "cf-chl",
        "attention required",
        "verify you are human",
    )

    # Для ответа 2xx признаков в теле нужно больше: Cloudflare вставляет
    # Turnstile и скрипты challenge-platform и на обычных страницах. Поэтому
    # успешную страницу считаем антиботом только по явным маркерам самой
    # challenge-страницы (или по заголовку cf-mitigated).
    BOT_CHALLENGE_STRICT_BODY_MARKERS = (
        "just a moment",
        "attention required",
        "cf-chl",
    )

    # HTTP 401 с этими признаками — штатный запрос авторизации сервиса,
    # а не сетевая ошибка и не блокировка. Для OpenAI основной сигнал —
    # заголовок WWW-Authenticate; маркеры тела оставлены запасным
    # вариантом для прокси/шлюзов, которые его не сохраняют.
    AUTH_CHALLENGE_BODY_MARKERS = (
        "missing bearer authentication",
        "invalid_api_key",
        "invalid api key",
        "incorrect api key",
        "provide an api key",
        "authentication required",
    )

    # Признаки недоступности сервиса по стране в теле ответа. Сервис может
    # ответить HTTP 200, но страницей «Gemini пока не поддерживается в вашей
    # стране…»: сеть и HTTP-ответ есть, а доступность продукта из этой страны
    # не подтверждена. Маркеры намеренно узкие, чтобы обычный текст страницы
    # не превращался в ложную «блокировку по региону».
    REGION_UNAVAILABLE_MARKERS = (
        "пока не поддерживается в вашей стране",
        "не поддерживается в вашей стране",
        "not available in your country",
        "isn't available in your country",
        "is not available in your country",
        "unavailable in your country",
    )
    _SCRIPT_STYLE_RE = re.compile(
        r"<(script|style)\b[^>]*>.*?(?:</\1\s*>|$)",
        re.IGNORECASE | re.DOTALL,
    )
    _HTML_TAG_RE = re.compile(r"<[^<>]*>")
    _WHITESPACE_RE = re.compile(r"\s+")

    # Результат проверки сервиса разделён на три независимых слоя:
    # соединение, получение HTTP-ответа и подтверждённая доступность.
    CONNECTION_OK = "ok"
    CONNECTION_TIMEOUT = "timeout"
    CONNECTION_ERROR = "connection_error"
    CONNECTION_REQUEST_ERROR = "request_error"
    CONNECTION_NOT_CHECKED = "not_checked"

    AVAILABILITY_AVAILABLE = "available"
    AVAILABILITY_REDIRECT = "redirect"
    AVAILABILITY_AUTH_REQUIRED = "auth_required"
    AVAILABILITY_ACCESS_DENIED = "access_denied"
    # Успешный HTTP 2xx, тело которого оказалось страницей антибот-проверки.
    # Сеть и HTTP-ответ есть, но доступность сервиса это не подтверждает.
    AVAILABILITY_BOT_CHALLENGE = "bot_challenge"
    # Сервис сообщил в теле ответа, что недоступен в стране клиента. HTTP
    # может быть успешным, но доступность продукта не подтверждена.
    AVAILABILITY_REGION_BLOCKED = "region_blocked"
    # Сервер ограничил частоту запросов: HTTP-ответ получен, но доступность
    # продукта это не подтверждает и не доказывает геоблок.
    AVAILABILITY_RATE_LIMITED = "rate_limited"
    AVAILABILITY_NOT_FOUND = "not_found"
    AVAILABILITY_SERVER_ERROR = "server_error"
    AVAILABILITY_HTTP_ERROR = "http_error"
    AVAILABILITY_INVALID_CONFIG = "invalid_config"
    AVAILABILITY_INTERNAL_ERROR = "internal_error"
    # Для случая «HTTP-ответа нет» слой доступности повторяет слой
    # соединения, но константы объявлены отдельно: потребители не должны
    # зависеть от случайного совпадения строк.
    AVAILABILITY_TIMEOUT = CONNECTION_TIMEOUT
    AVAILABILITY_CONNECTION_ERROR = CONNECTION_ERROR
    AVAILABILITY_REQUEST_ERROR = CONNECTION_REQUEST_ERROR

    PROXY_ERROR_MARKERS = (
        "proxyerror",
        "unable to connect to proxy",
        "cannot connect to proxy",
    )
    CONNECTION_REFUSED_MARKERS = (
        "10061",
        "connection refused",
        "actively refused",
        "no connection could be made",
    )
    CONNECTION_RESET_MARKERS = (
        "10053",
        "10054",
        "connection reset",
        "connection aborted",
    )
    TIMEOUT_MARKERS = (
        "timed out",
        "timeout",
        "10060",
    )
    NETWORK_ERROR_MARKERS = (
        "network is unreachable",
        "getaddrinfo",
        "name or service not known",
        "nodename nor servname",
        "temporary failure in name resolution",
    )

    def __init__(self, mode: Optional[str] = None, proxy_url: Optional[str] = None):
        self.mode = mode if mode is not None else config.MODE
        self.proxy_url = (
            proxy_url
            if proxy_url is not None
            else format_proxy_url(config.PROXY_HOST, config.PROXY_PORT)
        )
        # Сессии живут только на время одного сетевого запроса. Набор нужен,
        # чтобы принудительно закрыть всё, если проверку останавливают или
        # перезапускают (например, после смены ноды в TUN).
        self._sessions: set[requests.Session] = set()
        self._sessions_lock = threading.Lock()
        self._closed = False

    def _new_session(self) -> requests.Session:
        """Создаёт отдельную сессию под один запрос.

        keep-alive между запросами отключён сознательно: после смены ноды
        в TUN ранее установленное соединение может остаться на старом
        маршруте, и приложение продолжит видеть старый IP/DNS/статусы
        сервисов, пока его не перезапустят. Новый TCP-connect всегда идёт
        через актуальный маршрут.
        """
        session = requests.Session()
        # Не подхватываем HTTP(S)_PROXY из окружения: маршрут задаёт режим
        # проверки, а не переменные, выставленные при старте приложения.
        session.trust_env = False
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=1,
            pool_maxsize=1,
            max_retries=0,
        )
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers.update(
            {
                "Connection": "close",
                "Cache-Control": "no-cache",
                "Pragma": "no-cache",
            }
        )
        with self._sessions_lock:
            if self._closed:
                session.close()
                raise requests.exceptions.ConnectionError(
                    "Проверка остановлена до завершения запроса"
                )
            self._sessions.add(session)
        return session

    def _release_session(self, session: requests.Session) -> None:
        with self._sessions_lock:
            self._sessions.discard(session)
        try:
            session.close()
        except Exception:
            logger.debug("Не удалось закрыть HTTP-сессию", exc_info=True)

    def close(self) -> None:
        """Закрывает все сессии проверки, включая прерванный запуск."""
        with self._sessions_lock:
            self._closed = True
            sessions = list(self._sessions)
            self._sessions.clear()
        for session in sessions:
            try:
                session.close()
            except Exception:
                logger.debug("Не удалось закрыть HTTP-сессию", exc_info=True)
        if sessions:
            logger.debug("Проверка закрыта, принудительно закрыто сессий: %s", len(sessions))

    @property
    def closed(self) -> bool:
        with self._sessions_lock:
            return self._closed

    def __enter__(self) -> "Checker":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False

    def _get_proxies(self) -> Optional[Dict[str, str]]:
        if self.mode in ("proxy", "all") and self.proxy_url:
            return {
                "http": self.proxy_url,
                "https": self.proxy_url,
            }
        return None

    def _timeout(self):
        """(connect, read) для обычных запросов.

        Connect-таймаут короткий, чтобы быстро показать «прокси не запущен»,
        read-таймаут длиннее: при переключении ноды в TUN ответ приходит
        с задержкой, и прежние 5 секунд давали ложные обрывы.
        """
        connect_t = max(1, int(getattr(config, "CONNECT_TIMEOUT", 5) or 5))
        read_t = max(connect_t, int(getattr(config, "TIMEOUT", 10) or 10))
        return (connect_t, read_t)

    def _proxy_label(self) -> str:
        """Короткая подпись прокси для сообщений: 127.0.0.1:10809 / [::1]:10809."""
        raw = (self.proxy_url or "").strip()
        if not raw:
            return format_proxy_label(config.PROXY_HOST, config.PROXY_PORT)

        try:
            parsed = urlparse(raw if "://" in raw else f"http://{raw}")
            host = parsed.hostname or config.PROXY_HOST
            port = parsed.port or config.PROXY_PORT
        except ValueError:
            # Битая запись URL не должна превращать сетевую ошибку во
            # внутреннюю: подпись просто откатывается к настройкам конфига.
            return format_proxy_label(config.PROXY_HOST, config.PROXY_PORT)
        return format_proxy_label(host, port)

    def _route_label(self) -> str:
        """Понятная подпись маршрута для лога: «прокси 127.0.0.1:10809»."""
        if self.mode in ("proxy", "all") and self.proxy_url:
            return f"прокси {self._proxy_label()}"
        return "Direct"

    def _retry_attempts(self) -> int:
        try:
            return max(1, int(getattr(config, "RETRY_ATTEMPTS", 2) or 1))
        except (TypeError, ValueError):
            return 1

    def _retry_backoff(self, attempt: int) -> None:
        """Короткая пауза перед повтором; не растягивает проверку надолго."""
        try:
            base = float(getattr(config, "RETRY_BACKOFF", 0.8) or 0.0)
        except (TypeError, ValueError):
            base = 0.0
        if base <= 0:
            return
        time.sleep(min(base * attempt, 3.0))

    @staticmethod
    def _is_retryable(exc: Exception) -> bool:
        # SSL-ошибка не лечится повтором: сертификат не появится от ожидания.
        if isinstance(exc, requests.exceptions.SSLError):
            return False
        return isinstance(
            exc,
            (
                requests.exceptions.ConnectionError,
                requests.exceptions.Timeout,
                requests.exceptions.ChunkedEncodingError,
            ),
        )

    @staticmethod
    def _mark_attempts(exc: Exception, attempts: int) -> None:
        try:
            setattr(exc, "_lockin_attempts", attempts)
        except Exception:
            # Экземпляры requests-исключений поддерживают атрибуты, но
            # проверка не должна падать даже на нестандартном исключении.
            pass

    def _max_response_bytes(self) -> int:
        """Предел читаемого тела ответа в байтах.

        Значение берётся из config.MAX_RESPONSE_BYTES (переменная окружения
        TEST_MAX_RESPONSE_BYTES). Некорректное или неположительное значение
        откатывается к DEFAULT_MAX_RESPONSE_BYTES, чтобы лимит нельзя было
        случайно отключить.
        """
        value = getattr(
            config, "MAX_RESPONSE_BYTES", self.DEFAULT_MAX_RESPONSE_BYTES
        )
        if isinstance(value, bool):
            return self.DEFAULT_MAX_RESPONSE_BYTES
        try:
            limit = int(value)
        except (TypeError, ValueError):
            return self.DEFAULT_MAX_RESPONSE_BYTES
        if limit <= 0:
            return self.DEFAULT_MAX_RESPONSE_BYTES
        return limit

    @classmethod
    def _read_limited_body(
        cls, response: requests.Response, limit: int
    ) -> tuple[bytes, bool]:
        """Читает тело ответа не больше limit байт.

        Возвращает (тело, признак_обрезки). При превышении лимита чтение
        прекращается, соединение закрывается, а тело обрезается до limit:
        остаток большого ответа не попадает в память. Если сервер заранее
        сообщил Content-Length больше лимита, тело не читается вовсе.

        Прочитанное тело кладётся в response._content, поэтому response.json()
        и response.content работают как раньше. Признак обрезки сохраняется в
        response._lockin_body_truncated, фактический размер — в
        response._lockin_body_bytes.
        """
        response_limit = max(0, int(limit))
        chunks: List[bytes] = []
        total = 0
        truncated = False

        declared_length: Optional[int] = None
        headers = getattr(response, "headers", None)
        if headers is not None:
            try:
                raw_length = headers.get("Content-Length")
            except Exception:
                raw_length = None
            if raw_length is not None:
                try:
                    declared_length = int(str(raw_length).strip())
                except (TypeError, ValueError):
                    declared_length = None

        if declared_length is not None and declared_length > response_limit:
            # Читать заведомо лишнее незачем: статус уже получен, а тело
            # проверкам доступности не требуется.
            truncated = True
        else:
            try:
                for chunk in response.iter_content(chunk_size=cls.BODY_CHUNK_SIZE):
                    if not chunk:
                        continue
                    remaining = response_limit - total
                    if len(chunk) > remaining:
                        if remaining > 0:
                            chunks.append(chunk[:remaining])
                            total += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)
            except BaseException:
                try:
                    response.close()
                except Exception:
                    logger.debug(
                        "Не удалось закрыть ответ после ошибки чтения",
                        exc_info=True,
                    )
                raise

        body = b"".join(chunks)
        try:
            response._content = body
            response._content_consumed = True
            response._lockin_body_truncated = truncated
            response._lockin_body_bytes = total
        except Exception:
            # Заглушка ответа в тестах может запрещать запись атрибутов;
            # это не должно ломать саму проверку.
            logger.debug("Не удалось сохранить тело ответа", exc_info=True)

        if truncated:
            try:
                response.close()
            except Exception:
                logger.debug(
                    "Не удалось закрыть обрезанный ответ", exc_info=True
                )
        return body, truncated

    def _request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> requests.Response:
        """Запрос с повтором при обрыве/таймауте и кратковременных 502-504.

        Каждая попытка выполняется в новой сессии: после смены ноды в TUN
        это гарантирует свежий TCP-connect через актуальный маршрут, а не
        переиспользование keep-alive сокета со старой ноды. Повторяются
        только транспортные ошибки: осмысленный HTTP-ответ (401, 403,
        404 и т. п.) возвращается сразу и не тратит время.
        """
        attempts = self._retry_attempts()
        last_exc: Optional[requests.RequestException] = None

        for attempt in range(1, attempts + 1):
            session = self._new_session()
            logger.debug(
                "Запрос %s %s через %s (попытка %s/%s)",
                method,
                url,
                self._route_label(),
                attempt,
                attempts,
            )
            try:
                # stream=True обязателен: иначе requests прочитает всё тело
                # в память до того, как сработает наш лимит.
                kwargs["stream"] = True
                response = session.request(method=method, url=url, **kwargs)
                if (
                    response.status_code in self.RETRYABLE_STATUS_CODES
                    and attempt < attempts
                ):
                    logger.warning(
                        "Повтор запроса (%s/%s) к %s после HTTP %s",
                        attempt,
                        attempts,
                        url,
                        response.status_code,
                    )
                    response.close()
                    self._release_session(session)
                    self._retry_backoff(attempt)
                    continue
                # Тело читаем, пока сессия ещё жива, но не больше лимита:
                # остаток большого ответа не попадает в память.
                self._read_limited_body(response, self._max_response_bytes())
            except requests.RequestException as exc:
                last_exc = exc
                self._release_session(session)
                if attempt >= attempts or not self._is_retryable(exc):
                    self._mark_attempts(exc, attempt)
                    raise
                logger.warning(
                    "Повтор запроса (%s/%s) к %s после ошибки: %s",
                    attempt,
                    attempts,
                    url,
                    self._raw_error(exc),
                )
                self._retry_backoff(attempt)
                continue
            except Exception:
                self._release_session(session)
                raise
            else:
                # Даже успешный ответ больше не держит сокет: следующая
                # попытка/проверка создаст новое соединение.
                self._release_session(session)

            return response

        # Сюда можно попасть только при attempts <= 0, но оставляем
        # понятную ошибку вместо неявного None.
        if last_exc is not None:
            raise last_exc
        raise requests.exceptions.ConnectionError(f"Не удалось выполнить запрос: {url}")

    @staticmethod
    def _attempts_suffix(exc: Exception) -> str:
        attempts = int(getattr(exc, "_lockin_attempts", 1) or 1)
        return f" (попыток: {attempts})" if attempts > 1 else ""

    def _friendly_connection_error(self, exc: Exception) -> str:
        """Короткое сообщение для UI; полный текст остаётся в raw_error/логах."""
        text = f"{type(exc).__name__}: {exc}".lower()
        using_proxy = self._get_proxies() is not None
        proxy = self._proxy_label()
        read_timeout_value = max(1, int(getattr(config, "TIMEOUT", 10) or 10))
        connect_timeout_value = max(
            1, int(getattr(config, "CONNECT_TIMEOUT", 5) or 5)
        )
        suffix = self._attempts_suffix(exc)

        connect_timeout = isinstance(exc, requests.exceptions.ConnectTimeout)
        read_timeout = (
            isinstance(exc, requests.exceptions.ReadTimeout)
            or "read timed out" in text
        )
        is_timeout = isinstance(exc, requests.exceptions.Timeout) or any(
            marker in text for marker in self.TIMEOUT_MARKERS
        )
        is_proxy = isinstance(exc, requests.exceptions.ProxyError) or any(
            marker in text for marker in self.PROXY_ERROR_MARKERS
        )
        is_refused = any(marker in text for marker in self.CONNECTION_REFUSED_MARKERS)
        is_reset = any(marker in text for marker in self.CONNECTION_RESET_MARKERS)

        if using_proxy and connect_timeout:
            return (
                f"Прокси {proxy} не отвечает (таймаут {connect_timeout_value} с) — "
                f"проверь порт и запуск прокси{suffix}"
            )

        if using_proxy and (is_refused or is_proxy):
            return (
                f"Прокси {proxy} недоступен — проверь порт и запуск прокси{suffix}"
            )

        if using_proxy and (is_reset or read_timeout or is_timeout):
            return (
                f"Соединение через прокси {proxy} прервалось — вероятно, нода ещё "
                f"переключается; повтори проверку{suffix}"
            )

        if read_timeout:
            return (
                f"Сервис не ответил за {read_timeout_value} с — таймаут чтения"
                f"{suffix}"
            )

        if is_timeout or connect_timeout:
            return (
                f"Не удалось подключиться за {connect_timeout_value} с — таймаут"
                f"{suffix}"
            )

        if is_refused:
            return f"Соединение отклонено — сервис недоступен{suffix}"

        if is_reset:
            return f"Соединение сброшено — сервис или прокси прервал запрос{suffix}"

        if any(marker in text for marker in self.NETWORK_ERROR_MARKERS):
            return f"Нет доступа к сети — проверь интернет или DNS{suffix}"

        if (
            isinstance(exc, requests.exceptions.SSLError)
            or "ssl" in text
            or "certificate verify failed" in text
        ):
            return (
                "Ошибка TLS/SSL — не удалось установить защищённое соединение"
                f"{suffix}"
            )

        if isinstance(exc, requests.exceptions.ConnectionError):
            return f"Ошибка соединения — проверь интернет или прокси{suffix}"

        return f"Не удалось выполнить запрос — проверь настройки соединения{suffix}"

    @staticmethod
    def _raw_error(exc: Exception) -> str:
        return f"{type(exc).__name__}: {exc}"

    @staticmethod
    def _as_text(value: Any) -> str:
        """Скаляр из внешнего JSON как строка.

        Словари, списки и прочие неожиданные вложенные значения не должны
        приводить к TypeError/AttributeError: для них возвращается пустая
        строка, а вызывающий код подставляет значение по умолчанию.
        """
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, float):
            return str(value) if math.isfinite(value) else ""
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        return ""

    @staticmethod
    def _latency_ms(started: float) -> int:
        """Задержка в миллисекундах по монотонным часам.

        time.monotonic() не зависит от перевода системных часов, поэтому
        сдвиг времени не даёт отрицательную или скачкообразную задержку.
        Если значение всё же оказалось отрицательным или нечисловым,
        возвращаем 0 вместо некорректного замера.
        """
        if isinstance(started, bool) or not isinstance(started, (int, float)):
            return 0
        try:
            elapsed = time.monotonic() - started
            if (
                not isinstance(elapsed, (int, float))
                or not math.isfinite(elapsed)
                or elapsed < 0
            ):
                return 0
            return round(elapsed * 1000)
        except (TypeError, ValueError, OverflowError):
            return 0

    def _dns_timeout(self, short: bool = False):
        base = max(2, int(getattr(config, "TIMEOUT", 10) or 10))
        if short:
            # Сравнительный прямой запрос не должен заметно тормозить проверку,
            # но 3 секунд на старте TUN мало — даём до 5.
            base = min(base, 5)
        connect_t = min(
            max(1, int(getattr(config, "CONNECT_TIMEOUT", 5) or 5)), 3
        )
        return (connect_t, base)

    def _dns_probe(self, proxies: Optional[Dict[str, str]]) -> Dict[str, Any]:
        """Спросить DNS-эхо-сервис, какой резолвер он видит.

        proxies=None — запрос идёт напрямую (системный DNS).
        Иначе — через прокси, то есть имя резолвит уже сам прокси.
        """
        start_time = time.monotonic()
        try:
            response = self._request(
                "GET",
                self.DNS_ECHO_URL,
                proxies=proxies,
                timeout=self._dns_timeout(short=proxies is None),
                headers={"User-Agent": "LOCK.IN/1.0"},
            )
            latency = self._latency_ms(start_time)
        except requests.RequestException as e:
            return {
                "ok": False,
                "resolver": None,
                "resolver_geo": None,
                "latency_ms": self._latency_ms(start_time),
                "error": self._friendly_connection_error(e),
                "raw_error": self._raw_error(e),
            }
        except Exception as e:  # проверка DNS не должна ронять run_check
            return {
                "ok": False,
                "resolver": None,
                "resolver_geo": None,
                "latency_ms": self._latency_ms(start_time),
                "error": "Не удалось выполнить DNS-запрос",
                "raw_error": self._raw_error(e),
            }

        if response.status_code != 200:
            return {
                "ok": False,
                "resolver": None,
                "resolver_geo": None,
                "latency_ms": latency,
                "error": f"DNS-сервис ответил HTTP {response.status_code}",
                "raw_error": f"HTTP Error: {response.status_code}",
            }

        try:
            payload = response.json()
        except ValueError:
            payload = None
        # Внешний сервис может вернуть не словарь или вложить в dns список/
        # строку — это не должно давать AttributeError/TypeError.
        dns_data = payload.get("dns") if isinstance(payload, dict) else None
        if not isinstance(dns_data, dict):
            dns_data = {}
        resolver = self._as_text(dns_data.get("ip"))
        if not resolver:
            return {
                "ok": False,
                "resolver": None,
                "resolver_geo": None,
                "latency_ms": latency,
                "error": "DNS-сервис вернул некорректный ответ",
                "raw_error": "unexpected JSON payload",
            }

        geo = self._as_text(dns_data.get("geo")) or None
        return {
            "ok": True,
            "resolver": resolver,
            "resolver_geo": geo,
            "latency_ms": latency,
            "error": None,
            "raw_error": None,
        }

    @staticmethod
    def _normalize_resolver(value: Optional[str]):
        """Разбирает резолвер как IP, сохраняя IPv4-адрес из IPv4-mapped IPv6."""
        if not isinstance(value, str):
            return None
        text = value.strip()
        if not text:
            return None
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return None
        mapped = getattr(address, "ipv4_mapped", None)
        return mapped or address

    @classmethod
    def _resolver_network(cls, address):
        prefix = (
            cls.DNS_IPV4_COMPARE_PREFIX
            if address.version == 4
            else cls.DNS_IPV6_COMPARE_PREFIX
        )
        return ipaddress.ip_network(f"{address}/{prefix}", strict=False), prefix

    @staticmethod
    def _provider_key(value: Optional[str]) -> Optional[str]:
        """Нормализует гео-метку/провайдера; служебные значения не сравниваем."""
        if not isinstance(value, str):
            return None
        text = value.strip().lower()
        if not text or text in {"—", "-", "unknown", "n/a", "none"}:
            return None
        return text

    @classmethod
    def _classify_dns_leak(
        cls,
        resolver: str,
        resolver_geo: Optional[str],
        system_resolver: Optional[str],
        system_geo: Optional[str],
        system_available: bool,
    ) -> Dict[str, Any]:
        """Классифицирует DNS-маршрут по трём уровням достоверности.

        Возвращает статус, понятное объяснение и структурированные данные,
        на которых основан вывод. Подтверждённая утечка требует прямого
        совпадения IP-адресов резолверов. Одна подсеть, общий провайдер,
        локальный резолвер или недоступный системный DNS-сервис дают только
        косвенные признаки либо неполную проверку.
        """
        proxy_address = cls._normalize_resolver(resolver)
        system_address = cls._normalize_resolver(system_resolver)
        same_resolver = bool(
            proxy_address and system_address and proxy_address == system_address
        )
        same_subnet = False
        prefix = None
        if (
            proxy_address
            and system_address
            and proxy_address.version == system_address.version
        ):
            proxy_network, prefix = cls._resolver_network(proxy_address)
            system_network, _ = cls._resolver_network(system_address)
            same_subnet = proxy_network == system_network

        proxy_provider = cls._provider_key(resolver_geo)
        system_provider = cls._provider_key(system_geo)
        same_provider = bool(
            proxy_provider
            and system_provider
            and proxy_provider == system_provider
        )

        evidence = {
            "proxy_resolver": resolver or None,
            "proxy_resolver_geo": resolver_geo or None,
            "system_resolver": system_resolver or None,
            "system_resolver_geo": system_geo or None,
            "system_probe_available": bool(system_available),
            "comparison_performed": bool(
                proxy_address and system_available and system_address
            ),
            "same_resolver": same_resolver,
            "same_subnet": same_subnet,
            "same_provider": same_provider,
        }

        if not proxy_address:
            system_note = (
                f"системный резолвер: {system_resolver}"
                if system_available and system_address
                else "системный DNS недоступен или не распознан"
            )
            return {
                "status": cls.DNS_STATUS_OK,
                "detail": (
                    f"Резолвер через прокси ({resolver}) не распознан как "
                    f"IP-адрес; {system_note}. Сравнение неполное — "
                    "признаков утечки не обнаружено"
                ),
                "evidence": evidence,
            }

        if not proxy_address.is_global:
            system_note = (
                f"системный резолвер: {system_resolver}"
                if system_available and system_address
                else "системный DNS недоступен или не распознан"
            )
            return {
                "status": cls.DNS_STATUS_SUSPECT,
                "detail": (
                    f"Резолвер через прокси локальный или приватный "
                    f"({resolver}); {system_note}. Это косвенный признак, "
                    "а не подтверждённая утечка"
                ),
                "evidence": evidence,
            }

        if not system_available:
            return {
                "status": cls.DNS_STATUS_OK,
                "detail": (
                    f"Резолвер через прокси: {resolver}. Системный DNS-сервис "
                    "недоступен, сравнить резолверы не удалось. Признаков "
                    "утечки не обнаружено, но проверка неполная"
                ),
                "evidence": evidence,
            }

        if not system_address:
            return {
                "status": cls.DNS_STATUS_OK,
                "detail": (
                    f"Резолвер через прокси: {resolver}. Системный DNS-сервис "
                    f"ответил, но резолвер ({system_resolver}) не распознан "
                    "как IP-адрес. Сравнение неполное — признаков утечки "
                    "не обнаружено"
                ),
                "evidence": evidence,
            }

        if same_resolver:
            return {
                "status": cls.DNS_STATUS_LEAK,
                "detail": (
                    f"Резолвер через прокси и системный резолвер совпадают "
                    f"({resolver}). Это прямое совпадение IP-адресов: "
                    "DNS-запросы идут через системный резолвер"
                ),
                "evidence": evidence,
            }

        if same_subnet:
            return {
                "status": cls.DNS_STATUS_SUSPECT,
                "detail": (
                    f"Резолверы различаются ({resolver} через прокси и "
                    f"{system_resolver} напрямую), но находятся в одной "
                    f"подсети /{prefix}. Это косвенный признак возможной "
                    "утечки, а не доказательство"
                ),
                "evidence": evidence,
            }

        if same_provider:
            return {
                "status": cls.DNS_STATUS_SUSPECT,
                "detail": (
                    f"Резолверы различаются ({resolver} через прокси и "
                    f"{system_resolver} напрямую), но совпадает "
                    f"DNS-провайдер/гео-метка ({resolver_geo}). Это косвенный "
                    "признак возможной утечки, а не доказательство"
                ),
                "evidence": evidence,
            }

        return {
            "status": cls.DNS_STATUS_OK,
            "detail": (
                f"Резолверы различаются: {resolver} через прокси и "
                f"{system_resolver} напрямую; разные подсети и DNS-провайдеры. "
                "Признаков утечки не обнаружено"
            ),
            "evidence": evidence,
        }

    def _dns_error_result(
        self,
        using_proxy: bool,
        message: str,
        latency_ms: Optional[int] = None,
        raw_error: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "success": False,
            "status": self.DNS_STATUS_ERROR,
            "mode": "proxy" if using_proxy else "direct",
            "mode_label": (
                f"через прокси {self._proxy_label()}"
                if using_proxy
                else "системный (Direct)"
            ),
            "resolver": "—",
            "resolver_geo": None,
            "system_resolver": None,
            "latency_ms": latency_ms,
            "detail": message,
            "error": message,
            "raw_error": raw_error,
            "evidence": {
                "proxy_resolver": None,
                "proxy_resolver_geo": None,
                "system_resolver": None,
                "system_resolver_geo": None,
                "system_probe_available": False,
                "comparison_performed": False,
                "same_resolver": False,
                "same_subnet": False,
                "same_provider": False,
            },
        }

    def check_dns(self) -> Dict[str, Any]:
        """Проверка того, куда уходят DNS-запросы (без TUN, через HTTP-прокси).

        Всегда возвращает словарь, при ошибках — со статусом «Ошибка»
        и коротким пояснением, без исключений наружу.
        """
        try:
            result = self._run_dns_check()
        except Exception as e:
            using_proxy = self._get_proxies() is not None
            logger.warning(
                "DNS-проверка через %s завершилась ошибкой: %s",
                self._route_label(),
                self._raw_error(e),
            )
            return self._dns_error_result(
                using_proxy,
                "Не удалось выполнить DNS-проверку — подробности в логе",
                raw_error=self._raw_error(e),
            )

        logger.info(
            "DNS-проверка через %s: %s, резолвер %s",
            self._route_label(),
            result.get("status") or "—",
            result.get("resolver") or "—",
        )
        return result

    def _run_dns_check(self) -> Dict[str, Any]:
        proxies = self._get_proxies()
        using_proxy = proxies is not None

        probe = self._dns_probe(proxies)
        if not probe.get("ok"):
            message = probe.get("error") or "Не удалось проверить DNS"
            return self._dns_error_result(
                using_proxy,
                message,
                latency_ms=probe.get("latency_ms"),
                raw_error=probe.get("raw_error"),
            )

        resolver = probe.get("resolver") or "—"
        geo = probe.get("resolver_geo")
        latency = probe.get("latency_ms")

        if not using_proxy:
            return {
                "success": True,
                "status": self.DNS_STATUS_OK,
                "mode": "direct",
                "mode_label": "системный (Direct)",
                "resolver": resolver,
                "resolver_geo": geo,
                "system_resolver": resolver,
                "latency_ms": latency,
                "detail": (
                    f"Режим Direct: DNS идёт через системный резолвер "
                    f"({resolver}). Это ожидаемое поведение, проверка "
                    "утечки через прокси не выполнялась"
                ),
                "error": None,
                "raw_error": None,
                "evidence": {
                    "proxy_resolver": None,
                    "proxy_resolver_geo": None,
                    "system_resolver": resolver,
                    "system_resolver_geo": geo,
                    "system_probe_available": True,
                    "same_resolver": False,
                    "same_subnet": False,
                    "same_provider": False,
                    "comparison_performed": False,
                },
            }

        # Сравнение с системным резолвером — по возможности (прямой запрос может быть закрыт).
        system_probe = self._dns_probe(None)
        system_ok = bool(system_probe.get("ok"))
        system_resolver = system_probe.get("resolver") if system_ok else None
        system_geo = system_probe.get("resolver_geo") if system_ok else None

        classification = self._classify_dns_leak(
            resolver,
            geo,
            system_resolver,
            system_geo,
            system_ok,
        )
        return {
            "success": True,
            "status": classification["status"],
            "mode": "proxy",
            "mode_label": f"через прокси {self._proxy_label()}",
            "resolver": resolver,
            "resolver_geo": geo,
            "system_resolver": system_resolver,
            "latency_ms": latency,
            "detail": classification["detail"],
            "error": None,
            "raw_error": None,
            "evidence": classification["evidence"],
        }

    def get_ip_info(self) -> Dict[str, Any]:
        proxies = self._get_proxies()
        start_time = time.monotonic()

        try:
            response = self._request(
                "GET",
                config.IPINFO_URL,
                proxies=proxies,
                timeout=self._timeout(),
                headers={"User-Agent": "ClashUnlockTester/1.0"},
            )
            latency = self._latency_ms(start_time)

            if response.status_code == 200:
                try:
                    data = response.json()
                except ValueError:
                    return {
                        "success": False,
                        "error": "ipinfo.io вернул некорректный JSON",
                        "raw_error": "ValueError: invalid JSON payload",
                        "latency_ms": latency,
                    }
                if not isinstance(data, dict):
                    return {
                        "success": False,
                        "error": "ipinfo.io вернул неожиданный формат ответа",
                        "raw_error": (
                            f"unexpected JSON payload: {type(data).__name__}"
                        ),
                        "latency_ms": latency,
                    }

                fields = {
                    key: self._as_text(data.get(key)) or "N/A"
                    for key in ("ip", "city", "region", "country", "org", "loc")
                }
                logger.debug(
                    "IP получен через %s: %s (%s мс)",
                    self._route_label(),
                    fields["ip"],
                    latency,
                )
                return {
                    "success": True,
                    "ip": fields["ip"],
                    "city": fields["city"],
                    "region": fields["region"],
                    "country": fields["country"],
                    "org": fields["org"],
                    "loc": fields["loc"],
                    "latency_ms": latency,
                    "error": None,
                    "raw_error": None,
                }

            return {
                "success": False,
                "error": f"ipinfo.io вернул HTTP {response.status_code}",
                "raw_error": f"HTTP Error: {response.status_code}",
                "latency_ms": latency,
            }
        except requests.RequestException as e:
            latency = self._latency_ms(start_time)
            return {
                "success": False,
                "error": self._friendly_connection_error(e),
                "raw_error": self._raw_error(e),
                "latency_ms": latency,
            }
        except Exception as e:
            logger.exception("Не удалось получить IP")
            latency = self._latency_ms(start_time)
            return {
                "success": False,
                "error": "Внутренняя ошибка при получении IP — подробности в логе",
                "raw_error": self._raw_error(e),
                "latency_ms": latency,
            }

    @staticmethod
    def _response_header(response: Any, name: str) -> str:
        """Значение заголовка ответа без падения на заглушках в тестах."""
        headers = getattr(response, "headers", None)
        if headers is None:
            return ""
        try:
            value = headers.get(name)
        except Exception:
            return ""
        return str(value or "").strip()

    @classmethod
    def _is_bot_challenge(cls, response: Any, strict: bool = False) -> bool:
        """Похож ли ответ на антибот-проверку, а не на блокировку сети.

        Cloudflare помечает такие ответы заголовком ``cf-mitigated:
        challenge``. Дополнительно проверяем начало тела: у заглушек в
        тестах заголовков и тела может не быть — это не ошибка.

        ``strict`` включает узкий набор маркеров для успешного 2xx: скрипты
        Turnstile встречаются и на обычных страницах, поэтому широкие
        текстовые признаки там давали бы ложные срабатывания.
        """
        mitigated = cls._response_header(response, "cf-mitigated").lower()
        if any(marker in mitigated for marker in cls.BOT_CHALLENGE_HEADER_MARKERS):
            return True

        content = getattr(response, "_content", None)
        if isinstance(content, str):
            snippet = content[:65536].lower()
        elif isinstance(content, (bytes, bytearray)):
            snippet = bytes(content[:65536]).decode("utf-8", "ignore").lower()
        else:
            return False
        markers = (
            cls.BOT_CHALLENGE_STRICT_BODY_MARKERS
            if strict
            else cls.BOT_CHALLENGE_BODY_MARKERS
        )
        return any(marker in snippet for marker in markers)

    @classmethod
    def _is_auth_challenge(cls, response: Any) -> bool:
        """Запросил ли сервис авторизацию в ответе 401.

        Основной признак — заголовок ``WWW-Authenticate``: так сервер сам
        сообщает, что ресурс существует и требует вход, а не блокирует сеть.
        Для OpenAI это ``Bearer realm="OpenAI API"``. Заголовок
        ``Proxy-Authenticate`` относится к авторизации прокси и сервисом не
        считается. Если промежуточный слой потерял заголовок, допускаем
        явные маркеры авторизации в JSON-теле, но не путаем их с ответом
        прокси «Proxy Authentication Required».
        """
        if cls._response_header(response, "www-authenticate"):
            return True
        if cls._response_header(response, "proxy-authenticate"):
            return False

        content = getattr(response, "_content", None)
        if isinstance(content, str):
            snippet = content[:16384].lower()
        elif isinstance(content, (bytes, bytearray)):
            snippet = bytes(content[:16384]).decode("utf-8", "ignore").lower()
        else:
            return False
        if "proxy authentication required" in snippet:
            return False
        return any(marker in snippet for marker in cls.AUTH_CHALLENGE_BODY_MARKERS)

    @classmethod
    def _body_decoded_texts(cls, response: Any) -> List[str]:
        """Декодирует уже прочитанное тело без снятия разметки.

        Нужен для ``country_regex``: код страны часто лежит в JSON внутри
        ``<script>``, который вырезается при поиске видимых текстовых
        маркеров. Дополнительных запросов и чтения нет: используется только
        ``response._content``, уже ограниченный лимитом тела.
        """
        content = getattr(response, "_content", None)
        if isinstance(content, str):
            texts = [content]
        elif isinstance(content, (bytes, bytearray)):
            raw = bytes(content)
            texts = [raw.decode("utf-8", "ignore")]
            encoding = getattr(response, "encoding", None)
            if isinstance(encoding, str) and encoding.strip():
                normalized_encoding = encoding.strip().lower().replace("_", "-")
                if normalized_encoding not in ("utf-8", "utf8"):
                    try:
                        texts.append(raw.decode(encoding, "ignore"))
                    except (LookupError, TypeError):
                        logger.debug(
                            "Неизвестная кодировка ответа %r", encoding
                        )
        else:
            return []

        variants: List[str] = []
        for text in texts:
            if text and text not in variants:
                variants.append(text)
        return variants

    @classmethod
    def _body_text_variants(cls, response: Any) -> List[str]:
        """Нормализует уже прочитанное тело для поиска текстовых маркеров.

        Читает только ``response._content`` — то, что уже попало в память
        под действующим лимитом тела. Дополнительных запросов и чтения нет.
        Тело декодируется двумя способами (UTF-8 с игнорированием битых
        байтов и объявленная кодировка ответа), чтобы не потерять маркер
        из-за неверного charset или обрыва посередине символа. Из HTML
        вырезаются script/style и теги, сущности декодируются, регистр и
        пробелы/переносы нормализуются. Битый или обрезанный HTML не
        вызывает исключений.
        """
        texts: List[str] = []
        for text in cls._body_decoded_texts(response):
            normalized = cls._normalize_marker_text(text)
            if normalized and normalized not in texts:
                texts.append(normalized)
        return texts

    @classmethod
    def _normalize_marker_text(cls, text: str) -> str:
        """Снимает разметку и нормализует текст для поиска маркера."""
        text = cls._SCRIPT_STYLE_RE.sub(" ", text)
        # Теги вырезаем до декодирования сущностей: экранированный текст
        # (&lt;b&gt;) — это видимый текст, а не разметка.
        text = cls._HTML_TAG_RE.sub(" ", text)
        try:
            text = html.unescape(text)
        except Exception:
            logger.debug("Не удалось декодировать HTML-сущности", exc_info=True)
        # Типографские апострофы приводим к ASCII: «isn’t» → «isn't».
        text = text.replace("\u2019", "'").replace("\u2018", "'")
        text = text.replace("\xa0", " ")
        return cls._WHITESPACE_RE.sub(" ", text).casefold().strip()

    @classmethod
    def _region_unavailable_in_body(cls, response: Any) -> bool:
        """Сообщает ли уже прочитанное тело о недоступности по стране."""
        for text in cls._body_text_variants(response):
            if any(
                marker.casefold() in text
                for marker in cls.REGION_UNAVAILABLE_MARKERS
            ):
                return True
        return False

    @staticmethod
    def _patterns(patterns: Any) -> List[str]:
        """Нормализует декларативные подстроки из конфига сервиса."""
        if not isinstance(patterns, (list, tuple)):
            return []
        needles: List[str] = []
        for pattern in patterns:
            if not isinstance(pattern, str):
                continue
            text = pattern.strip().casefold()
            if text and text not in needles:
                needles.append(text)
        return needles

    @classmethod
    def _service_url_blocked(cls, response: Any, patterns: Any) -> bool:
        """Совпала ли подстрока с конечным URL или адресом редиректа.

        ``requests`` при ``allow_redirects=True`` оставляет цепочку в
        ``response.history``, а конечный адрес — в ``response.url``. Геоблок
        вроде Netflix ``/unavailable`` виден именно там, даже если сервер
        штатно ответил 200 HTML-страницей.
        """
        needles = cls._patterns(patterns)
        if not needles:
            return False

        urls: List[str] = []
        final_url = getattr(response, "url", None)
        if isinstance(final_url, str) and final_url:
            urls.append(final_url)
        history = getattr(response, "history", None)
        if isinstance(history, (list, tuple)):
            for previous in history:
                url = getattr(previous, "url", None)
                if isinstance(url, str) and url:
                    urls.append(url)
        return any(needle in url.casefold() for url in urls for needle in needles)

    @classmethod
    def _service_body_blocked(cls, response: Any, patterns: Any) -> bool:
        """Найдена ли в теле декларативная фраза геоблока.

        Использует уже прочитанное и ограниченное лимитом тело, поэтому
        поиск маркера не скачивает лишние мегабайты. Фразы с пробелами
        ищутся только в видимом тексте (чтобы строка i18n в JS-бандле не
        давала ложный геоблок), а технические токены без пробелов — и в
        сыром теле: так находятся ``"code":-10403``, id/класс
        ``app-unavailable-in-region`` и подобные маркеры.
        """
        needles = cls._patterns(patterns)
        if not needles:
            return False

        phrase_needles = [
            needle for needle in needles if any(char.isspace() for char in needle)
        ]
        technical_needles = [
            needle
            for needle in needles
            if not any(char.isspace() for char in needle)
        ]

        if technical_needles:
            for text in cls._body_decoded_texts(response):
                lowered = text.casefold()
                if any(needle in lowered for needle in technical_needles):
                    return True

        if phrase_needles:
            for text in cls._body_text_variants(response):
                if any(needle in text for needle in phrase_needles):
                    return True
        return False

    @classmethod
    def _service_region_blocked(cls, response: Any, service: Any) -> bool:
        """Все признаки геоблока сервиса: общие фразы, URL и тело правил."""
        if cls._region_unavailable_in_body(response):
            return True
        if not isinstance(service, Mapping):
            return False
        return cls._service_url_blocked(
            response, service.get("blocked_url_patterns")
        ) or cls._service_body_blocked(
            response, service.get("blocked_body_patterns")
        )

    @classmethod
    def _country_from_body_regex(cls, response: Any, pattern: Any) -> Optional[str]:
        """ISO-код страны из тела ответа по декларативному выражению.

        Ищет по сырому декодированному телу (включая JSON внутри
        ``<script>``), но только в пределах уже прочитанного лимита. Первая
        валидная группа нормализуется тем же правилом, что и заголовки:
        служебные ``XX``/``T1`` страной не считаются.
        """
        if not isinstance(pattern, str) or not pattern.strip():
            return None
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error:
            logger.warning("Некорректное country_regex пропущено: %r", pattern)
            return None
        for text in cls._body_decoded_texts(response):
            match = compiled.search(text)
            if not match:
                continue
            for group in match.groups():
                code = normalize_country_code(group)
                if code:
                    return code
        return None

    @classmethod
    def _service_country_from_response(
        cls, response: Any, country_regex: Any = None
    ) -> Optional[str]:
        """Страна сервиса: заголовок ответа/редиректа, затем тело по regex."""
        code = service_country_from_headers(getattr(response, "headers", None))
        if code:
            return code

        history = getattr(response, "history", None)
        if isinstance(history, (list, tuple)):
            for previous in reversed(history):
                code = service_country_from_headers(
                    getattr(previous, "headers", None)
                )
                if code:
                    return code

        return cls._country_from_body_regex(response, country_regex)

    @staticmethod
    def _service_probe_url(service: Dict[str, Any]) -> str:
        """Целевой URL проверки: probe_url, иначе обязательный url."""
        return service.get("probe_url") or service["url"]

    @classmethod
    def _service_headers(cls) -> Dict[str, str]:
        """Копия браузерных заголовков: requests не должен менять словарь класса."""
        return dict(cls.BROWSER_HEADERS)

    @staticmethod
    def _status_group(status_code: int) -> str:
        """Группа HTTP-статуса для прозрачного разбора результата."""
        if 200 <= status_code < 300:
            return "2xx"
        if 300 <= status_code < 400:
            return "3xx"
        if status_code == 401:
            return "401"
        if status_code == 403:
            return "403"
        if status_code == 404:
            return "404"
        if status_code == 429:
            return "429"
        if 500 <= status_code < 600:
            return "5xx"
        if 400 <= status_code < 500:
            return "4xx"
        return "other"

    @classmethod
    def _classify_connection_error(cls, exc: Exception) -> str:
        """Отличает тайм-аут от прочей ошибки соединения.

        Это слой сети: HTTP-ответа в обоих случаях нет, поэтому такой
        результат нельзя смешивать со статусами 4xx/5xx.
        """
        text = f"{type(exc).__name__}: {exc}".lower()
        if isinstance(exc, requests.exceptions.Timeout) or any(
            marker in text for marker in cls.TIMEOUT_MARKERS
        ):
            return cls.CONNECTION_TIMEOUT
        if isinstance(exc, requests.exceptions.ConnectionError):
            return cls.CONNECTION_ERROR
        return cls.CONNECTION_REQUEST_ERROR

    @classmethod
    def _availability_for_connection(cls, connection: str) -> str:
        """Переводит слой соединения в явную категорию доступности."""
        return {
            cls.CONNECTION_TIMEOUT: cls.AVAILABILITY_TIMEOUT,
            cls.CONNECTION_ERROR: cls.AVAILABILITY_CONNECTION_ERROR,
            cls.CONNECTION_REQUEST_ERROR: cls.AVAILABILITY_REQUEST_ERROR,
        }.get(connection, cls.AVAILABILITY_CONNECTION_ERROR)

    @classmethod
    def _classify_http_response(
        cls,
        status_code: int,
        expected_statuses: List[int],
        bot_challenge: bool = False,
        auth_challenge: bool = False,
        region_blocked: bool = False,
    ) -> Dict[str, Any]:
        """Разбирает полученный HTTP-ответ без подмены его доступностью.

        2xx подтверждает, что сервис ответил успешно. Для остальных
        статусов HTTP-ответ получен, но доступность продукта не
        подтверждена: 3xx — редирект, 401 — нужна авторизация, 403 —
        отказ сервера (не доказательство сетевой блокировки), 404 —
        ресурс не найден, 5xx — ошибка сервера. Поле expected_statuses
        лишь отмечает ожидаемость статуса и не делает его доступностью.

        ``bot_challenge`` уточняет 403/2xx: если сервер показал антибот-
        проверку, это подтверждает сетевой ответ, но не доступность страницы.
        403 при этом остаётся ``access_denied`` с флагом bot_challenge, а
        2xx с явными признаками challenge-страницы получает отдельный статус
        ``bot_challenge``, потому что код 200 сам по себе выглядит успешным.

        ``auth_challenge`` уточняет 401: сервер сам запросил авторизацию
        (WWW-Authenticate или явные маркеры в теле). Это штатная защита
        конечной точки, а не сетевая ошибка и не блокировка; полный доступ
        при этом не подтверждается.

        ``region_blocked`` сильнее статуса: если в уже прочитанном теле
        найдена фраза о недоступности по стране, сервис не считается
        доступным даже при HTTP 200.
        """
        group = cls._status_group(status_code)
        expected_note = (
            " (статус ожидаем по конфигурации)"
            if status_code in expected_statuses
            else ""
        )

        if region_blocked:
            return {
                "status_group": group,
                "availability": cls.AVAILABILITY_REGION_BLOCKED,
                "availability_confirmed": False,
                "expected_status_match": status_code in expected_statuses,
                "bot_challenge": bool(
                    bot_challenge and (group == "403" or group == "2xx")
                ),
                "auth_challenge": bool(auth_challenge and group == "401"),
                "region_blocked": True,
                "explanation": (
                    f"Ограничено по региону (HTTP {status_code}) — сервис "
                    "сообщает, что недоступен в вашей стране"
                ),
                "evidence": (
                    "В теле HTTP-ответа найдена фраза о недоступности по "
                    "стране — ответ получен, но доступность сервиса не "
                    f"подтверждена{expected_note}"
                ),
            }

        if group == "2xx":
            if bot_challenge:
                availability = cls.AVAILABILITY_BOT_CHALLENGE
                confirmed = False
                explanation = (
                    f"HTTP {status_code} — страница антибот-проверки: сервер "
                    "ответил, но доступность сервиса не подтверждена"
                )
                evidence = (
                    f"Получен HTTP {status_code} с признаками антибот-проверки — "
                    "сетевое соединение установлено, но страница требует "
                    f"проверку браузера{expected_note}"
                )
            else:
                availability = cls.AVAILABILITY_AVAILABLE
                confirmed = True
                explanation = f"Доступен (HTTP {status_code})"
                evidence = (
                    f"Получен HTTP {status_code} — сервис ответил успешным "
                    f"статусом{expected_note}"
                )
        elif group == "3xx":
            availability = cls.AVAILABILITY_REDIRECT
            confirmed = False
            explanation = (
                f"Редирект (HTTP {status_code}) — ответ получен, "
                "доступность не подтверждена"
            )
            evidence = (
                f"Получен HTTP {status_code} — редирект, доступность "
                f"сервиса не подтверждена{expected_note}"
            )
        elif group == "401":
            availability = cls.AVAILABILITY_AUTH_REQUIRED
            confirmed = False
            if auth_challenge:
                explanation = (
                    "Сервис отвечает и требует авторизацию (HTTP 401) — "
                    "это штатная защита конечной точки, а не сетевая "
                    "ошибка или блокировка; доступ без входа не подтверждён"
                )
                evidence = (
                    "Получен HTTP 401 с запросом авторизации "
                    "(WWW-Authenticate или явные маркеры в теле) — сетевое "
                    "соединение установлено, но доступ без входа не "
                    f"проверялся{expected_note}"
                )
            else:
                explanation = (
                    "Требуется авторизация (HTTP 401) — сервер ответил, "
                    "но доступ без входа не подтверждён"
                )
                evidence = (
                    "Получен HTTP 401 — сервис доступен по сети, но для "
                    f"доступа нужна авторизация{expected_note}"
                )
        elif group == "403":
            availability = cls.AVAILABILITY_ACCESS_DENIED
            confirmed = False
            if bot_challenge:
                explanation = (
                    "HTTP 403 — антибот-проверка: сервер ответил, но "
                    "страница требует проверку браузера; это не блокировка сети"
                )
                evidence = (
                    "Получен HTTP 403 с признаками антибот-проверки — "
                    "сетевое соединение установлено, но доступность страницы "
                    f"не подтверждена{expected_note}"
                )
            else:
                explanation = (
                    "Доступ запрещён сервисом (HTTP 403) — ответ получен; "
                    "это не доказывает сетевую блокировку"
                )
                evidence = (
                    "Получен HTTP 403 — сервер отказал в доступе; ответ "
                    f"сервера сам по себе не доказывает сетевую блокировку{expected_note}"
                )
        elif group == "404":
            availability = cls.AVAILABILITY_NOT_FOUND
            confirmed = False
            explanation = (
                "Ресурс не найден (HTTP 404) — сервер ответил, "
                "доступность сервиса не подтверждена"
            )
            evidence = (
                "Получен HTTP 404 — сервер ответил, но запрошенный "
                f"ресурс/путь не найден{expected_note}"
            )
        elif group == "429":
            availability = cls.AVAILABILITY_RATE_LIMITED
            confirmed = False
            explanation = (
                "HTTP 429 — сервер ограничил частоту запросов; "
                "доступность сервиса не подтверждена"
            )
            evidence = (
                "Получен HTTP 429 — ответ сервера получен, но это "
                "ограничение запросов, а не подтверждение доступа "
                f"и не признак геоблока{expected_note}"
            )
        elif group == "5xx":
            availability = cls.AVAILABILITY_SERVER_ERROR
            confirmed = False
            explanation = (
                f"Ошибка сервера (HTTP {status_code}) — HTTP-ответ "
                "получен, сервис вернул ошибку"
            )
            evidence = (
                f"Получен HTTP {status_code} — сервер вернул ошибку; "
                f"это ответ сервера, а не сетевая блокировка{expected_note}"
            )
        elif group == "4xx":
            availability = cls.AVAILABILITY_HTTP_ERROR
            confirmed = False
            explanation = (
                f"HTTP {status_code} — ответ получен, доступность "
                "не подтверждена"
            )
            evidence = (
                f"Получен HTTP {status_code} — ответ получен, но "
                f"доступность сервиса не подтверждена{expected_note}"
            )
        else:
            availability = cls.AVAILABILITY_HTTP_ERROR
            confirmed = False
            explanation = f"HTTP {status_code} — нестандартный ответ сервера"
            evidence = (
                f"Получен HTTP {status_code} — нестандартный статус, "
                f"доступность не подтверждена{expected_note}"
            )

        return {
            "status_group": group,
            "availability": availability,
            "availability_confirmed": confirmed,
            "expected_status_match": status_code in expected_statuses,
            "bot_challenge": bool(
                bot_challenge
                and (group == "403" or group == "2xx")
            ),
            "auth_challenge": bool(auth_challenge and group == "401"),
            "region_blocked": False,
            "explanation": explanation,
            "evidence": evidence,
        }

    def _probe_fallback_urls(
        self, service: Dict[str, Any], proxies: Optional[Dict[str, str]]
    ) -> Optional[Dict[str, Any]]:
        """Пробует резервные URL после антибот-403 основного адреса.

        Доступность подтверждает только 2xx-ответ резервного URL без
        признаков антибот-проверки. Ошибки резервной проверки не превращают
        основной HTTP-ответ в ошибку сети: они только логируются, а
        результат остаётся прежним.
        """
        fallback_urls = service.get("fallback_urls") or []
        for fallback_url in fallback_urls:
            start_time = time.monotonic()
            try:
                response = self._request(
                    "GET",
                    fallback_url,
                    proxies=proxies,
                    timeout=self._timeout(),
                    headers=self._service_headers(),
                    allow_redirects=True,
                )
            except requests.RequestException as exc:
                logger.debug(
                    "Резервный URL %s для %s недоступен: %s",
                    fallback_url,
                    service["id"],
                    self._raw_error(exc),
                )
                continue
            except Exception:
                logger.debug(
                    "Резервная проверка %s для %s завершилась ошибкой",
                    fallback_url,
                    service["id"],
                    exc_info=True,
                )
                continue

            status_code = response.status_code
            classification = self._classify_http_response(
                status_code,
                service["expected_statuses"],
                bot_challenge=self._is_bot_challenge(
                    response, strict=200 <= status_code < 300
                ),
                auth_challenge=(
                    status_code == 401 and self._is_auth_challenge(response)
                ),
                region_blocked=self._service_region_blocked(response, service),
            )
            if classification["availability"] == self.AVAILABILITY_AVAILABLE:
                return {
                    "url": fallback_url,
                    "status_code": status_code,
                    "classification": classification,
                    "country": self._service_country_from_response(
                        response, service.get("country_regex")
                    ),
                    "latency_ms": self._latency_ms(start_time),
                }
            logger.debug(
                "Резервный URL %s для %s: HTTP %s (%s)",
                fallback_url,
                service["id"],
                status_code,
                classification["availability"],
            )
        return None

    def _probe_secondary_url(
        self, service: Dict[str, Any], proxies: Optional[Dict[str, str]]
    ) -> Optional[Dict[str, Any]]:
        """Проверяет второй целевой URL (например, полный каталог Netflix).

        Нужен, чтобы отличить полный доступ от Originals-only: основной
        адрес может ответить 200, а обычный титул каталога — 404/страницей
        недоступности. Сетевые ошибки второго запроса не отменяют уже
        полученный основной ответ: они только логируются.
        """
        secondary_url = service.get("secondary_url")
        if not isinstance(secondary_url, str) or not secondary_url.strip():
            return None

        start_time = time.monotonic()
        try:
            response = self._request(
                "GET",
                secondary_url,
                proxies=proxies,
                timeout=self._timeout(),
                headers=self._service_headers(),
                allow_redirects=True,
            )
        except requests.RequestException as exc:
            logger.debug(
                "Второй URL %s для %s недоступен: %s",
                secondary_url,
                service["id"],
                self._raw_error(exc),
            )
            return None
        except Exception:
            logger.debug(
                "Проверка второго URL %s для %s завершилась ошибкой",
                secondary_url,
                service["id"],
                exc_info=True,
            )
            return None

        status_code = response.status_code
        classification = self._classify_http_response(
            status_code,
            service["expected_statuses"],
            bot_challenge=self._is_bot_challenge(
                response, strict=200 <= status_code < 300
            ),
            auth_challenge=(
                status_code == 401 and self._is_auth_challenge(response)
            ),
            region_blocked=self._service_region_blocked(response, service),
        )
        return {
            "url": secondary_url,
            "status_code": status_code,
            "classification": classification,
            "country": self._service_country_from_response(
                response, service.get("country_regex")
            ),
            "latency_ms": self._latency_ms(start_time),
        }

    def check_service(self, service_cfg: Dict[str, Any]) -> Dict[str, Any]:
        """Проверяет сервис и разделяет сеть, HTTP-ответ и доступность.

        success/http_response_received означают только то, что получен
        HTTP-ответ. Тайм-аут или ошибка соединения дают success=False,
        status_code=0 и http_response_received=False. Поле unlocked
        оставлено для совместимости и равно availability_confirmed:
        доступность подтверждает только успешный 2xx-ответ без признаков
        антибот-проверки и без фразы о недоступности по стране в теле.
        """
        try:
            service = validate_service_entry(service_cfg)
        except ServiceConfigError as exc:
            logger.warning("Запись сервиса пропущена: %s", exc)
            safe_id = service_cfg.get("id") if isinstance(service_cfg, dict) else None
            safe_name = service_cfg.get("name") if isinstance(service_cfg, dict) else None
            if not isinstance(safe_id, str) or not safe_id.strip():
                safe_id = None
            if not isinstance(safe_name, str) or not safe_name.strip():
                safe_name = safe_id
            message = f"Некорректная запись сервиса: {exc}"
            return {
                "id": safe_id,
                "name": safe_name,
                "success": False,
                "unlocked": False,
                "status_code": 0,
                "latency_ms": None,
                "connection": self.CONNECTION_NOT_CHECKED,
                "connection_ok": False,
                "http_response_received": False,
                "country": None,
                "country_source": None,
                "status_group": None,
                "availability": self.AVAILABILITY_INVALID_CONFIG,
                "availability_confirmed": False,
                "expected_status_match": False,
                "region_blocked": False,
                "explanation": message,
                "evidence": "Проверка не выполнялась: запись сервиса некорректна",
                "error": message,
                "raw_error": f"ServiceConfigError: {exc}",
            }

        proxies = self._get_proxies()
        url = self._service_probe_url(service)
        method = service["method"]
        expected_statuses = service["expected_statuses"]

        start_time = time.monotonic()
        try:
            response = self._request(
                method,
                url,
                proxies=proxies,
                timeout=self._timeout(),
                headers=self._service_headers(),
                allow_redirects=True,
            )
            primary_status_code = response.status_code
            primary_challenge = self._is_bot_challenge(
                response, strict=200 <= primary_status_code < 300
            )
            primary_auth_challenge = (
                primary_status_code == 401 and self._is_auth_challenge(response)
            )
            primary_region_blocked = self._service_region_blocked(response, service)
            classification = self._classify_http_response(
                primary_status_code,
                expected_statuses,
                bot_challenge=primary_challenge,
                auth_challenge=primary_auth_challenge,
                region_blocked=primary_region_blocked,
            )
            status_code = primary_status_code
            fallback_url = None
            secondary_status_code = None
            secondary_url_checked = None
            # Страну сервиса берём из заголовка ответа/редиректа или из тела
            # по country_regex; если данных нет, main.py честно подставит
            # страну IP-маршрута с пометкой источника (или оставит пусто).
            service_country = self._service_country_from_response(
                response, service.get("country_regex")
            )

            # 403 часто означает антибот-проверку Cloudflare, а не блокировку
            # сети. Резервный URL проверяем только при подтверждённой
            # антибот-проверке: обычный 403 может быть настоящим запретом
            # доступа, и успешный статический файл не доказывает доступность
            # страницы. Резервный 2xx подтверждает сетевую доступность, а
            # исходный 403 остаётся в отчёте как фактический ответ.
            if (
                classification["status_group"] == "403"
                and primary_challenge
                and not primary_region_blocked
            ):
                fallback = self._probe_fallback_urls(service, proxies)
                if fallback is not None:
                    status_code = fallback["status_code"]
                    fallback_url = fallback["url"]
                    if service_country is None:
                        service_country = fallback.get("country")
                    classification = dict(fallback["classification"])
                    classification["explanation"] = (
                        f"Доступен (HTTP {status_code} через резервный URL); "
                        "основной URL вернул HTTP 403 — антибот-проверка, "
                        "а не сетевая блокировка"
                    )
                    classification["evidence"] = (
                        "Основной URL: HTTP 403 (антибот-проверка); "
                        f"резервный URL {fallback_url}: HTTP {status_code} — "
                        "доступность подтверждена"
                    )

            # Второй URL уточняет полноту доступа (Netflix Originals против
            # полного каталога). Проверяем его только после подтверждённого
            # основного ответа; 404/геоблок второго адреса честно означает
            # ограниченный каталог, а не полную доступность.
            if classification["availability"] == self.AVAILABILITY_AVAILABLE:
                secondary = self._probe_secondary_url(service, proxies)
                if secondary is not None:
                    secondary_status_code = secondary["status_code"]
                    secondary_url_checked = secondary["url"]
                    if service_country is None:
                        service_country = secondary.get("country")
                    secondary_availability = secondary["classification"][
                        "availability"
                    ]
                    if secondary_availability == self.AVAILABILITY_AVAILABLE:
                        classification["evidence"] = (
                            f"{classification['evidence']}; второй URL "
                            f"{secondary_url_checked}: HTTP "
                            f"{secondary_status_code} — полный доступ подтверждён"
                        )
                    elif secondary_availability in (
                        self.AVAILABILITY_REGION_BLOCKED,
                        self.AVAILABILITY_NOT_FOUND,
                    ):
                        classification = dict(classification)
                        classification.update(
                            {
                                "availability": self.AVAILABILITY_REGION_BLOCKED,
                                "availability_confirmed": False,
                                "region_blocked": True,
                                "explanation": (
                                    "Доступ ограничен по региону: основной "
                                    f"URL ответил HTTP {status_code}, но полный "
                                    f"каталог — HTTP {secondary_status_code}; "
                                    "полная доступность не подтверждена"
                                ),
                                "evidence": (
                                    f"Основной URL {url}: HTTP {status_code}; "
                                    f"второй URL {secondary_url_checked}: HTTP "
                                    f"{secondary_status_code} — полный каталог "
                                    "недоступен, это признак регионального "
                                    "ограничения, а не полного доступа"
                                ),
                            }
                        )
                    else:
                        # Второй адрес не подтвердил и не опроверг доступ
                        # (например, 403/5xx): основной 2xx остаётся фактом,
                        # но полноту каталога не заявляем.
                        classification["evidence"] = (
                            f"{classification['evidence']}; второй URL "
                            f"{secondary_url_checked}: HTTP "
                            f"{secondary_status_code} "
                            f"({secondary_availability}) — полный доступ "
                            "не подтверждён"
                        )

            latency = self._latency_ms(start_time)

            logger.debug(
                "Сервис %s: HTTP %s (%s) через %s (%s мс)",
                service["id"],
                status_code,
                classification["availability"],
                self._route_label(),
                latency,
            )
            return {
                "id": service["id"],
                "name": service["name"],
                "success": True,
                "unlocked": classification["availability_confirmed"],
                "status_code": status_code,
                "primary_status_code": primary_status_code,
                "fallback_url": fallback_url,
                "secondary_status_code": secondary_status_code,
                "secondary_url": secondary_url_checked,
                "country": service_country,
                "country_source": "service" if service_country else None,
                "bot_challenge": bool(
                    primary_challenge
                    and (
                        primary_status_code == 403
                        or 200 <= primary_status_code < 300
                    )
                ),
                "auth_challenge": bool(classification["auth_challenge"]),
                "latency_ms": latency,
                "connection": self.CONNECTION_OK,
                "connection_ok": True,
                "http_response_received": True,
                "status_group": classification["status_group"],
                "availability": classification["availability"],
                "availability_confirmed": classification["availability_confirmed"],
                "expected_status_match": classification["expected_status_match"],
                "region_blocked": bool(classification.get("region_blocked")),
                "explanation": classification["explanation"],
                "evidence": classification["evidence"],
                "error": None,
                "raw_error": None,
            }
        except requests.RequestException as e:
            latency = self._latency_ms(start_time)
            message = self._friendly_connection_error(e)
            connection = self._classify_connection_error(e)
            return {
                "id": service["id"],
                "name": service["name"],
                "success": False,
                "unlocked": False,
                "status_code": 0,
                "latency_ms": latency,
                "connection": connection,
                "connection_ok": False,
                "http_response_received": False,
                "country": None,
                "country_source": None,
                "status_group": None,
                "availability": self._availability_for_connection(connection),
                "availability_confirmed": False,
                "expected_status_match": False,
                "region_blocked": False,
                "explanation": message,
                "evidence": f"HTTP-ответ не получен: {message}",
                "error": message,
                "raw_error": self._raw_error(e),
            }
        except Exception as e:
            logger.exception("Сервис %s: внутренняя ошибка проверки", service["id"])
            latency = self._latency_ms(start_time)
            message = "Внутренняя ошибка проверки — подробности в логе"
            return {
                "id": service["id"],
                "name": service["name"],
                "success": False,
                "unlocked": False,
                "status_code": 0,
                "latency_ms": latency,
                "connection": self.CONNECTION_NOT_CHECKED,
                "connection_ok": False,
                "http_response_received": False,
                "country": None,
                "country_source": None,
                "status_group": None,
                "availability": self.AVAILABILITY_INTERNAL_ERROR,
                "availability_confirmed": False,
                "expected_status_match": False,
                "region_blocked": False,
                "explanation": message,
                "evidence": "Внутренняя ошибка проверки — HTTP-ответ не разобран",
                "error": message,
                "raw_error": self._raw_error(e),
            }

    def check_all_services(self) -> List[Dict[str, Any]]:
        """Проверяет все корректные сервисы конкурентно, сохраняя порядок.

        Пул ограничен SERVICE_MAX_WORKERS: прогон заметно быстрее
        последовательного, но не открывает соединения ко всем сервисам
        одновременно. Порядок результатов повторяет порядок SERVICES, чтобы
        таблица в UI не «прыгала» между запусками.
        """
        services = validated_services(config.SERVICES)
        total = len(services)
        if total == 0:
            return []
        if total == 1:
            return [self.check_service(services[0])]

        results: List[Optional[Dict[str, Any]]] = [None] * total
        workers = min(self.SERVICE_MAX_WORKERS, total)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(self.check_service, service_cfg): index
                for index, service_cfg in enumerate(services)
            }
            for future in as_completed(futures):
                index = futures[future]
                results[index] = future.result()
        return [item for item in results if item is not None]
