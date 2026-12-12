import logging
import os
import re
from urllib.parse import urlparse


logger = logging.getLogger("lockin.config")

# Версия приложения видна в отчёте диагностики и в логе.
_APP_VERSION = "1.3"

# Happ по умолчанию слушает 10809; поэтому этот порт — основной.
_DEFAULT_PROXY_PORT = 10809

# Единый диапазон порта для config.py, proxy_port.py и web/app.js.
PROXY_PORT_MIN = 1
PROXY_PORT_MAX = 65535

# Порядок важен: первый открытый порт становится активным. Сначала самые
# популярные у Happ / INCY / Mihomo / Clash варианты.
_DEFAULT_PROXY_PORT_CANDIDATES = (10809, 10808, 7897, 2080, 20808, 7890, 1080)


class ProxyPortError(ValueError):
    """Порт локального прокси задан некорректно."""


def validate_proxy_port(value: object, *, allow_auto: bool = True) -> int | None:
    """Единое правило порта для config.py, proxy_port.py и web/app.js.

    Пустое значение (None или пустая/пробельная строка) означает «порт не
    задан» и возвращает None, если allow_auto=True. Всё остальное должно быть
    целым числом от 1 до 65535: 0, отрицательные, дробные, нечисловые
    значения и выход за диапазон считаются ошибкой, а не поводом для
    автопоиска.
    """
    if value is None:
        if allow_auto:
            return None
        raise ProxyPortError(
            f"Порт не задан: укажите целое число от {PROXY_PORT_MIN} до {PROXY_PORT_MAX}"
        )

    if isinstance(value, bool):
        raise ProxyPortError(
            f"Некорректный порт {value!r}: укажите целое число от "
            f"{PROXY_PORT_MIN} до {PROXY_PORT_MAX}"
        )

    if isinstance(value, int):
        port = value
    elif isinstance(value, float):
        if not value.is_integer():
            raise ProxyPortError(
                f"Некорректный порт {value!r}: укажите целое число от "
                f"{PROXY_PORT_MIN} до {PROXY_PORT_MAX}"
            )
        port = int(value)
    else:
        raw = str(value).strip()
        if not raw:
            if allow_auto:
                return None
            raise ProxyPortError(
                f"Порт не задан: укажите целое число от {PROXY_PORT_MIN} до {PROXY_PORT_MAX}"
            )
        # Только цифры: знак, дробная часть и экспонента — ошибка.
        if re.fullmatch(r"[0-9]+", raw) is None:
            raise ProxyPortError(
                f"Некорректный порт {raw!r}: укажите целое число от "
                f"{PROXY_PORT_MIN} до {PROXY_PORT_MAX}"
            )
        port = int(raw)

    if port < PROXY_PORT_MIN or port > PROXY_PORT_MAX:
        raise ProxyPortError(
            f"Порт {port} вне диапазона {PROXY_PORT_MIN}..{PROXY_PORT_MAX}"
        )
    return port


def resolve_env_proxy_port(
    raw: str | None, default: int
) -> tuple[int, bool, str | None]:
    """Разбирает CLASH_PROXY_PORT.

    Возвращает (порт, задан_ли_явно, текст_ошибки). Некорректное явно
    заданное значение не подменяется портом по умолчанию: порт становится 0,
    а ошибка — явной, чтобы интерфейс показал отказ вместо автопоиска.
    """
    if raw is None or not str(raw).strip():
        return default, False, None
    try:
        port = validate_proxy_port(raw, allow_auto=False)
    except ProxyPortError as exc:
        return 0, True, f"CLASH_PROXY_PORT={str(raw).strip()!r}: {exc}"
    return port, True, None


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    """Читает целое из окружения, не падая на битом значении."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, value)


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    """Читает дробное из окружения, не падая на битом значении."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return max(minimum, value)


def _env_ports(name: str, default: tuple[int, ...]) -> tuple[int, ...]:
    """Список портов из окружения: 10809,10808 или 10809 10808."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return tuple(default)

    ports: list[int] = []
    seen: set[int] = set()
    for chunk in re.split(r"[;,\s]+", raw):
        try:
            port = validate_proxy_port(chunk.strip(), allow_auto=False)
        except ProxyPortError:
            continue
        if port is not None and port not in seen:
            seen.add(port)
            ports.append(port)
    return tuple(ports) or tuple(default)


class ServiceConfigError(ValueError):
    """Запись SERVICES заполнена некорректно."""


def _validate_service_url(value: object, field: str) -> str:
    """Проверяет абсолютный http/https URL записи SERVICES."""
    if not isinstance(value, str):
        raise ServiceConfigError(f"поле {field} должно быть строкой")
    url = value.strip()
    if not url or re.search(r"\s", url):
        raise ServiceConfigError(f"поле {field} пустое или содержит пробелы")
    try:
        parsed = urlparse(url)
        # Обращение к port/hostname заодно проверяет корректность хоста и
        # порта (например, https://example.com:abc не должен проходить).
        parsed.port
        host = parsed.hostname
    except ValueError as exc:
        raise ServiceConfigError(f"поле {field} не разбирается: {exc}") from exc
    if parsed.scheme.lower() not in ("http", "https") or not host:
        raise ServiceConfigError(
            f"поле {field} должно быть абсолютным http/https-адресом с хостом"
        )
    return url


def _validate_optional_url(entry: dict, field: str) -> str | None:
    """Необязательный абсолютный URL: отсутствие допустимо, пустая строка — нет."""
    raw = entry.get(field)
    if raw is None:
        return None
    if isinstance(raw, str) and not raw.strip():
        raise ServiceConfigError(f"поле {field} не должно быть пустым")
    return _validate_service_url(raw, field)


def _validate_pattern_list(entry: dict, field: str) -> list[str]:
    """Список непустых подстрок для правил блокировки."""
    raw = entry.get(field, [])
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ServiceConfigError(f"поле {field} должно быть списком")
    patterns: list[str] = []
    for pattern in raw:
        if not isinstance(pattern, str):
            raise ServiceConfigError(
                f"поле {field} должно содержать только строки"
            )
        text = pattern.strip()
        if not text:
            raise ServiceConfigError(
                f"поле {field} не должно содержать пустых строк"
            )
        if text not in patterns:
            patterns.append(text)
    return patterns


def _validate_country_regex(entry: dict) -> str | None:
    """Необязательное регулярное выражение с группой для ISO-кода страны."""
    raw = entry.get("country_regex")
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise ServiceConfigError("поле country_regex должно быть непустой строкой")
    pattern = raw.strip()
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ServiceConfigError(
            f"поле country_regex не компилируется: {exc}"
        ) from exc
    if compiled.groups < 1:
        raise ServiceConfigError(
            "поле country_regex должно содержать группу с кодом страны"
        )
    return pattern


def validate_service_entry(entry: object) -> dict:
    """Проверяет одну запись SERVICES и возвращает нормализованную копию.

    Обязательные поля: id, name, url (только http/https с непустым хостом).
    Необязательные method (по умолчанию GET), expected_statuses (по
    умолчанию [200]) и fallback_urls (по умолчанию []) тоже проверяются по
    типу: так checker не получит KeyError/TypeError на неполной записи.
    Некорректную запись вызывающий код пропускает, не роняя проверку
    остальных сервисов.

    ``fallback_urls`` — резервные адреса для повторной проверки, когда
    основной URL ответил 403 (например, антибот-проверка Cloudflare).
    Доступность подтверждает только успешный 2xx-ответ резервного URL.

    Декларативные правила проверки (все необязательны, обратная
    совместимость сохранена):

    * ``probe_url`` — целевой URL проверки; если не задан, используется url;
    * ``secondary_url`` — второй целевой URL (например, полный каталог
      Netflix после проверки Originals);
    * ``blocked_url_patterns`` — подстроки в конечном URL/редиректах,
      означающие геоблок;
    * ``blocked_body_patterns`` — подстроки в уже прочитанном теле ответа,
      означающие геоблок;
    * ``country_regex`` — регулярное выражение с группой для ISO-кода
      страны в теле ответа сервиса.
    """
    if not isinstance(entry, dict):
        raise ServiceConfigError(
            f"запись должна быть словарём, получено {type(entry).__name__}"
        )

    service_id = entry.get("id")
    if not isinstance(service_id, str) or not service_id.strip():
        raise ServiceConfigError("поле id должно быть непустой строкой")

    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ServiceConfigError("поле name должно быть непустой строкой")

    raw_url = entry.get("url")
    url = _validate_service_url(raw_url, "url")

    raw_method = entry.get("method", "GET")
    if not isinstance(raw_method, str) or not raw_method.strip():
        raise ServiceConfigError("поле method должно быть непустой строкой")
    method = raw_method.strip().upper()
    if re.fullmatch(r"[A-Z]+", method) is None:
        raise ServiceConfigError("поле method содержит недопустимые символы")

    raw_statuses = entry.get("expected_statuses", [200])
    if not isinstance(raw_statuses, (list, tuple)):
        raise ServiceConfigError("поле expected_statuses должно быть списком")
    expected_statuses: list[int] = []
    for status in raw_statuses:
        if isinstance(status, bool) or not isinstance(status, int):
            raise ServiceConfigError(
                "поле expected_statuses должно содержать только целые числа"
            )
        if status not in expected_statuses:
            expected_statuses.append(status)
    if not expected_statuses:
        raise ServiceConfigError("поле expected_statuses не должно быть пустым")

    raw_fallback_urls = entry.get("fallback_urls", [])
    if raw_fallback_urls is None:
        raw_fallback_urls = []
    if not isinstance(raw_fallback_urls, (list, tuple)):
        raise ServiceConfigError("поле fallback_urls должно быть списком")
    fallback_urls: list[str] = []
    for fallback in raw_fallback_urls:
        fallback_url = _validate_service_url(fallback, "fallback_urls")
        if fallback_url not in fallback_urls:
            fallback_urls.append(fallback_url)

    normalized = dict(entry)
    normalized.update(
        {
            "id": service_id.strip(),
            "name": name.strip(),
            "url": url,
            "method": method,
            "expected_statuses": expected_statuses,
            "fallback_urls": fallback_urls,
            "probe_url": _validate_optional_url(entry, "probe_url"),
            "secondary_url": _validate_optional_url(entry, "secondary_url"),
            "blocked_url_patterns": _validate_pattern_list(
                entry, "blocked_url_patterns"
            ),
            "blocked_body_patterns": _validate_pattern_list(
                entry, "blocked_body_patterns"
            ),
            "country_regex": _validate_country_regex(entry),
        }
    )
    return normalized


class Config:
    APP_VERSION = _APP_VERSION
    DEFAULT_PROXY_PORT = _DEFAULT_PROXY_PORT

    MODE = os.getenv("TEST_MODE", "proxy")
    PROXY_HOST = os.getenv("CLASH_PROXY_HOST", "127.0.0.1")
    # Порт можно переопределить через CLASH_PROXY_PORT; по умолчанию 10809.
    # Некорректное явное значение даёт PROXY_PORT=0 и PROXY_PORT_ERROR —
    # интерфейс обязан показать ошибку, а не переходить в автопоиск.
    PROXY_PORT, PROXY_PORT_FROM_ENV, PROXY_PORT_ERROR = resolve_env_proxy_port(
        os.getenv("CLASH_PROXY_PORT"), _DEFAULT_PROXY_PORT
    )
    # Кандидаты можно расширить через CLASH_PROXY_PORT_CANDIDATES.
    PROXY_PORT_CANDIDATES = _env_ports(
        "CLASH_PROXY_PORT_CANDIDATES", _DEFAULT_PROXY_PORT_CANDIDATES
    )

    @property
    def PROXY_URL(self) -> str:
        return f"http://{self.PROXY_HOST}:{self.PROXY_PORT}"

    # Таймаут чтения одного HTTP-запроса. При смене ноды в TUN первый ответ
    # может прийти заметно позже обычного, поэтому 10 с вместо прежних 5 с.
    TIMEOUT = _env_int("TEST_TIMEOUT", 10)

    # Отдельный таймаут установки соединения: если прокси реально не слушает
    # порт, незачем ждать полный таймаут чтения. 4 с хватает локальному
    # прокси/шлюзу, но не растягивает проверку при недоступном порте.
    CONNECT_TIMEOUT = _env_int("TEST_CONNECT_TIMEOUT", 4)

    # Всего попыток на запрос: 3 = исходная попытка + два повтора после
    # коротких пауз. Смена ноды в TUN обычно занимает 1-3 секунды, поэтому
    # двух повторов хватает, чтобы не требовать перезапуска приложения.
    RETRY_ATTEMPTS = _env_int("TEST_RETRY_ATTEMPTS", 3)

    # Пауза перед повтором в секундах; растёт линейно с номером попытки
    # (0.6 с, затем 1.2 с) и ограничена тремя секундами в checker.py.
    RETRY_BACKOFF = _env_float("TEST_RETRY_BACKOFF", 0.6)

    # P0.3: предел тела HTTP-ответа, которое читается в память. Ограничение
    # защищает от гигантских ответов/подмены страницы: тело сверх лимита
    # обрезается, а статус ответа по-прежнему классифицируется. 1 МиБ с
    # запасом покрывает JSON ipinfo/DNS; при необходимости меняется через
    # TEST_MAX_RESPONSE_BYTES.
    MAX_RESPONSE_BYTES = _env_int("TEST_MAX_RESPONSE_BYTES", 1024 * 1024)

    IPINFO_URL = "https://ipinfo.io/json"

    SERVICES = [
        {
            "id": "openai",
            "name": "ChatGPT / OpenAI",
            # Защищённая конечная точка API: без ключа OpenAI штатно отвечает
            # 401 с WWW-Authenticate: Bearer realm="OpenAI API" (JSON
            # «Missing bearer authentication in header»). Это подтверждает
            # сетевой ответ, но не полный доступ: 401 ожидаем и не является
            # ни ошибкой соединения, ни блокировкой. Авторизацию не обходим.
            # В неподдерживаемой стране OpenAI отвечает 403 с кодом
            # unsupported_country_region_territory — это геоблок, а не WAF.
            "url": "https://api.openai.com/v1/models",
            "probe_url": "https://api.openai.com/v1/models",
            "method": "GET",
            "expected_statuses": [200, 401],
            "blocked_body_patterns": [
                "unsupported_country",
                "country, region, or territory not supported",
                "not available in your country",
            ],
        },
        {
            "id": "claude",
            "name": "Anthropic Claude",
            "url": "https://claude.ai",
            "probe_url": "https://claude.ai",
            "method": "GET",
            "expected_statuses": [200, 403],
            # Cloudflare отдаёт HTML-странице 403 с антибот-проверкой даже
            # при доступном сайте. Статические файлы того же хоста отвечают
            # 200 и подтверждают сетевую доступность claude.ai.
            "fallback_urls": [
                "https://claude.ai/favicon.ico",
                "https://claude.ai/robots.txt",
            ],
            "blocked_body_patterns": [
                "not available in your country",
                "not available in your region",
                "unsupported country",
                "app-unavailable-in-region",
            ],
        },
        {
            "id": "gemini",
            "name": "Google Gemini",
            "url": "https://gemini.google.com",
            "probe_url": "https://gemini.google.com",
            "method": "GET",
            "expected_statuses": [200, 302, 403],
            "blocked_body_patterns": [
                "not available in your country",
                "isn't available in your country",
                "unsupported country",
            ],
        },
        {
            "id": "youtube",
            "name": "YouTube",
            # Главная страница отдаёт в JSON-конфиге countryCode страны,
            # которую видит YouTube. Код читается регулярным выражением из
            # уже ограниченного тела (не больше 1 МиБ).
            "url": "https://www.youtube.com/",
            "probe_url": "https://www.youtube.com/",
            "method": "GET",
            "expected_statuses": [200],
            "country_regex": r'"countryCode"\s*:\s*"([A-Za-z]{2})"',
            "blocked_body_patterns": [
                "not available in your country",
                "this video isn't available",
                "unsupported country",
            ],
        },
        {
            "id": "netflix",
            "name": "Netflix",
            # Пара URL отличает полный доступ от Originals-only: основной
            # адрес — фильм Netflix Originals, второй — обычный титул
            # полного каталога. 404/редирект на /unavailable по второму
            # адресу означает региональное ограничение каталога, а не
            # полную доступность.
            "url": "https://www.netflix.com/title/80018499",
            "probe_url": "https://www.netflix.com/title/80018499",
            "secondary_url": "https://www.netflix.com/title/70143836",
            "method": "GET",
            "expected_statuses": [200, 301, 302, 404],
            "blocked_url_patterns": [
                "/unavailable",
                "/not-available",
                "/unsupported",
                "region-blocked",
            ],
            "blocked_body_patterns": [
                "not available in your country",
                "not available in your region",
                "this title is not available",
                "unavailable in your country",
            ],
        },
    ]


# Дублируем ключевые константы на уровне модуля: так их можно импортировать
# и через `from config import APP_VERSION`, и через `config.APP_VERSION`.
APP_VERSION = _APP_VERSION
DEFAULT_PROXY_PORT = _DEFAULT_PROXY_PORT
DEFAULT_PROXY_PORT_CANDIDATES = _DEFAULT_PROXY_PORT_CANDIDATES


config = Config()


def validated_services(services: object = None) -> list[dict]:
    """Возвращает только корректные записи SERVICES, пропуская битые.

    Одна неполная или некорректная запись не должна ронять проверку
    остальных сервисов: такая запись логируется и отбрасывается. Повтор
    id тоже пропускается, чтобы результаты в интерфейсе не перезаписывали
    друг друга.
    """
    source = config.SERVICES if services is None else services
    if not isinstance(source, (list, tuple)):
        logger.error(
            "SERVICES должен быть списком, получено %s — проверка сервисов пропущена",
            type(source).__name__,
        )
        return []

    valid: list[dict] = []
    seen_ids: set[str] = set()
    for index, entry in enumerate(source):
        try:
            normalized = validate_service_entry(entry)
        except ServiceConfigError as exc:
            logger.warning("Запись SERVICES[%s] пропущена: %s", index, exc)
            continue
        service_id = normalized["id"]
        if service_id in seen_ids:
            logger.warning(
                "Запись SERVICES[%s] пропущена: повтор id %r", index, service_id
            )
            continue
        seen_ids.add(service_id)
        valid.append(normalized)
    return valid


if config.PROXY_PORT_ERROR:
    logger.error(config.PROXY_PORT_ERROR)
