import logging
import os
import re


# Версия приложения видна в отчёте диагностики и в логе.
_APP_VERSION = "1.2"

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

    IPINFO_URL = "https://ipinfo.io/json"

    SERVICES = [
        {
            "id": "openai",
            "name": "ChatGPT / OpenAI",
            "url": "https://api.openai.com/v1/models",
            "method": "GET",
            "expected_statuses": [200, 401],
        },
        {
            "id": "claude",
            "name": "Anthropic Claude",
            "url": "https://claude.ai",
            "method": "GET",
            "expected_statuses": [200, 403],
        },
        {
            "id": "gemini",
            "name": "Google Gemini",
            "url": "https://gemini.google.com",
            "method": "GET",
            "expected_statuses": [200, 302, 403],
        },
        {
            "id": "youtube",
            "name": "YouTube",
            "url": "https://www.youtube.com/generate_204",
            "method": "GET",
            "expected_statuses": [204, 200],
        },
        {
            "id": "netflix",
            "name": "Netflix",
            "url": "https://www.netflix.com/title/80192098",
            "method": "GET",
            "expected_statuses": [200, 301, 302, 404],
        },
    ]


# Дублируем ключевые константы на уровне модуля: так их можно импортировать
# и через `from config import APP_VERSION`, и через `config.APP_VERSION`.
APP_VERSION = _APP_VERSION
DEFAULT_PROXY_PORT = _DEFAULT_PROXY_PORT
DEFAULT_PROXY_PORT_CANDIDATES = _DEFAULT_PROXY_PORT_CANDIDATES


config = Config()

if config.PROXY_PORT_ERROR:
    logging.getLogger("lockin.config").error(config.PROXY_PORT_ERROR)
