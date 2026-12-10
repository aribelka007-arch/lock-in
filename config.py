import os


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


class Config:
    MODE = os.getenv("TEST_MODE", "proxy")
    PROXY_HOST = os.getenv("CLASH_PROXY_HOST", "127.0.0.1")
    PROXY_PORT = _env_int("CLASH_PROXY_PORT", 7897, minimum=1)

    @property
    def PROXY_URL(self) -> str:
        return f"http://{self.PROXY_HOST}:{self.PROXY_PORT}"

    # Таймаут чтения одного HTTP-запроса. При смене ноды в TUN первый ответ
    # может прийти заметно позже обычного, поэтому 10 с вместо прежних 5 с.
    TIMEOUT = _env_int("TEST_TIMEOUT", 10)

    # Отдельный таймаут установки соединения: если прокси реально не слушает
    # порт, незачем ждать полный таймаут чтения.
    CONNECT_TIMEOUT = _env_int("TEST_CONNECT_TIMEOUT", 5)

    # Всего попыток на запрос: 2 = исходная попытка + один повтор после
    # короткой паузы (лечит обрывы на стыке смены сервера в TUN).
    RETRY_ATTEMPTS = _env_int("TEST_RETRY_ATTEMPTS", 2)

    # Пауза перед повтором в секундах; растёт линейно с номером попытки.
    RETRY_BACKOFF = _env_float("TEST_RETRY_BACKOFF", 0.8)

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


config = Config()
