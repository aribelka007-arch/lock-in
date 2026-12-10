import os


class Config:
    MODE = os.getenv("TEST_MODE", "proxy")
    PROXY_HOST = os.getenv("CLASH_PROXY_HOST", "127.0.0.1")
    PROXY_PORT = int(os.getenv("CLASH_PROXY_PORT", "7897"))

    @property
    def PROXY_URL(self) -> str:
        return f"http://{self.PROXY_HOST}:{self.PROXY_PORT}"

    TIMEOUT = int(os.getenv("TEST_TIMEOUT", "5"))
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
