"""События проверок под параллельными запусками и ограничением частоты.

Проверяется, что окно ограничения частоты (~80 мс) у каждого запуска своё:
события одной проверки не глушат события другой, а финальные события
каждого запуска доставляются гарантированно.
"""

import json
import threading
import time
import unittest
from unittest.mock import patch

from checker import Checker
from config import config
from main import EVENT_MIN_INTERVAL, Api

_SCRIPT_PREFIX = "window.dispatchEvent(new CustomEvent("
_SCRIPT_MARKER = ", { detail: "
_SCRIPT_SUFFIX = " }));"


def _parse_event_script(script: str):
    """Разбирает JS-вызов _emit обратно в (имя события, payload)."""
    if not script.startswith(_SCRIPT_PREFIX) or not script.endswith(_SCRIPT_SUFFIX):
        raise AssertionError(f"Неожиданный формат скрипта: {script!r}")
    head, tail = script[len(_SCRIPT_PREFIX):].split(_SCRIPT_MARKER, 1)
    payload = tail[: -len(_SCRIPT_SUFFIX)]
    return json.loads(head), json.loads(payload)


class _RecordingWindow:
    """Окно pywebview, записывающее отправленные события."""

    def __init__(self):
        self.scripts = []
        self._lock = threading.Lock()

    def evaluate_js(self, script: str) -> None:
        with self._lock:
            self.scripts.append(script)

    def events(self):
        with self._lock:
            scripts = list(self.scripts)
        return [_parse_event_script(script) for script in scripts]

    def events_of(self, run_id: str):
        return [
            (name, detail)
            for name, detail in self.events()
            if detail.get("run_id") == run_id
        ]


class _FlakyWindow:
    """Окно, у которого первая отправка падает, а следующие проходят."""

    def __init__(self):
        self.calls = 0
        self.scripts = []

    def evaluate_js(self, script: str) -> None:
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("window is gone")
        self.scripts.append(script)


class _FakeChecker:
    """Минимальная замена Checker для проверки доставки событий."""

    def __init__(self, ip: str = "203.0.113.7", delay: float = 0.0):
        self.ip = ip
        self.delay = delay
        self.closed = False

    def get_ip_info(self):
        time.sleep(self.delay)
        return {
            "success": True,
            "ip": self.ip,
            "city": "Test",
            "country": "ZZ",
            "org": "AS0 Test",
            "latency_ms": 1.0,
        }

    def check_dns(self):
        time.sleep(self.delay)
        return {
            "success": True,
            "status": Checker.DNS_STATUS_OK,
            "mode": "direct",
            "mode_label": "Direct",
            "resolver": "127.0.0.1",
            "latency_ms": 1.0,
            "detail": "ok",
        }

    def check_service(self, cfg):
        time.sleep(self.delay)
        return {
            "id": cfg.get("id"),
            "name": cfg.get("name"),
            "success": True,
            "unlocked": False,
            "status_code": 200,
            "latency_ms": 1.0,
            "connection": Checker.CONNECTION_OK,
            "availability": Checker.AVAILABILITY_AVAILABLE,
            "availability_confirmed": True,
            "expected_status_match": True,
            "explanation": None,
            "error": None,
            "raw_error": None,
        }

    def close(self):
        self.closed = True


_SERVICES = [
    {
        "id": "one",
        "name": "One",
        "url": "http://127.0.0.1:9/ok",
        "method": "GET",
        "expected_statuses": [200],
    },
    {
        "id": "two",
        "name": "Two",
        "url": "http://127.0.0.1:9/ok",
        "method": "GET",
        "expected_statuses": [200],
    },
]

_TARGET = {
    "mode": "direct",
    "proxy_label": "Direct",
    "port": None,
    "port_open": None,
}


class EventThrottleScopeTests(unittest.TestCase):
    """Ограничение частоты не должно быть общим для разных запусков."""

    def setUp(self):
        self.window = _RecordingWindow()
        self.api = Api(window_ref=self.window)

    def _emit(self, run_id: str, value: int, force: bool = False):
        self.api._emit(
            "service-result",
            {"value": value},
            force=force,
            run_id=run_id,
        )

    def test_parallel_runs_do_not_suppress_each_other(self):
        # Раньше _last_emit_ts был общим: второе событие другого запуска
        # молча отбрасывалось в пределах 80 мс.
        self._emit("run-a", 1)
        self._emit("run-b", 2)

        values = [detail["value"] for _name, detail in self.window.events()]
        self.assertEqual(values, [1, 2])

    def test_several_runs_get_their_first_event(self):
        for index in range(5):
            self._emit(f"run-{index}", index)

        values = [detail["value"] for _name, detail in self.window.events()]
        self.assertEqual(values, [0, 1, 2, 3, 4])

    def test_same_run_events_are_still_throttled(self):
        # Часы подменены, чтобы тест не зависел от загрузки машины.
        with patch("main.time.monotonic", side_effect=[1000.0, 1000.01]):
            self._emit("run-a", 1)
            self._emit("run-a", 2)

        self.assertEqual(
            [detail["value"] for _name, detail in self.window.events()],
            [1],
        )

    def test_same_run_event_after_interval_is_delivered(self):
        after = 1000.0 + EVENT_MIN_INTERVAL + 0.001
        with patch("main.time.monotonic", side_effect=[1000.0, after]):
            self._emit("run-a", 1)
            self._emit("run-a", 2)

        self.assertEqual(
            [detail["value"] for _name, detail in self.window.events()],
            [1, 2],
        )

    def test_empty_run_id_keeps_shared_window(self):
        # Известное ограничение: события без run_id нельзя разделить по
        # запускам, поэтому у них остаётся общее окно ограничения частоты.
        with patch("main.time.monotonic", side_effect=[500.0, 500.01]):
            self._emit("", 1)
            self._emit("", 2)

        self.assertEqual(
            [detail["value"] for _name, detail in self.window.events()],
            [1],
        )

    def test_forced_event_ignores_throttle_for_its_run(self):
        self._emit("run-a", 1)
        self._emit("run-a", 2, force=True)

        self.assertEqual(
            [detail["value"] for _name, detail in self.window.events()],
            [1, 2],
        )

    def test_force_in_one_run_does_not_affect_other_run(self):
        self._emit("run-a", 1, force=True)
        self._emit("run-b", 2)

        values = [detail["value"] for _name, detail in self.window.events()]
        self.assertEqual(values, [1, 2])

    def test_emit_state_is_released_after_run(self):
        self._emit("run-a", 1)
        self.assertIn("run-a", self.api._emit_ts)

        self.api._release_emit_state("run-a")

        self.assertNotIn("run-a", self.api._emit_ts)

    def test_failed_ui_send_does_not_suppress_next_event(self):
        window = _FlakyWindow()
        api = Api(window_ref=window)

        api._emit("service-result", {"value": 1}, run_id="run-a")
        # Неудачная отправка не должна открывать 80-мс окно глушения.
        self.assertNotIn("run-a", api._emit_ts)

        api._emit("service-result", {"value": 2}, run_id="run-a")
        self.assertIn("run-a", api._emit_ts)
        self.assertEqual(window.calls, 2)
        self.assertEqual(len(window.scripts), 1)


class ParallelRunDeliveryTests(unittest.TestCase):
    """Два одновременных _run_check доставляют свои финальные события."""

    def setUp(self):
        self.window = _RecordingWindow()
        self.api = Api(window_ref=self.window)

    def _start(self, token: str, ip: str) -> threading.Thread:
        checker = _FakeChecker(ip=ip, delay=0.02)

        def target():
            self.api._run_check(
                checker,
                group="PROXY",
                mode="direct",
                run_token=token,
                target=dict(_TARGET),
            )

        thread = threading.Thread(target=target)
        thread.start()
        return thread

    def test_each_parallel_run_gets_final_events(self):
        with patch.object(config, "SERVICES", _SERVICES):
            threads = [
                self._start("run-a", "203.0.113.10"),
                self._start("run-b", "203.0.113.20"),
            ]
            for thread in threads:
                thread.join(timeout=10)
                self.assertFalse(thread.is_alive(), "запуск не завершился")

        for token in ("run-a", "run-b"):
            events = self.window.events_of(token)
            names = [name for name, _detail in events]

            self.assertIn("check-finished", names, (token, names))
            finished = [d for n, d in events if n == "check-finished"]
            self.assertEqual(len(finished), 1, (token, finished))
            self.assertEqual(finished[0]["progress"], 100)
            self.assertIn("summary", finished[0])

            # Финальный service-result тоже должен дойти, несмотря на
            # параллельные события другого запуска.
            final_service = [
                d
                for n, d in events
                if n == "service-result" and d.get("progress") == 100
            ]
            self.assertEqual(len(final_service), 1, (token, final_service))

    def test_run_check_releases_emit_state(self):
        api = Api(window_ref=self.window)
        fake = _FakeChecker()
        with patch.object(config, "SERVICES", _SERVICES), patch.object(
            Checker, "get_ip_info", lambda self: fake.get_ip_info()
        ), patch.object(
            Checker, "check_dns", lambda self: fake.check_dns()
        ), patch.object(
            Checker, "check_service", lambda self, cfg: fake.check_service(cfg)
        ):
            result = api.run_check(None, "PROXY", "direct", "run-cleanup")

        self.assertEqual(result["run_id"], "run-cleanup")
        self.assertNotIn("run-cleanup", api._emit_ts)
        self.assertIn("check-finished", [n for n, _d in self.window.events()])

    def test_all_events_carry_their_own_run_id(self):
        with patch.object(config, "SERVICES", _SERVICES):
            threads = [
                self._start("run-a", "203.0.113.10"),
                self._start("run-b", "203.0.113.20"),
            ]
            for thread in threads:
                thread.join(timeout=10)
                self.assertFalse(thread.is_alive(), "запуск не завершился")

        for name, detail in self.window.events():
            self.assertIn(
                detail.get("run_id"),
                ("run-a", "run-b"),
                (name, detail),
            )


if __name__ == "__main__":
    unittest.main()
