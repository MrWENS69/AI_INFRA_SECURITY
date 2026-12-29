"""The programs that stay up: the wait of `aisec watch` follows the clock of the wall, and SIGTERM ends them cleanly (#1)."""
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

from aisec import orchestrator
from aisec.core.stopping import until_stopped
from aisec.orchestrator import Config, Orchestrator


class Clock:
    """The clocks of a machine that is suspended: the one of the wall goes on, the one sleep() follows stops."""

    def __init__(self, asleep: dict[int, float] | None = None):
        self.wall, self.steady, self.waits, self.asleep = 1_800_000_000.0, 50.0, [], asleep or {}

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.wall += seconds + self.asleep.get(len(self.waits), 0)
        self.steady += seconds


@pytest.fixture
def loop(tmp_path, monkeypatch):
    def build(clock):
        monkeypatch.setattr(orchestrator.time, "time", lambda: clock.wall)
        monkeypatch.setattr(orchestrator.time, "monotonic", lambda: clock.steady)
        return Orchestrator(Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in")))
    return build


def late(o):
    return [json.loads(r["detail"]) for r in o.kb.db.execute("SELECT detail FROM events WHERE action = 'late'")]


def test_an_ordinary_wait_lasts_what_was_asked_and_says_nothing(loop):
    clock, said = Clock(), []
    o = loop(clock)
    o._wait(3600, clock.sleep, said.append)
    assert sum(clock.waits) == 3600 and max(clock.waits) <= orchestrator.WAIT_STEP
    assert said == [] and late(o) == []


def test_a_machine_that_wakes_up_does_not_wait_for_the_rest_of_the_hour(loop):
    clock, said = Clock({20: 7 * 3600}), []             # asleep for 7 h, ten minutes after the last cycle
    o = loop(clock)
    o._wait(3600, clock.sleep, said.append)
    assert sum(clock.waits) == 600                      # it was 3600: fifty minutes more, after seven hours of nothing
    [line] = said
    assert "took 7 h 10 min instead of 1 h 00 min" in line and "nothing was watched in between" in line
    assert late(o) == [{"planned_seconds": 3600, "took_seconds": 7 * 3600 + 600}]


def test_a_late_cycle_is_logged_when_nobody_listens(loop, caplog):
    clock = Clock({1: 7200})
    with caplog.at_level(logging.WARNING):
        loop(clock)._wait(60, clock.sleep, None)
    assert "this cycle is late" in caplog.text


def test_no_wait_at_all_still_lets_go_once(loop):
    clock = Clock()
    loop(clock)._wait(0, clock.sleep, None)
    assert clock.waits == [0]


def test_a_short_sleep_does_not_make_the_cycle_late(loop):
    clock, said = Clock({20: 1200}), []                 # asleep for 20 min of the hour: the cycle comes on time
    o = loop(clock)
    o._wait(3600, clock.sleep, said.append)
    assert sum(clock.waits) == 2400 and said == [] and late(o) == []


def test_a_clock_that_is_set_back_does_not_make_the_wait_longer(loop):
    clock, said = Clock({5: -86400}), []
    o = loop(clock)
    o._wait(3600, clock.sleep, said.append)
    assert sum(clock.waits) == 3600 and said == []


def test_a_late_cycle_that_cannot_be_recorded_does_not_stop_the_loop(loop, monkeypatch):
    clock, said = Clock({1: 7200}), []
    o = loop(clock)

    def locked(*args, **kw):
        raise orchestrator.sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(o.kb, "log", locked)
    o._wait(60, clock.sleep, said.append)
    assert len(said) == 1


@pytest.mark.skipif(os.name == "nt", reason="Windows has no signal to send there")
def test_sigterm_ends_the_block_and_gives_the_handler_back():
    before = signal.getsignal(signal.SIGTERM)
    reached = []
    with until_stopped():
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(5)
        reached.append(True)
    assert not reached and signal.getsignal(signal.SIGTERM) is before


def test_another_thread_leaves_the_signals_alone():
    done = []

    def work():
        with until_stopped():
            done.append(signal.getsignal(signal.SIGTERM))
    before = signal.getsignal(signal.SIGTERM)
    t = threading.Thread(target=work)
    t.start()
    t.join(5)
    assert done == [before]


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(os.name == "nt", reason="Windows has no signal to send there")
@pytest.mark.parametrize("command, ready", [
    (["watch", "-c", "aisec.yaml", "--interval", "3600"], "cycle 1"),
    (["dashboard", "--kb", "kb.db", "--port", "0"], "aisec dashboard"),
    (["lab", "llm-app", "--port", "PORT"], "lab llm-app"),
    (["mcp-gateway", "run", "--name", "t", "--listen", "127.0.0.1:PORT", "--upstream", "http://127.0.0.1:9/mcp"], "MCP gateway on"),
])
def test_the_real_programs_end_with_0_when_they_are_asked_to(tmp_path, command, ready):
    (tmp_path / "aisec.yaml").write_text("kb_path: kb.db\nout_dir: out\ninbox: inbox\n", encoding="utf-8")
    from aisec.core.kb import KnowledgeBase
    KnowledgeBase(str(tmp_path / "kb.db"))
    command = [part.replace("PORT", str(_free_port())) for part in command]
    p = subprocess.Popen([sys.executable, "-u", "-m", "aisec.cli", *command], cwd=tmp_path, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, encoding="utf-8")
    try:
        lines = []
        for line in p.stdout:
            lines.append(line)
            if ready in line:
                break
        time.sleep(0.5)
        p.send_signal(signal.SIGTERM)
        rest = p.communicate(timeout=20)[0]
    finally:
        p.kill()
    assert p.returncode == 0, "".join(lines) + rest
    assert "Traceback" not in rest
