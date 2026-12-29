"""How a program that stays up is stopped: Ctrl-C, and the SIGTERM of ``docker stop``, Kubernetes and systemd.

A program that says nothing of SIGTERM is ended by it, except as process 1 of a container, which aisec is in its image:
there the signal is not delivered, and the program was killed 10 or 30 seconds later, in the middle of what it did.
SIGINT is left as it was found: a shell starts what it puts in the background with it ignored, so that a Ctrl-C meant
for another program does not end it. Such a program is stopped with ``kill <pid>``, which is SIGTERM.
"""
from __future__ import annotations

import signal
import threading
from collections.abc import Iterator
from contextlib import contextmanager


def _asked(signum, frame) -> None:
    raise KeyboardInterrupt


@contextmanager
def until_stopped() -> Iterator[None]:
    """Runs the block until it ends or somebody asks it to: both leave it without an error."""
    mine = threading.current_thread() is threading.main_thread()        # the only one that may set a handler
    before = signal.signal(signal.SIGTERM, _asked) if mine else None
    try:
        yield
    except KeyboardInterrupt:
        pass
    finally:
        if mine:
            signal.signal(signal.SIGTERM, before if before is not None else signal.SIG_DFL)
