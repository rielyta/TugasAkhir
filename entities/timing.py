
import time
from contextlib import contextmanager


@contextmanager
def stage(timings: dict | None, name: str):
    if timings is None:
        yield
        return
    t0 = time.perf_counter_ns()
    try:
        yield
    finally:
        timings[name] = timings.get(name, 0.0) + (time.perf_counter_ns() - t0) / 1_000_000