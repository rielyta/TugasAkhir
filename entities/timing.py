"""
Pencatat waktu per tahap (processing time, ms) dengan time.perf_counter_ns().

Setiap method entitas menerima argumen 'timings' (dict) yang opsional. Jika
diisi, lama setiap tahap ditambahkan ke dict tersebut; jika None, tidak ada
pengukuran sehingga tidak ada beban tambahan saat dipakai oleh service.
"""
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