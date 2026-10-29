"""
Metrik evaluasi yang diukur langsung saat pengujian (lihat docs/architecture.md):
processing time, throughput, ciphertext expansion, resource usage,
Shannon entropy beserta histogram, dan MSE. Metrik ketujuh, kompleksitas
algoritma (Big Theta), dianalisis secara teoretis di docs/.
"""
import math
from collections import Counter
import os
import time

import psutil


def processing_time_ms(start_ns: int, end_ns: int) -> float:
    """Waktu eksekusi satu tahap, dalam milidetik."""
    return (end_ns - start_ns) / 1_000_000


def throughput_ops_per_sec(num_ops: int, total_time_sec: float) -> float:
    """Jumlah operasi per detik. Mengembalikan 0.0 kalau total_time_sec <= 0."""
    if total_time_sec <= 0:
        return 0.0
    return num_ops / total_time_sec


def ciphertext_expansion_ratio(plaintext_size_bytes: int, ciphertext_size_bytes: int) -> float:
    """Rasio ukuran ciphertext terhadap plaintext. >1 berarti ciphertext membesar."""
    if plaintext_size_bytes <= 0:
        raise ValueError("plaintext_size_bytes harus > 0")
    return ciphertext_size_bytes / plaintext_size_bytes


def shannon_entropy(data: bytes) -> float:
    """
    Entropi Shannon (skala 0-8 bit untuk data byte).
    Mendekati 8 = sangat acak (baik untuk ciphertext).
    Mendekati 0 = sangat berpola/dapat diprediksi (buruk untuk ciphertext).
    """
    if len(data) == 0:
        return 0.0
    freq = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def mean_squared_error(original_values: list, decrypted_values: list) -> float:
    """Rata-rata (original - decrypted)^2. Target 0.0 sesuai Rumusan Masalah."""
    if len(original_values) != len(decrypted_values):
        raise ValueError("Panjang original_values dan decrypted_values harus sama")
    if len(original_values) == 0:
        raise ValueError("List tidak boleh kosong")
    n = len(original_values)
    total = sum((o - d) ** 2 for o, d in zip(original_values, decrypted_values))
    return total / n


def byte_histogram(data: bytes) -> list[int]:
    """Frekuensi setiap nilai byte 0..255 (untuk histogram sebaran ciphertext)."""
    freq = Counter(data)
    return [freq.get(b, 0) for b in range(256)]


def int_to_bytes(c: int) -> bytes:
    return c.to_bytes((c.bit_length() + 7) // 8 or 1, "big")


class ResourceMonitor:
    """
    Penggunaan sumber daya proses Python selama satu blok kode (pustaka psutil).
    cpu_percent = waktu CPU proses / waktu nyata x 100 (bisa > 100 jika multi-core).
    """
    def __enter__(self):
        self.proc = psutil.Process(os.getpid())
        self.rss_before = self.proc.memory_info().rss
        self.cpu_before = self.proc.cpu_times()
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *exc):
        wall = time.perf_counter() - self.t0
        cpu_after = self.proc.cpu_times()
        cpu = (cpu_after.user - self.cpu_before.user) + (cpu_after.system - self.cpu_before.system)
        rss_after = self.proc.memory_info().rss
        self.result = {
            "cpu_percent": (cpu / wall * 100) if wall > 0 else 0.0,
            "ram_rss_mb": rss_after / (1024 * 1024),
            "ram_delta_mb": (rss_after - self.rss_before) / (1024 * 1024),
        }
        return False


def start_resource_monitor():
    """Panggil SEBELUM blok kode yang mau diukur (mis. sebelum loop 100 repetisi)."""
    process = psutil.Process(os.getpid())
    process.cpu_percent(interval=None)  # panggilan 'pemanasan', hasil pertama tidak akurat
    mem_before_mb = process.memory_info().rss / (1024 * 1024)
    return process, mem_before_mb


def stop_resource_monitor(process, mem_before_mb):
    """Panggil SETELAH blok kode selesai. Kembalikan dict CPU% dan delta RAM (MB)."""
    cpu_percent = process.cpu_percent(interval=None)
    mem_after_mb = process.memory_info().rss / (1024 * 1024)
    return {
        "cpu_percent": cpu_percent,
        "ram_delta_mb": mem_after_mb - mem_before_mb,
        "ram_peak_mb": mem_after_mb,
    }