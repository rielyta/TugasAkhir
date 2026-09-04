"""
Enam metrik evaluasi (lihat docs/architecture.md).
"""
import math
from collections import Counter
import psutil
import os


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