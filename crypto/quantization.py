"""
Kuantisasi probabilistik: desimal <-> integer untuk data klinis numerik.

Catatan sejarah: versi sebelumnya memaksa hasil selalu genap agar pembagian
homomorfik presisi untuk N=2. Trik itu digantikan solusi umum di
crypto/aggregation.py yang bekerja untuk N berapa pun -- noise_bits di sini
sekarang murni untuk sifat probabilistik tambahan.
"""
import secrets


def quantize(value: float, sigma: float, noise_bits: int = 4) -> int:
    base = round(value * sigma)
    noise = secrets.randbelow(1 << noise_bits) if noise_bits > 0 else 0
    return (base << noise_bits) + noise


def dequantize(value: int, sigma: float, noise_bits: int = 4) -> float:
    base = value >> noise_bits
    return base / sigma