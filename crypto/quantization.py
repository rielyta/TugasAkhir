"""
Kuantisasi probabilistik: desimal <-> integer untuk data klinis numerik.

CATATAN: hasil kuantisasi sengaja dibuat SELALU GENAP (LSB=0). Ini diperlukan
supaya penjumlahan nilai-nilai genap tetap genap, sehingga pembagian
homomorfik ElGamal (invers modular, Tahap 5) menghasilkan rata-rata yang
presisi -- bukan nilai raksasa tak bermakna yang muncul kalau pembilang
tidak habis dibagi rata oleh jumlah data (count). Ditemukan lewat pengujian.
"""
import secrets


def quantize(value: float, sigma: float, noise_bits: int = 4) -> int:
    base = round(value * sigma)
    noise = (secrets.randbelow(1 << (noise_bits - 1)) * 2) if noise_bits > 1 else 0
    return (base << noise_bits) + noise


def dequantize(value: int, sigma: float, noise_bits: int = 4) -> float:
    base = value >> noise_bits
    return base / sigma