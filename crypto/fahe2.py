"""
FAHE2 — implementasi berdasarkan algoritma asli Cominetti & Simplicio (2020),
IEEE TIFS (Algorithm FAHE2.Keygen/Enc/Dec/Add).

Susunan M (dari bit besar ke bit kecil):
    noise2 | m (|mmax| bit) | ruang kosong (alpha bit) | noise1 (pos bit)
    M = noise2 * 2^(pos+alpha+mmax) + m * 2^(pos+alpha) + noise1
    c = p * q + M

Ruang kosong alpha menampung carry dari penjumlahan noise1, sehingga hingga
sekitar 2^alpha ciphertext dapat dijumlahkan tanpa merusak bagian pesan.

Argumen opsional (p, pos, q, noise1, noise2) hanya untuk contoh hitungan kecil
di proposal (lambda=4, alpha=2, |mmax|=7, p=16411, pos=2). Pada pemakaian
normal, biarkan kosong agar dipilih acak.
"""
import math
import secrets
from dataclasses import dataclass
from sympy import randprime

LAMBDA = 128
MMAX = 64
ALPHA = 33


@dataclass(frozen=True)
class FAHE2Key:
    p: int      # prima rahasia, ukuran eta-bit
    X: int      # batas atas untuk memilih q acak saat enkripsi
    pos: int    # posisi noise1 (bagian dari kunci, dirahasiakan)
    mmax: int
    lam: int
    alpha: int


def keygen(lam: int = LAMBDA, mmax: int = MMAX, alpha: int = ALPHA,
           p: int | None = None, pos: int | None = None) -> FAHE2Key:
    """Dijalankan oleh TRC."""
    rho = lam + alpha + mmax
    eta = rho + alpha
    gamma = round((rho / math.log2(rho)) * (eta - rho) ** 2)

    if p is None:
        p = randprime(2 ** (eta - 1), 2 ** eta)
    X = (2 ** gamma) // p
    if pos is None:
        pos = secrets.randbelow(lam + 1)  # pos <- [0, lambda]

    return FAHE2Key(p=p, X=X, pos=pos, mmax=mmax, lam=lam, alpha=alpha)


def encrypt(m: int, key: FAHE2Key, q: int | None = None,
            noise1: int | None = None, noise2: int | None = None) -> int:
    """Dijalankan oleh PENGIRIM."""
    if m < 0 or m >= (1 << key.mmax):
        raise ValueError(f"m harus dalam rentang [0, 2^{key.mmax})")

    noise2_bits = key.lam - key.pos
    if q is None:
        q = secrets.randbelow(key.X)
    if noise1 is None:
        noise1 = secrets.randbits(key.pos) if key.pos > 0 else 0
    if noise2 is None:
        noise2 = secrets.randbits(noise2_bits) if noise2_bits > 0 else 0
    if not 0 <= noise1 < (1 << key.pos):
        raise ValueError("noise1 harus < 2^pos")
    if not 0 <= noise2 < (1 << noise2_bits):
        raise ValueError("noise2 harus < 2^(lambda - pos)")

    M = (noise2 << (key.pos + key.mmax + key.alpha)) \
        + (m << (key.pos + key.alpha)) \
        + noise1
    return key.p * q + M


def decrypt(c: int, key: FAHE2Key) -> int:
    """m = floor((c mod p) / 2^(pos+alpha)) mod 2^|mmax|. Dijalankan oleh TRC."""
    M = c % key.p
    shifted = M >> (key.pos + key.alpha)
    mask = (1 << key.mmax) - 1
    return shifted & mask


def homomorphic_add(c1: int, c2: int) -> int:
    return c1 + c2


def homomorphic_sum(ciphertexts) -> int:
    """c_add = c1 + c2 + ... + cn. Dijalankan oleh CLOUD SERVER."""
    return sum(ciphertexts)


def ciphertext_size_bytes(c: int) -> int:
    return (c.bit_length() + 7) // 8