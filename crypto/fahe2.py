"""
FAHE2 — implementasi berdasarkan algoritma asli Cominetti & Simplicio (2020),
IEEE TIFS (Algorithm FAHE2.Keygen/Enc/Dec/Add).
"""
import math
import secrets
from dataclasses import dataclass
from sympy import randprime

LAMBDA = 128
MMAX = 64
ALPHA = 33


@dataclass
class FAHE2Key:
    p: int      # prima rahasia, ukuran eta-bit
    X: int      # batas atas untuk memilih q acak saat enkripsi
    pos: int    # posisi acak penyisipan noise (bagian dari dk, dirahasiakan)
    mmax: int
    lam: int
    alpha: int


def keygen(lam: int = LAMBDA, mmax: int = MMAX, alpha: int = ALPHA) -> FAHE2Key:
    rho = lam + alpha + mmax
    eta = rho + alpha
    gamma = round((rho / math.log2(rho)) * (eta - rho) ** 2)

    p = randprime(2 ** (eta - 1), 2 ** eta)
    X = (2 ** gamma) // p
    pos = secrets.randbelow(lam + 1)  # pos <- [0, lambda]

    return FAHE2Key(p=p, X=X, pos=pos, mmax=mmax, lam=lam, alpha=alpha)


def encrypt(m: int, key: FAHE2Key) -> int:
    if m < 0 or m >= (1 << key.mmax):
        raise ValueError(f"m harus dalam rentang [0, 2^{key.mmax})")

    q = secrets.randbelow(key.X)
    noise1 = secrets.randbits(key.pos) if key.pos > 0 else 0
    noise2_bits = key.lam - key.pos
    noise2 = secrets.randbits(noise2_bits) if noise2_bits > 0 else 0

    M = (noise2 << (key.pos + key.mmax + key.alpha)) \
        + (m << (key.pos + key.alpha)) \
        + noise1
    n = key.p * q
    return n + M


def decrypt(c: int, key: FAHE2Key) -> int:
    M = c % key.p
    shifted = M >> (key.pos + key.alpha)
    mask = (1 << key.mmax) - 1
    return shifted & mask


def homomorphic_add(c1: int, c2: int) -> int:
    return c1 + c2