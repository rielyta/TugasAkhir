"""
Rational reconstruction dengan Modified Extended Euclidean Algorithm (MEEA).
Rujukan: Harmon, et al. (2023), PIE.

    H(a/b)   = a * b^-1 mod p
    H^-1(u)  = MEEA(p, u)
    N        = floor( sqrt( (p - 1) / 2 ) ),  syarat |a| <= N dan 1 <= b <= N

Langkah MEEA:
    r0 = p, r1 = u, t0 = 0, t1 = 1
    selama |r1| > N:
        k = floor(r0 / r1)
        (r0, r1) = (r1, r0 - k*r1)
        (t0, t1) = (t1, t0 - k*t1)
    hasil = r1 / t1
"""
from fractions import Fraction
from math import isqrt


def bound(p: int) -> int:
    """N = floor(sqrt((p - 1) / 2))."""
    return isqrt((p - 1) // 2)


def reconstruct(u: int, p: int) -> Fraction:
    """Pulihkan pecahan a/b dari u = a * b^-1 mod p."""
    N = bound(p)
    r0, r1 = p, u % p
    t0, t1 = 0, 1
    while abs(r1) > N:
        k = r0 // r1
        r0, r1 = r1, r0 - k * r1
        t0, t1 = t1, t0 - k * t1

    a, b = r1, t1
    if b < 0:                              # penyebut dibuat positif
        a, b = -a, -b
    if not (abs(a) <= N and 1 <= b <= N) or (a - u * b) % p != 0:
        raise ValueError("Rational reconstruction gagal: pecahan di luar batas N")
    return Fraction(a, b)


def reconstruct_average(u: int, p: int) -> Fraction:
    """
    Untuk hasil pembagian ElGamal. Karena S atau n bisa dipetakan ke p - m,
    hasilnya bisa bertanda negatif, sehingga diambil nilai mutlaknya.
    """
    return abs(reconstruct(u, p))