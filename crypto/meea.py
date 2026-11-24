from fractions import Fraction
from math import isqrt


def bound(p: int) -> int:
    return isqrt((p - 1) // 2)


def reconstruct(u: int, p: int) -> Fraction:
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
    return abs(reconstruct(u, p))