"""
Paillier untuk skema PEMBANDING, diimplementasikan manual sesuai Bab 2.4
(Koundinya & Gautham, 2021), dengan aritmetika bilangan bulat Python yang sama
seperti FAHE2 dan ElGamal, supaya perbandingan kinerjanya setara (head to head).

    Pembangkitan kunci : n = p * q, lambda = lcm(p - 1, q - 1), g = n + 1,
                         mu = (L(g^lambda mod n^2))^-1 mod n,  L(u) = (u - 1) / n
    Enkripsi           : c = g^m * r^n mod n^2,  r acak dan relatif prima dengan n
    Dekripsi           : m = L(c^lambda mod n^2) * mu mod n
    Penjumlahan        : E(m1) * E(m2) mod n^2 = E(m1 + m2)

Kunci publik (n, g), kunci privat (lambda, mu). Panjang n = 3072 bit, setara
keamanan 128 bit. Argumen p, q, g, dan r hanya diisi untuk contoh hitungan kecil
di Bab 2 (p = 11, q = 13, g = 144).
"""
import math
import secrets
from functools import reduce

from sympy import randprime

N_BITS = 3072


class PaillierPublicKey:
    def __init__(self, n: int, g: int | None = None):
        self.n = n
        self.nsquare = n * n
        self.g = g if g is not None else n + 1


class PaillierPrivateKey:
    def __init__(self, public_key: PaillierPublicKey, lam: int, mu: int):
        self.public_key = public_key
        self.lam = lam
        self.mu = mu


def L(u: int, n: int) -> int:
    """L(u) = (u - 1) / n."""
    return (u - 1) // n


def keygen(n_length: int = N_BITS, p: int | None = None, q: int | None = None,
           g: int | None = None) -> tuple[PaillierPublicKey, PaillierPrivateKey]:
    """Dijalankan oleh TRC. Tanpa argumen: dua bilangan prima acak masing-masing n_length/2 bit."""
    if p is None or q is None:
        half = n_length // 2
        while True:
            p = randprime(2 ** (half - 1), 2 ** half)
            q = randprime(2 ** (half - 1), 2 ** half)
            if p != q and (p * q).bit_length() == n_length:
                break
    n = p * q
    pub = PaillierPublicKey(n, g)
    lam = math.lcm(p - 1, q - 1)
    mu = pow(L(pow(pub.g, lam, pub.nsquare), n), -1, n)
    return pub, PaillierPrivateKey(pub, lam, mu)


def encrypt(m: int, pub: PaillierPublicKey, r: int | None = None) -> int:
    """Dijalankan oleh PENGIRIM: c = g^m * r^n mod n^2."""
    if not 0 <= m < pub.n:
        raise ValueError("m harus dalam rentang [0, n)")
    if r is None:
        while True:
            r = secrets.randbelow(pub.n - 1) + 1
            if math.gcd(r, pub.n) == 1:
                break
    return (pow(pub.g, m, pub.nsquare) * pow(r, pub.n, pub.nsquare)) % pub.nsquare


def decrypt(c: int, priv: PaillierPrivateKey) -> int:
    """Dijalankan oleh TRC: m = L(c^lambda mod n^2) * mu mod n."""
    pub = priv.public_key
    return (L(pow(c, priv.lam, pub.nsquare), pub.n) * priv.mu) % pub.n


def homomorphic_add(c1: int, c2: int, pub: PaillierPublicKey) -> int:
    """E(m1) * E(m2) mod n^2 = E(m1 + m2)."""
    return (c1 * c2) % pub.nsquare


def homomorphic_sum(ciphertexts, pub: PaillierPublicKey) -> int:
    """Dijalankan oleh CLOUD SERVER: c1 * c2 * ... * cn mod n^2."""
    return reduce(lambda a, b: (a * b) % pub.nsquare, ciphertexts)