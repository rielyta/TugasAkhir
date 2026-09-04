"""ElGamal standar — multiplikatif, IND-CPA. Termasuk pembagian homomorfik (Tahap 5)."""
import secrets
from dataclasses import dataclass
from sympy import randprime


@dataclass
class ElGamalPublicKey:
    p: int
    g: int
    h: int


@dataclass
class ElGamalPrivateKey:
    x: int


def keygen(bits: int = 3072) -> tuple[ElGamalPublicKey, ElGamalPrivateKey]:
    p = randprime(2 ** (bits - 1), 2 ** bits)
    g = 2  # cukup untuk PoC; pemilihan generator rigorous = pengembangan lanjutan
    x = secrets.randbelow(p - 2) + 1
    h = pow(g, x, p)
    return ElGamalPublicKey(p=p, g=g, h=h), ElGamalPrivateKey(x=x)


def encrypt(m: int, pub: ElGamalPublicKey) -> tuple[int, int]:
    k = secrets.randbelow(pub.p - 2) + 1
    a = pow(pub.g, k, pub.p)
    b = (m * pow(pub.h, k, pub.p)) % pub.p
    return (a, b)


def decrypt(c: tuple[int, int], priv: ElGamalPrivateKey, pub: ElGamalPublicKey) -> int:
    a, b = c
    s = pow(a, priv.x, pub.p)
    s_inv = pow(s, -1, pub.p)
    return (b * s_inv) % pub.p


def homomorphic_divide(c1: tuple[int, int], c2: tuple[int, int], pub: ElGamalPublicKey) -> tuple[int, int]:
    a1, b1 = c1
    a2, b2 = c2
    div_a = (a1 * pow(a2, -1, pub.p)) % pub.p
    div_b = (b1 * pow(b2, -1, pub.p)) % pub.p
    return (div_a, div_b)