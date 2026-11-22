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
    X: int      # batas atas untuk memilih q acak saat enkripsi, agar p.q panjangnya kira-kira y bit
    pos: int    # posisi noise1
    mmax: int   # ukuran pesan maksimum dalam bit
    lam: int    # ukuran buffer yang menentukan jumlah penjumlahan yang didukung
    alpha: int  


def keygen(lam: int = LAMBDA, mmax: int = MMAX, alpha: int = ALPHA,
           p: int | None = None, pos: int | None = None) -> FAHE2Key:
    rho = lam + alpha + mmax #panjang M
    eta = rho + alpha #panjang kunci p
    gamma = round((rho / math.log2(rho)) * (eta - rho) ** 2) #panjang ciphertext

    if p is None:
        p = randprime(2 ** (eta - 1), 2 ** eta)
    X = (2 ** gamma) // p
    if pos is None:
        pos = secrets.randbelow(lam + 1)  

    return FAHE2Key(p=p, X=X, pos=pos, mmax=mmax, lam=lam, alpha=alpha)


def encrypt(m: int, key: FAHE2Key, q: int | None = None,
            noise1: int | None = None, noise2: int | None = None) -> int:
    if m < 0 or m >= (1 << key.mmax):
        raise ValueError(f"m harus dalam rentang [0, 2^{key.mmax})") #pesan harus muat 64 bit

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
    M = c % key.p #menyisakan M
    shifted = M >> (key.pos + key.alpha) #membuang noise 1 + alpha
    mask = (1 << key.mmax) - 1 #membuang noise 2
    return shifted & mask 


def homomorphic_add(c1: int, c2: int) -> int:
    return c1 + c2


def homomorphic_sum(ciphertexts) -> int:
    return sum(ciphertexts)


def ciphertext_size_bytes(c: int) -> int: #hitung ukurran ciphertext dalam byte
    return (c.bit_length() + 7) // 8