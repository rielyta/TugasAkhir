import secrets
from dataclasses import dataclass

RFC3526_P3072 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16,
)


@dataclass(frozen=True)
class ElGamalPublicKey:
    p: int #bilangan prima  p=2q+1
    q: int #orde subgrup G
    g: int #pembangkit G
    h: int #kunci publik
    #Grup G adalah kumpulan bilangan yang merupakan "kuadrat" modulo p (residu kuadrat)


@dataclass(frozen=True)
class ElGamalPrivateKey:
    x: int


def default_params() -> tuple[int, int, int]:
    p = RFC3526_P3072 #bilangan prima yang sudah jadi
    return p, (p - 1) // 2, 4 ## p, q, g


def keygen(p: int | None = None, q: int | None = None, g: int | None = None,
           x: int | None = None) -> tuple[ElGamalPublicKey, ElGamalPrivateKey]:
    if p is None:
        p, q, g = default_params()
    if x is None:
        x = secrets.randbelow(q - 1) + 1          # x di [1, q-1] kunci privat
    h = pow(g, x, p) #h = g^x mod p
    return ElGamalPublicKey(p=p, q=q, g=g, h=h), ElGamalPrivateKey(x=x)


def is_member(m: int, pub: ElGamalPublicKey) -> bool:
    return pow(m, pub.q, pub.p) == 1 # m^q mod p = 1?


def encode(m: int, pub: ElGamalPublicKey) -> int:
    if not 1 <= m <= pub.q:
        raise ValueError(f"m harus di rentang [1, q]; diterima m={m}")
    return m if is_member(m, pub) else pub.p - m


def encrypt(m: int, pub: ElGamalPublicKey, r: int | None = None) -> tuple[int, int]:
    m_g = encode(m, pub)
    if r is None:
        r = secrets.randbelow(pub.q - 1) + 1
    a = pow(pub.g, r, pub.p)
    b = (m_g * pow(pub.h, r, pub.p)) % pub.p
    return a, b


def homomorphic_divide(c1: tuple[int, int], c2: tuple[int, int],
                       pub: ElGamalPublicKey) -> tuple[int, int]:
    a1, b1 = c1
    a2, b2 = c2
    return (a1 * pow(a2, -1, pub.p)) % pub.p, (b1 * pow(b2, -1, pub.p)) % pub.p


def decrypt(c: tuple[int, int], priv: ElGamalPrivateKey, pub: ElGamalPublicKey) -> int:
    a, b = c
    s = pow(a, priv.x, pub.p)
    return (b * pow(s, -1, pub.p)) % pub.p