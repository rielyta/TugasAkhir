"""
ElGamal multiplikatif pada subgrup G berorde prima q (Zhang, et al., 2021),
dengan pembagian homomorfik (Yousif & Hameed, 2024, Persamaan 9).

Sesuai proposal:
- p safe prime, p = 2q + 1; G = subgrup residu kuadrat berorde q; g generator G.
- Kunci privat x di Z_q, kunci publik (p, q, g, h) dengan h = g^x mod p.
- Pesan m harus anggota G (m^q mod p = 1). Jika bukan, m dipetakan ke p - m.
  Pada safe prime p > 7, tepat satu dari m dan p - m adalah anggota G.
- Pembagian: DIV_a = a1 * a2^-1 mod p, DIV_b = b1 * b2^-1 mod p.
- Hasil dekripsi pembagian = (+/-)S * n^-1 mod p, dipulihkan dengan MEEA,
  lalu diambil nilai mutlaknya (rata-rata data klinis selalu positif).

Parameter 3072 bit memakai safe prime standar RFC 3526 (grup 15) dengan g = 4.
4 = 2^2 selalu residu kuadrat, sehingga g = 4 pasti berorde q. Pembangkitan
safe prime 3072 bit sendiri bisa memakan waktu sangat lama, jadi grup standar
ini dipakai; Penerima tetap membangkitkan x dan h sendiri.
Keabsahannya diperiksa di tests/test_elgamal.py (p dan q prima).
"""
import secrets
from dataclasses import dataclass

# RFC 3526, 3072-bit MODP Group (grup 15)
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
    p: int
    q: int
    g: int
    h: int


@dataclass(frozen=True)
class ElGamalPrivateKey:
    x: int


def default_params() -> tuple[int, int, int]:
    """(p, q, g) untuk parameter riil 3072 bit."""
    p = RFC3526_P3072
    return p, (p - 1) // 2, 4


def keygen(p: int | None = None, q: int | None = None, g: int | None = None,
           x: int | None = None) -> tuple[ElGamalPublicKey, ElGamalPrivateKey]:
    """
    Dijalankan oleh PENERIMA. Tanpa argumen: parameter riil 3072 bit.
    Argumen p, q, g, x hanya untuk contoh hitungan kecil (misalnya p=167, q=83, g=4, x=37).
    """
    if p is None:
        p, q, g = default_params()
    if x is None:
        x = secrets.randbelow(q - 1) + 1          # x di [1, q-1]
    h = pow(g, x, p)
    return ElGamalPublicKey(p=p, q=q, g=g, h=h), ElGamalPrivateKey(x=x)


def is_member(m: int, pub: ElGamalPublicKey) -> bool:
    """m anggota G jika m^q mod p = 1."""
    return pow(m, pub.q, pub.p) == 1


def encode(m: int, pub: ElGamalPublicKey) -> int:
    """Petakan m ke G: m jika anggota G, selain itu p - m."""
    if not 1 <= m <= pub.q:
        raise ValueError(f"m harus di rentang [1, q]; diterima m={m}")
    return m if is_member(m, pub) else pub.p - m


def encrypt(m: int, pub: ElGamalPublicKey, r: int | None = None) -> tuple[int, int]:
    """
    C = (a, b) = (g^r mod p, m * h^r mod p), m dipetakan ke G terlebih dahulu.
    'r' hanya diisi untuk contoh hitungan; normalnya dipilih acak di [1, q-1].
    """
    m_g = encode(m, pub)
    if r is None:
        r = secrets.randbelow(pub.q - 1) + 1
    a = pow(pub.g, r, pub.p)
    b = (m_g * pow(pub.h, r, pub.p)) % pub.p
    return a, b


def homomorphic_divide(c1: tuple[int, int], c2: tuple[int, int],
                       pub: ElGamalPublicKey) -> tuple[int, int]:
    """Dijalankan oleh CLOUD SERVER: DIV_a = a1 * a2^-1, DIV_b = b1 * b2^-1 (mod p)."""
    a1, b1 = c1
    a2, b2 = c2
    return (a1 * pow(a2, -1, pub.p)) % pub.p, (b1 * pow(b2, -1, pub.p)) % pub.p


def decrypt(c: tuple[int, int], priv: ElGamalPrivateKey, pub: ElGamalPublicKey) -> int:
    """Dijalankan oleh PENERIMA: u = b * (a^x)^-1 mod p."""
    a, b = c
    s = pow(a, priv.x, pub.p)
    return (b * pow(s, -1, pub.p)) % pub.p