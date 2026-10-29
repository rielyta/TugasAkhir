"""
Homomorphic MAC untuk fungsi penjumlahan, disederhanakan untuk satu pemilik
data dari definisi multi-kunci Feng, et al. (2022), dengan pola
Encrypt-then-MAC (Bontekoe, et al., 2025): tag dihitung atas ciphertext FAHE2.

    pp            <- Setup(lambda)          modulus prima P
    (sk, ek, vk)  <- KeyGen(pp)             sk = vk = (k, kunci PRF) rahasia; ek = P
    sigma_i       <- Auth(sk, Delta, l_i, c_i)
                     sigma_i = (k * c_i + r_i) mod P,  r_i = PRF(Delta, l_i)
    sigma*        <- Eval(f+, sigma_1..sigma_t, ek)
                     sigma* = (sigma_1 + ... + sigma_t) mod P
    Ver(P_prog, Delta, vk, c*, sigma*) -> {0, 1}
                     1 jika sigma* = (k * c* + sum r_i) mod P

Karena tag bersifat linier, jumlah tag sama dengan tag dari jumlah ciphertext.
Jika cloud menjumlahkan sebagian data saja atau mengubah hasil, persamaan di
Ver tidak terpenuhi kecuali cloud mengetahui k, yang dirahasiakan oleh TRC.

Contoh hitungan di proposal memakai sigma = (3*c + r) mod 1000 dengan nilai r
yang ditentukan langsung. Bentuk itu didukung lewat argumen 'fixed_masks'.
"""
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

# Bilangan prima 2^255 - 19 (prima, 255 bit), di atas tingkat keamanan 128 bit
DEFAULT_MODULUS = 2 ** 255 - 19


@dataclass(frozen=True)
class MACKey:
    k: int
    modulus: int
    prf_key: bytes = b""
    fixed_masks: dict = field(default_factory=dict)   # hanya untuk contoh hitungan


def setup(modulus: int = DEFAULT_MODULUS) -> int:
    """pp: parameter publik, yaitu modulus prima P."""
    return modulus


def keygen(pp: int = DEFAULT_MODULUS, k: int | None = None,
           fixed_masks: dict | None = None) -> MACKey:
    """Dijalankan oleh TRC. Kunci ini juga dibagikan ke Pengirim (untuk Auth)."""
    if k is None:
        k = secrets.randbelow(pp - 1) + 1
    return MACKey(k=k, modulus=pp, prf_key=secrets.token_bytes(32),
                  fixed_masks=dict(fixed_masks or {}))


def _mask(key: MACKey, dataset_id: str, label: str) -> int:
    """r_i = PRF(Delta, l_i), dengan HMAC-SHA256 sebagai PRF."""
    if label in key.fixed_masks:
        return key.fixed_masks[label] % key.modulus
    msg = f"{dataset_id}|{label}".encode()
    digest = hmac.new(key.prf_key, msg, hashlib.sha256).digest()
    return int.from_bytes(digest, "big") % key.modulus


def auth(key: MACKey, dataset_id: str, label: str, c: int) -> int:
    """Dijalankan oleh PENGIRIM untuk setiap ciphertext FAHE2."""
    return (key.k * (c % key.modulus) + _mask(key, dataset_id, label)) % key.modulus


def eval_sum(tags, ek: int) -> int:
    """Dijalankan oleh CLOUD SERVER. ek = modulus P, tanpa kunci rahasia."""
    return sum(tags) % ek


def verify(key: MACKey, dataset_id: str, labels, c_star: int, sigma_star: int) -> bool:
    """Dijalankan oleh TRC. 'labels' = daftar l_i yang seharusnya ikut dijumlahkan."""
    expected = key.k * (c_star % key.modulus)
    expected += sum(_mask(key, dataset_id, l) for l in labels)
    return expected % key.modulus == sigma_star % key.modulus