import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

DEFAULT_MODULUS = 2 ** 255 - 19


@dataclass(frozen=True)
class MACKey:
    k: int #bilangan rahasia pengali
    modulus: int #P
    prf_key: bytes = b"" # kunci rahasia untuk HMAC
    fixed_masks: dict = field(default_factory=dict)  


def setup(modulus: int = DEFAULT_MODULUS) -> int:
    return modulus


def keygen(pp: int = DEFAULT_MODULUS, k: int | None = None,
           fixed_masks: dict | None = None) -> MACKey:
    if k is None:
        k = secrets.randbelow(pp - 1) + 1 #k acak antara P - 1
    return MACKey(k=k, modulus=pp, prf_key=secrets.token_bytes(32),
                  fixed_masks=dict(fixed_masks or {}))


def _mask(key: MACKey, dataset_id: str, label: str) -> int:
    if label in key.fixed_masks:
        return key.fixed_masks[label] % key.modulus
    msg = f"{dataset_id}|{label}".encode() # contoh: "sesi1|admissionheight|nilai|141764"
    digest = hmac.new(key.prf_key, msg, hashlib.sha256).digest()
    return int.from_bytes(digest, "big") % key.modulus # jadikan angka, lalu mod P


def auth(key: MACKey, dataset_id: str, label: str, c: int) -> int: #membuat tag (oleh pengirim)
    return (key.k * (c % key.modulus) + _mask(key, dataset_id, label)) % key.modulus


def eval_sum(tags, ek: int) -> int:
    return sum(tags) % ek


def verify(key: MACKey, dataset_id: str, labels, c_star: int, sigma_star: int) -> bool:
    expected = key.k * (c_star % key.modulus)  # k · c*
    expected += sum(_mask(key, dataset_id, l) for l in labels) # + r semua label
    return expected % key.modulus == sigma_star % key.modulus