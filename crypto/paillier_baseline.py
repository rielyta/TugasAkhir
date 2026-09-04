"""
Paillier — skema BASELINE untuk pembanding performa (pakai library phe,
bukan implementasi manual, karena bukan kontribusi ilmiah utama).
"""
from phe import paillier


def keygen(n_length: int = 3072):
    """Kembalikan (public_key, private_key). n_length setara ~128-bit security."""
    return paillier.generate_paillier_keypair(n_length=n_length)


def encrypt(m: int, public_key):
    return public_key.encrypt(m)


def decrypt(c, private_key) -> int:
    return private_key.decrypt(c)


def homomorphic_add(c1, c2):
    return c1 + c2  # library phe sudah overload operator + untuk penjumlahan homomorfik