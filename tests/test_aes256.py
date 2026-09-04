import os
from crypto import aes256


def test_encrypt_decrypt_roundtrip():
    key = os.urandom(32)  # 256-bit
    plaintext = b"Nama Pasien: Contoh Data"
    ciphertext = aes256.encrypt(plaintext, key)
    assert aes256.decrypt(ciphertext, key) == plaintext
