"""
Test korektnas matematis FAHE2 — jalankan ini SEBELUM menyentuh services/,
supaya kalau ada bug, ketahuan di level algoritma dulu, bukan di level jaringan.
"""
from crypto import fahe2


def test_encrypt_decrypt_roundtrip():
    """Nilai yang dienkripsi lalu didekripsi harus kembali persis sama."""
    key = fahe2.keygen()
    plaintext = 42
    ciphertext = fahe2.encrypt(plaintext, key)
    assert fahe2.decrypt(ciphertext, key) == plaintext


def test_homomorphic_addition():
    """c1 + c2 di ciphertext, setelah didekripsi, harus sama dengan m1 + m2 di plaintext."""
    key = fahe2.keygen()
    m1, m2 = 15, 27
    c1 = fahe2.encrypt(m1, key)
    c2 = fahe2.encrypt(m2, key)
    c_sum = fahe2.homomorphic_add(c1, c2)
    assert fahe2.decrypt(c_sum, key) == m1 + m2
