"""
Test korektnas matematis FAHE2 — jalankan ini SEBELUM menyentuh services/,
supaya kalau ada bug, ketahuan di level algoritma dulu, bukan di level jaringan.
"""
import random

from crypto import fahe2

# Parameter contoh hitungan di proposal
TOY = dict(lam=4, mmax=7, alpha=2, p=16411, pos=2)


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
    c_sum = fahe2.homomorphic_add(fahe2.encrypt(m1, key), fahe2.encrypt(m2, key))
    assert fahe2.decrypt(c_sum, key) == m1 + m2


def test_sum_2520_values():
    """Penjumlahan sebanyak data eICU-CRD Demo tetap tepat (ruang alpha menampung carry)."""
    key = fahe2.keygen()
    values = [random.randint(0, 60_000) for _ in range(2520)]
    c_add = fahe2.homomorphic_sum(fahe2.encrypt(v, key) for v in values)
    assert fahe2.decrypt(c_add, key) == sum(values)


def test_contoh_soal_2():
    """Soal 2: nilai 4, 3, 0 dengan (q, noise1, noise2) = (6,2,1), (2,1,2), (4,3,1)."""
    key = fahe2.keygen(**TOY)
    c = [fahe2.encrypt(4, key, q=6, noise1=2, noise2=1),
         fahe2.encrypt(3, key, q=2, noise1=1, noise2=2),
         fahe2.encrypt(0, key, q=4, noise1=3, noise2=1)]
    assert c == [100580, 36967, 67695]
    c_add = fahe2.homomorphic_sum(c)
    assert c_add == 205242
    assert fahe2.decrypt(c_add, key) == 7