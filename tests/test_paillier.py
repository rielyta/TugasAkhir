from crypto import paillier_baseline as paillier


def test_encrypt_decrypt_roundtrip():
    pub, priv = paillier.keygen(n_length=512)  # 512-bit untuk kecepatan testing
    plaintext = 42
    ciphertext = paillier.encrypt(plaintext, pub)
    assert paillier.decrypt(ciphertext, priv) == plaintext


def test_homomorphic_addition():
    pub, priv = paillier.keygen(n_length=512)
    m1, m2 = 15, 27
    c1 = paillier.encrypt(m1, pub)
    c2 = paillier.encrypt(m2, pub)
    c_sum = paillier.homomorphic_add(c1, c2)
    assert paillier.decrypt(c_sum, priv) == m1 + m2