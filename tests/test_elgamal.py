from crypto import elgamal


def test_encrypt_decrypt_roundtrip():
    pub, priv = elgamal.keygen()
    plaintext = 7
    ciphertext = elgamal.encrypt(plaintext, pub)
    assert elgamal.decrypt(ciphertext, priv, pub) == plaintext


def test_homomorphic_division():
    """DIV_a, DIV_b hasil pembagian homomorfik harus konsisten setelah didekripsi."""
    pub, priv = elgamal.keygen()
    m1, m2 = 100, 4
    c1 = elgamal.encrypt(m1, pub)
    c2 = elgamal.encrypt(m2, pub)
    c_div = elgamal.homomorphic_divide(c1, c2, pub)
    assert elgamal.decrypt(c_div, priv, pub) == m1 // m2
