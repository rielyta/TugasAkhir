"""Paillier manual (crypto/paillier.py), termasuk contoh perhitungan subbab 2.4.5."""
from crypto import paillier


def test_contoh_bab_2():
    """p = 11, q = 13, g = 144, m1 = 40 (r = 17), m2 = 25 (r = 29)."""
    pub, priv = paillier.keygen(p=11, q=13, g=144)
    assert (pub.n, pub.nsquare) == (143, 20449)
    assert (priv.lam, priv.mu) == (60, 31)
    c1 = paillier.encrypt(40, pub, r=17)
    c2 = paillier.encrypt(25, pub, r=29)
    assert (c1, c2) == (10072, 5326)
    assert paillier.decrypt(c1, priv) == 40
    assert paillier.decrypt(c2, priv) == 25
    c_add = paillier.homomorphic_add(c1, c2, pub)
    assert c_add == 5745
    assert paillier.decrypt(c_add, priv) == 65


def test_encrypt_decrypt_roundtrip():
    pub, priv = paillier.keygen(n_length=512)      # 512 bit supaya tes cepat
    assert pub.n.bit_length() == 512
    for m in (0, 1, 42, 16537):
        assert paillier.decrypt(paillier.encrypt(m, pub), priv) == m


def test_probabilistik():
    """Pesan yang sama menghasilkan ciphertext berbeda karena r acak."""
    pub, _ = paillier.keygen(n_length=512)
    assert paillier.encrypt(7, pub) != paillier.encrypt(7, pub)


def test_homomorphic_sum():
    pub, priv = paillier.keygen(n_length=512)
    values = [16537, 0, 17020, 15800]
    c = paillier.homomorphic_sum((paillier.encrypt(v, pub) for v in values), pub)
    assert paillier.decrypt(c, priv) == sum(values)