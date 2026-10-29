import random
from fractions import Fraction

from sympy import isprime

from crypto import elgamal, meea

TOY = dict(p=167, q=83, g=4, x=37)


def test_toy_public_key():
    pub, _ = elgamal.keygen(**TOY)
    assert pub.h == 76


def test_soal_2_langkah_demi_langkah():
    """Angka cek Soal 2: C1=(22,130), C2=(62,132), DIV=(65,44), u=87, MEEA 7/2."""
    pub, priv = elgamal.keygen(**TOY)
    c1 = elgamal.encrypt(7, pub, r=5)
    c2 = elgamal.encrypt(2, pub, r=12)
    assert c1 == (22, 130)
    assert c2 == (62, 132)
    div = elgamal.homomorphic_divide(c1, c2, pub)
    assert div == (65, 44)
    u = elgamal.decrypt(div, priv, pub)
    assert u == 87
    assert meea.reconstruct_average(u, pub.p) == Fraction(7, 2)


def test_soal_1_hasil_akhir():
    pub, priv = elgamal.keygen(**TOY)
    div = elgamal.homomorphic_divide(elgamal.encrypt(9, pub, r=10),
                                     elgamal.encrypt(2, pub, r=7), pub)
    u = elgamal.decrypt(div, priv, pub)
    assert u == 88
    assert meea.reconstruct_average(u, pub.p) == Fraction(9, 2)


def test_encode_maps_into_group():
    pub, _ = elgamal.keygen(**TOY)
    for m in range(1, pub.q + 1):
        assert elgamal.is_member(elgamal.encode(m, pub), pub)


def test_rfc3526_is_safe_prime():
    p, q, g = elgamal.default_params()
    assert p.bit_length() == 3072
    assert isprime(p) and isprime(q)
    assert pow(g, q, p) == 1                # g berorde q


def test_division_real_params():
    """Parameter riil 3072 bit, termasuk kasus S atau n yang dipetakan ke p - m."""
    pub, priv = elgamal.keygen()
    for _ in range(10):
        S = random.randint(1, 2520 * 60_000)
        n = random.randint(1, 2520)
        div = elgamal.homomorphic_divide(elgamal.encrypt(S, pub), elgamal.encrypt(n, pub), pub)
        u = elgamal.decrypt(div, priv, pub)
        assert meea.reconstruct_average(u, pub.p) == Fraction(S, n)