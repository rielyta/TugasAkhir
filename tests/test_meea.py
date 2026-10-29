from fractions import Fraction

import pytest

from crypto import meea


def test_bound_toy():
    assert meea.bound(167) == 9


@pytest.mark.parametrize("u, expected", [(88, Fraction(9, 2)), (87, Fraction(7, 2))])
def test_reconstruct_contoh_sempro(u, expected):
    """Soal 1: u = 88 menjadi 9/2. Soal 2: u = 87 menjadi 7/2 (p = 167)."""
    assert meea.reconstruct(u, 167) == expected


def test_reconstruct_negative_then_abs():
    p = 167
    u = (-7 * pow(2, -1, p)) % p           # -7/2 mod p
    assert meea.reconstruct(u, p) == Fraction(-7, 2)
    assert meea.reconstruct_average(u, p) == Fraction(7, 2)


def test_out_of_bound_fails():
    """50/1 melebihi N = 9, jadi tidak bisa dipulihkan."""
    with pytest.raises(ValueError):
        meea.reconstruct(50, 167)