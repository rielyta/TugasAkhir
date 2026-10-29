import statistics
from fractions import Fraction

from crypto import quantization as qz


def test_sigma_100_exact_for_two_decimals():
    """Data paling banyak 2 desimal: sigma = 100 menghasilkan bilangan bulat tepat (MSE = 0)."""
    for value in [165.37, 162.6, 70.3, 83.09, 0.5]:
        for _ in range(200):
            x_bar = qz.quantize(value, 100)
            assert x_bar == round(value * 100)
            assert qz.dequantize(x_bar, 100) == value


def test_only_floor_or_ceil():
    hasil = {qz.stochastic_round(2.3) for _ in range(500)}
    assert hasil <= {2, 3}


def test_unbiased_on_average():
    """Rata-rata fl(2.3) mendekati 2.3 (tidak bias, Croci et al., 2022)."""
    rata = statistics.mean(qz.stochastic_round(2.3) for _ in range(20_000))
    assert abs(rata - 2.3) < 0.02


def test_dequantize_fraction_from_meea():
    assert qz.dequantize(Fraction(9, 2), 10) == 0.45