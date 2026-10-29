"""
Kuantisasi probabilistik (stochastic rounding) untuk data klinis numerik.

Rujukan: Croci, et al. (2022).
    fl(x) = ceil(x)  dengan peluang q(x)
          = floor(x) dengan peluang 1 - q(x)
    q(x)  = (x - floor(x)) / (ceil(x) - floor(x))

Pada proposal:
    x_bar = fl(sigma * x)      (kuantisasi, di Pengirim)
    x    ~= x_bar / sigma      (dekuantisasi, di Penerima)

Perkalian sigma * x dihitung dengan Decimal, bukan float, supaya nilai seperti
165.37 * 100 benar-benar menjadi 16537 (float akan menghasilkan
16537.000000000002 dan memicu pembulatan acak yang tidak perlu).
"""
import math
import secrets
from decimal import Decimal
from fractions import Fraction

_rng = secrets.SystemRandom()


def _to_decimal(value) -> Decimal:
    # str() dulu supaya 165.37 tidak berubah menjadi 165.3700000000000045...
    return value if isinstance(value, Decimal) else Decimal(str(value))


def stochastic_round(x) -> int:
    """fl(x): bulatkan ke atas dengan peluang q(x), ke bawah dengan peluang 1 - q(x)."""
    x = _to_decimal(x)
    lower = math.floor(x)
    q = x - lower                      # q(x), karena ceil(x) - floor(x) = 1
    if q == 0:
        return int(lower)              # sudah bilangan bulat, tidak ada yang dibulatkan
    return int(lower) + 1 if Decimal(_rng.random()) < q else int(lower)


def quantize(value, sigma) -> int:
    """x_bar = fl(sigma * x)."""
    return stochastic_round(_to_decimal(value) * _to_decimal(sigma))


def dequantize(value, sigma) -> float:
    """x ~= x_bar / sigma. 'value' boleh berupa int atau Fraction (hasil MEEA)."""
    return float(Fraction(value) / Fraction(str(sigma)))