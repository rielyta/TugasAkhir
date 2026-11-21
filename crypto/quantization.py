import math
import secrets
from decimal import Decimal
from fractions import Fraction

_rng = secrets.SystemRandom()


def _to_decimal(value) -> Decimal:
    return value if isinstance(value, Decimal) else Decimal(str(value))


def stochastic_round(x) -> int:
    x = _to_decimal(x)
    lower = math.floor(x)
    q = x - lower                      
    if q == 0:
        return int(lower)              
    return int(lower) + 1 if Decimal(_rng.random()) < q else int(lower)


def quantize(value, sigma) -> int:
    return stochastic_round(_to_decimal(value) * _to_decimal(sigma))


def dequantize(value, sigma) -> float:
    return float(Fraction(value) / Fraction(str(sigma)))