#desimal menjadi bilangan bulat
import math
import secrets
from decimal import Decimal
from fractions import Fraction

_rng = secrets.SystemRandom()

def _to_decimal(value) -> Decimal:
    return value if isinstance(value, Decimal) else Decimal(str(value))


def stochastic_round(x) -> int:
    x = _to_decimal(x)
    lower = math.floor(x) #bagian bulat ke bawah
    q = x - lower         #pecahan            
    if q == 0:
        #jika q = 0, berhenti
        return int(lower)    
    #jika angka acak (antara 0 sampai 1) lebih kecil dari q, maka dibulatkan ke atas       
    return int(lower) + 1 if Decimal(_rng.random()) < q else int(lower)


def quantize(value, sigma) -> int:
    #mengubah data dan skala menjadi desimal dan mengalikan lalu dibulatkan
    return stochastic_round(_to_decimal(value) * _to_decimal(sigma))


def dequantize(value, sigma) -> float:
    #mengembalikan nilai dengan membagi dengan nilai skala
    return float(Fraction(value) / Fraction(str(sigma)))