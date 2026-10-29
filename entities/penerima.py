"""
PENERIMA — langkah 1 dan 10 pada alur sistem.

1.  Membangkitkan pasangan kunci ElGamal, menyerahkan hanya kunci publik ke TRC.
10. Mendekripsi (DIV_a, DIV_b), memulihkan hasil bagi dengan rational
    reconstruction (MEEA), lalu dekuantisasi (dibagi sigma).
"""
from fractions import Fraction

from crypto import elgamal, meea, quantization
from entities.messages import DivisionResult
from entities.timing import stage


class Penerima:
    def __init__(self, timings: dict | None = None, **elgamal_params):
        # elgamal_params hanya diisi untuk contoh hitungan kecil (p, q, g, x)
        with stage(timings, "keygen_penerima"):
            self._pub, self._priv = elgamal.keygen(**elgamal_params)

    @property
    def public_key(self) -> elgamal.ElGamalPublicKey:
        """Satu-satunya yang diserahkan ke TRC."""
        return self._pub

    def decrypt_average(self, result: DivisionResult,
                        timings: dict | None = None) -> tuple[Fraction, float]:
        """Mengembalikan (S/n dalam bentuk pecahan hasil MEEA, rata-rata desimal)."""
        with stage(timings, "dekripsi_akhir"):
            u = elgamal.decrypt(result.div, self._priv, self._pub)
        with stage(timings, "rekonstruksi_dekuantisasi"):
            fraction = meea.reconstruct_average(u, self._pub.p)
            average = quantization.dequantize(fraction, result.sigma)
        return fraction, average