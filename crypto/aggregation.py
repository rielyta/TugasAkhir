"""
Normalisasi/rata-rata teragregasi untuk N data (menggantikan trik 'paksa
genap' yang cuma berlaku untuk N=2).

Prinsip: nilai yang akan diagregasi di-skala dengan faktor N (jumlah data
yang akan digabung) SEBELUM dienkripsi. Karena setiap suku sudah mengandung
faktor N, jumlahnya otomatis habis dibagi N -- pembagian homomorfik ElGamal
(invers modular) menjadi SELALU presisi tanpa syarat keterbagian apa pun,
untuk N berapa pun (genap, ganjil, prima, dll.).

Pembagian nilai-teragregasi/N (dari SUM ke AVERAGE) dilakukan setelah
dekripsi akhir oleh Peneliti sebagai pembagian real biasa -- bukan lagi di
domain terenkripsi -- karena pada titik itu Peneliti sudah memegang hasil
akhir plaintext, sehingga tidak ada informasi tambahan yang bocor.
"""
from crypto import elgamal


def scale_for_aggregation(quantized_value: int, n_data: int) -> int:
    """Panggil di Klinik/IS sebelum enkripsi FAHE2, untuk setiap dari N nilai."""
    return quantized_value * n_data


def normalize_encrypted_sum(scaled_sum_ciphertext: tuple, n_data: int,
                             elgamal_pub: "elgamal.ElGamalPublicKey") -> tuple:
    """Panggil di Cloud Server (Tahap 5). Membagi keluar faktor N -- selalu presisi."""
    n_encrypted = elgamal.encrypt(n_data, elgamal_pub)
    return elgamal.homomorphic_divide(scaled_sum_ciphertext, n_encrypted, elgamal_pub)


def finalize_average(exact_sum: int, n_data: int, sigma: float, noise_bits: int = 4) -> float:
    """
    Panggil di Peneliti SETELAH dekripsi akhir. Membagi keluar faktor N,
    faktor 2**noise_bits (dari format kuantisasi), dan sigma sekaligus.
    """
    return exact_sum / (n_data * (1 << noise_bits) * sigma)