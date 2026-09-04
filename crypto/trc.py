"""
Trusted Research Center (TRC) -- mediator translasi domain kunci (Tahap 4).
Mendekripsi ciphertext hasil agregasi FAHE2, lalu mengenkripsi ulang dengan
ElGamal -- menyelesaikan masalah key mismatch.

PENTING: TRC hanya boleh menerima ciphertext hasil AGREGASI, bukan data
individual tiap pasien -- pemisahan akses ini tanggung jawab lapisan
service (services/trc/app.py), bukan modul ini.
"""
from crypto import fahe2, elgamal


def translate(fahe2_ciphertext: int, fahe2_key: "fahe2.FAHE2Key", elgamal_pub: "elgamal.ElGamalPublicKey") -> tuple[int, int]:
    plaintext_sum = fahe2.decrypt(fahe2_ciphertext, fahe2_key)
    return elgamal.encrypt(plaintext_sum, elgamal_pub)