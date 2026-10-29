"""
TRC (Trusted Research Center) — langkah 2, 7, dan 8 pada alur sistem.

2. Membangkitkan Kfahe dan kunci homomorphic MAC, lalu membagikannya ke Pengirim.
7. Memverifikasi tag kedua agregat. Jika salah satu gagal, proses dihentikan.
   Jika berhasil, mendekripsi kedua agregat (dekripsi menengah).
8. Mengenkripsi ulang total nilai S dan jumlah data n dengan kunci publik
   ElGamal milik Penerima, lalu mengirimkannya ke Cloud Server.

TRC hanya menerima hasil agregasi, bukan data per pasien.
"""
from crypto import elgamal, fahe2, mac
from entities.messages import Aggregate, Translated, flag_label, value_label
from entities.timing import stage


class VerificationError(Exception):
    """Tag tidak cocok: cloud salah hitung atau curang."""


class EmptyDataError(Exception):
    """Jumlah data n = 0 atau total S = 0: rata-rata tidak dapat dihitung."""


def check_and_reencrypt(S: int, n: int, agg: Aggregate, elgamal_pub, timings) -> Translated:
    """Bagian langkah 7 dan 8 yang sama untuk skema usulan dan pembanding."""
    if n == 0 or S == 0:
        raise EmptyDataError(f"Tidak dapat menghitung rata-rata (S={S}, n={n})")
    with stage(timings, "enkripsi_ulang"):
        c_sum = elgamal.encrypt(S, elgamal_pub)
        c_count = elgamal.encrypt(n, elgamal_pub)
    return Translated(column=agg.column, sigma=agg.sigma, c_sum=c_sum, c_count=c_count)


class TRC:
    def __init__(self, fahe2_key: fahe2.FAHE2Key | None = None, mac_key: mac.MACKey | None = None,
                 timings: dict | None = None):
        # fahe2_key dan mac_key hanya diisi untuk contoh hitungan kecil
        with stage(timings, "keygen_trc"):
            self._fahe2_key = fahe2_key or fahe2.keygen()
            self._mac_key = mac_key or mac.keygen(mac.setup())
        self._elgamal_pub: elgamal.ElGamalPublicKey | None = None

    # langkah 1 (sisi TRC): menerima kunci publik dari Penerima
    def receive_elgamal_public_key(self, pub: elgamal.ElGamalPublicKey) -> None:
        self._elgamal_pub = pub

    # langkah 2: kunci untuk Pengirim (dikirim lewat saluran aman di lingkungan lokal)
    def keys_for_pengirim(self) -> tuple[fahe2.FAHE2Key, mac.MACKey]:
        return self._fahe2_key, self._mac_key

    @property
    def mac_eval_key(self) -> int:
        """ek untuk Cloud Server: hanya modulus P, bukan kunci rahasia."""
        return self._mac_key.modulus

    # langkah 7 dan 8
    def verify_and_translate(self, agg: Aggregate, expected_record_ids: list[str],
                             timings: dict | None = None) -> Translated:
        """
        'expected_record_ids' adalah daftar data yang SEHARUSNYA dijumlahkan
        (program P = (f+, l_1, ..., l_n)), bukan daftar yang diklaim cloud.
        """
        if self._elgamal_pub is None:
            raise RuntimeError("Kunci publik ElGamal dari Penerima belum diterima")

        with stage(timings, "verifikasi_mac"):
            value_labels = [value_label(agg.column, r) for r in expected_record_ids]
            flag_labels = [flag_label(agg.column, r) for r in expected_record_ids]
            ok_value = mac.verify(self._mac_key, agg.dataset_id, value_labels, agg.c_add, agg.tag_add)
            ok_flag = mac.verify(self._mac_key, agg.dataset_id, flag_labels, agg.c_jml, agg.tag_jml)
        if not (ok_value and ok_flag):
            raise VerificationError("Verifikasi tag gagal, proses dihentikan")

        with stage(timings, "dekripsi_menengah"):
            S = fahe2.decrypt(agg.c_add, self._fahe2_key)
            n = fahe2.decrypt(agg.c_jml, self._fahe2_key)
        return check_and_reencrypt(S, n, agg, self._elgamal_pub, timings)