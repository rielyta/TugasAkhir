"""
Skema PEMBANDING Paillier-ElGamal pada arsitektur yang sama.
Sesuai batasan masalah nomor 5: Paillier menggantikan FAHE2, alur lainnya sama
(penanda 0/1, translasi di TRC, pembagian ElGamal di cloud, MEEA di Penerima).

Catatan: homomorphic MAC tidak diterapkan di sini, karena penjumlahan Paillier
dilakukan dengan MENGALIKAN ciphertext (mod n^2) sehingga tag linier untuk
FAHE2 tidak berlaku. Pada skema usulan, waktu tag_mac, eval_mac, dan
verifikasi_mac dicatat terpisah, sehingga perbandingan dapat dilakukan dengan
maupun tanpa biaya MAC. (Keputusan ini perlu dikonfirmasi ke pembimbing.)

Perbedaan kunci: Paillier asimetris, sehingga Pengirim cukup menerima kunci
publik Paillier dari TRC; kunci privatnya tetap di TRC.
"""
from functools import reduce

from crypto import elgamal
from entities.messages import (Aggregate, DivisionResult, EncryptedBatch,
                               EncryptedRecord, Translated)
from entities.pengirim import RECORD_ID_COLUMN, Pengirim, encode_clinical
from entities.timing import stage
from entities.trc import check_and_reencrypt
from phe import paillier

PAILLIER_BITS = 3072


class PaillierTRC:
    def __init__(self, n_length: int = PAILLIER_BITS, timings: dict | None = None):
        with stage(timings, "keygen_trc"):
            self._pub, self._priv = paillier.generate_paillier_keypair(n_length=n_length)
        self._elgamal_pub = None

    def receive_elgamal_public_key(self, pub: elgamal.ElGamalPublicKey) -> None:
        self._elgamal_pub = pub

    @property
    def paillier_public_key(self):
        return self._pub

    def translate(self, agg: Aggregate, timings: dict | None = None):
        with stage(timings, "dekripsi_menengah"):
            S = self._priv.raw_decrypt(agg.c_add)
            n = self._priv.raw_decrypt(agg.c_jml)
        return check_and_reencrypt(S, n, agg, self._elgamal_pub, timings)


class PaillierPengirim(Pengirim):
    def __init__(self, paillier_pub, aes_key: bytes | None = None):
        super().__init__(fahe2_key=None, mac_key=None, aes_key=aes_key)
        self._paillier_pub = paillier_pub

    def prepare_batch(self, records, column, sigma, dataset_id, timings=None) -> EncryptedBatch:
        ids = [str(r[RECORD_ID_COLUMN]) for r in records]
        with stage(timings, "enkripsi_aes"):
            identity_cts = [self.encrypt_identity(r) for r in records]
        with stage(timings, "kuantisasi"):
            xs, ds = encode_clinical(records, column, sigma)
        with stage(timings, "enkripsi_aditif"):
            value_cts = [self._paillier_pub.raw_encrypt(x) for x in xs]
            flag_cts = [self._paillier_pub.raw_encrypt(d) for d in ds]

        batch = EncryptedBatch(dataset_id=dataset_id, column=column, sigma=str(sigma))
        batch.records = [EncryptedRecord(i, idc, vc, 0, fc, 0)
                         for i, idc, vc, fc in zip(ids, identity_cts, value_cts, flag_cts)]
        return batch


class PaillierCloud:
    def __init__(self, paillier_pub, elgamal_pub: elgamal.ElGamalPublicKey):
        self._nsq = paillier_pub.nsquare
        self._elgamal_pub = elgamal_pub
        self._batches = {}

    def store(self, batch: EncryptedBatch) -> None:
        self._batches[(batch.dataset_id, batch.column)] = batch

    def additive_aggregation(self, dataset_id, column, timings=None) -> Aggregate:
        batch = self._batches[(dataset_id, column)]
        mul = lambda a, b: (a * b) % self._nsq
        with stage(timings, "agregasi_aditif"):
            c_add = reduce(mul, (r.value_ct for r in batch.records))
            c_jml = reduce(mul, (r.flag_ct for r in batch.records))
        return Aggregate(dataset_id, column, batch.sigma, c_add, 0, c_jml, 0,
                         [r.record_id for r in batch.records])

    def multiplicative_aggregation(self, t: Translated, timings=None) -> DivisionResult:
        """Sama persis dengan skema usulan (langkah 9)."""
        with stage(timings, "pembagian"):
            div = elgamal.homomorphic_divide(t.c_sum, t.c_count, self._elgamal_pub)
        return DivisionResult(column=t.column, sigma=t.sigma, div=div)