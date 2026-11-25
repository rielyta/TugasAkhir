"""
Skema PEMBANDING Paillier-ElGamal pada arsitektur yang sama.
Sesuai batasan masalah nomor 5: Paillier menggantikan FAHE2, alur lainnya sama
(penanda 0/1, translasi di TRC, pembagian ElGamal di cloud, MEEA di Penerima).

Paillier diimplementasikan manual di crypto/paillier.py dengan aritmetika
bilangan bulat Python yang sama seperti FAHE2, sehingga perbandingan waktu
kedua skema setara (head to head).

Catatan: homomorphic MAC tidak diterapkan di sini, karena penjumlahan Paillier
dilakukan dengan MENGALIKAN ciphertext (mod n^2) sehingga tag linier untuk
FAHE2 tidak berlaku. Pada skema usulan, waktu tag_mac, eval_mac, dan
verifikasi_mac dicatat terpisah, sehingga perbandingan dapat dilakukan dengan
maupun tanpa biaya MAC.

Perbedaan kunci: Paillier asimetris, sehingga Pengirim cukup menerima kunci
publik Paillier dari TRC; kunci privatnya tetap di TRC.
"""
from crypto import elgamal, paillier
from entities.messages import (Aggregate, DivisionResult, EncryptedBatch,
                               EncryptedRecord, Translated)
from entities.pengirim import RECORD_ID_COLUMN, Pengirim, encode_clinical
from entities.timing import stage
from entities.trc import check_and_reencrypt

PAILLIER_BITS = paillier.N_BITS


class PaillierTRC:
    def __init__(self, n_length: int = PAILLIER_BITS, timings: dict | None = None):
        with stage(timings, "keygen_trc"):
            self._pub, self._priv = paillier.keygen(n_length=n_length)
        self._elgamal_pub = None

    def receive_elgamal_public_key(self, pub: elgamal.ElGamalPublicKey) -> None:
        self._elgamal_pub = pub

    @property
    def paillier_public_key(self) -> paillier.PaillierPublicKey:
        return self._pub

    def translate(self, agg: Aggregate, timings: dict | None = None):
        with stage(timings, "dekripsi_menengah"):
            S = paillier.decrypt(agg.c_add, self._priv)
            n = paillier.decrypt(agg.c_jml, self._priv)
        return check_and_reencrypt(S, n, agg, self._elgamal_pub, timings)


class PaillierPengirim(Pengirim):
    def __init__(self, paillier_pub: paillier.PaillierPublicKey, aes_key: bytes | None = None):
        super().__init__(fahe2_key=None, mac_key=None, aes_key=aes_key)
        self._paillier_pub = paillier_pub

    def prepare_batch(self, records, column, sigma, dataset_id, timings=None) -> EncryptedBatch:
        ids = [str(r[RECORD_ID_COLUMN]) for r in records]
        with stage(timings, "enkripsi_aes"):
            identity_cts = [self.encrypt_identity(r) for r in records]
        with stage(timings, "kuantisasi"):
            xs, ds = encode_clinical(records, column, sigma)
        with stage(timings, "enkripsi_aditif"):
            value_cts = [paillier.encrypt(x, self._paillier_pub) for x in xs]
            flag_cts = [paillier.encrypt(d, self._paillier_pub) for d in ds]

        batch = EncryptedBatch(dataset_id=dataset_id, column=column, sigma=str(sigma))
        batch.records = [EncryptedRecord(i, idc, vc, 0, fc, 0)
                         for i, idc, vc, fc in zip(ids, identity_cts, value_cts, flag_cts)]
        return batch


class PaillierCloud:
    def __init__(self, paillier_pub: paillier.PaillierPublicKey, elgamal_pub: elgamal.ElGamalPublicKey):
        self._paillier_pub = paillier_pub
        self._elgamal_pub = elgamal_pub
        self._batches = {}

    def store(self, batch: EncryptedBatch) -> None:
        self._batches[(batch.dataset_id, batch.column)] = batch

    def additive_aggregation(self, dataset_id, column, timings=None) -> Aggregate:
        batch = self._batches[(dataset_id, column)]
        with stage(timings, "agregasi_aditif"):
            c_add = paillier.homomorphic_sum((r.value_ct for r in batch.records), self._paillier_pub)
            c_jml = paillier.homomorphic_sum((r.flag_ct for r in batch.records), self._paillier_pub)
        return Aggregate(dataset_id, column, batch.sigma, c_add, 0, c_jml, 0,
                         [r.record_id for r in batch.records])

    def multiplicative_aggregation(self, t: Translated, timings=None) -> DivisionResult:
        """Sama persis dengan skema usulan (langkah 9)."""
        with stage(timings, "pembagian"):
            div = elgamal.homomorphic_divide(t.c_sum, t.c_count, self._elgamal_pub)
        return DivisionResult(column=t.column, sigma=t.sigma, div=div)