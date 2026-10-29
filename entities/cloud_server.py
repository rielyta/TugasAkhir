"""
CLOUD SERVER (semi-honest, tidak memegang kunci apa pun) — langkah 6 dan 9.

6. Additive Aggregation: c_add = c1 + ... + cn dan c_jml = d1 + ... + dn,
   serta menghitung tag kedua agregat dengan Eval, lalu mengirimkannya ke TRC.
9. Multiplicative Aggregation: DIV_a = a1 * a2^-1 mod p, DIV_b = b1 * b2^-1 mod p,
   lalu mengirimkan (DIV_a, DIV_b) ke Penerima.

Yang dipegang cloud hanya ciphertext, tag, modulus MAC (ek), dan kunci publik
ElGamal (dibutuhkan untuk nilai p saat pembagian).
"""
from crypto import elgamal, fahe2, mac
from entities.messages import Aggregate, DivisionResult, EncryptedBatch, Translated
from entities.timing import stage


class CloudServer:
    def __init__(self, mac_eval_key: int, elgamal_pub: elgamal.ElGamalPublicKey):
        self._ek = mac_eval_key
        self._elgamal_pub = elgamal_pub
        self._batches: dict[tuple[str, str], EncryptedBatch] = {}

    def store(self, batch: EncryptedBatch) -> None:
        self._batches[(batch.dataset_id, batch.column)] = batch

    def stored_batch(self, dataset_id: str, column: str) -> EncryptedBatch:
        return self._batches[(dataset_id, column)]

    # langkah 6
    def additive_aggregation(self, dataset_id: str, column: str,
                             timings: dict | None = None) -> Aggregate:
        batch = self._batches[(dataset_id, column)]
        recs = batch.records
        with stage(timings, "agregasi_aditif"):
            c_add = fahe2.homomorphic_sum(r.value_ct for r in recs)
            c_jml = fahe2.homomorphic_sum(r.flag_ct for r in recs)
        with stage(timings, "eval_mac"):
            tag_add = mac.eval_sum((r.value_tag for r in recs), self._ek)
            tag_jml = mac.eval_sum((r.flag_tag for r in recs), self._ek)
        return Aggregate(dataset_id=dataset_id, column=column, sigma=batch.sigma,
                         c_add=c_add, tag_add=tag_add, c_jml=c_jml, tag_jml=tag_jml,
                         record_ids=[r.record_id for r in recs])

    # langkah 9
    def multiplicative_aggregation(self, t: Translated, timings: dict | None = None) -> DivisionResult:
        with stage(timings, "pembagian"):
            div = elgamal.homomorphic_divide(t.c_sum, t.c_count, self._elgamal_pub)
        return DivisionResult(column=t.column, sigma=t.sigma, div=div)