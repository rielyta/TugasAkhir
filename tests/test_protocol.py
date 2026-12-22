"""
Alur lengkap empat entitas (langkah 1 sampai 10 pada proposal).
"""
import random
from dataclasses import replace

import pytest

from crypto import elgamal, fahe2, mac, meea, quantization
from entities.cloud_server import CloudServer
from entities.penerima import Penerima
from entities.pengirim import Pengirim
from entities.trc import TRC, EmptyDataError, VerificationError


def build(records, column="admissionheight", sigma=100):
    penerima = Penerima()                                   # 1
    trc = TRC()
    trc.receive_elgamal_public_key(penerima.public_key)
    fkey, mkey = trc.keys_for_pengirim()                    # 2
    pengirim = Pengirim(fkey, mkey)
    cloud = CloudServer(trc.mac_eval_key, penerima.public_key)
    batch = pengirim.prepare_batch(records, column, sigma, "uji-1")   # 3, 4, 5
    cloud.store(batch)
    ids = [str(r["patientunitstayid"]) for r in records]
    return penerima, trc, pengirim, cloud, ids


def sample_records(n=40, missing_every=7):
    recs = []
    for i in range(n):
        h = None if i % missing_every == 0 else round(random.uniform(140, 200), 1)
        recs.append({"uniquepid": f"002-{i:05d}", "patientunitstayid": 100000 + i,
                     "gender": random.choice(["Male", "Female"]), "ethnicity": "Caucasian",
                     "admissionheight": h})
    return recs


def test_rata_rata_dengan_data_kosong():
    records = sample_records()
    penerima, trc, _, cloud, ids = build(records)
    agg = cloud.additive_aggregation("uji-1", "admissionheight")      # 6
    translated = trc.verify_and_translate(agg, ids)                    # 7, 8
    result = cloud.multiplicative_aggregation(translated)             # 9
    _, rata = penerima.decrypt_average(result)                        # 10

    terisi = [r["admissionheight"] for r in records if r["admissionheight"] is not None]
    assert rata == pytest.approx(sum(terisi) / len(terisi), abs=1e-9)


def test_identitas_aes_dapat_dibuka_pengirim():
    records = sample_records(3)
    _, _, pengirim, cloud, _ = build(records)
    rec = cloud.stored_batch("uji-1", "admissionheight").records[1]
    assert pengirim.decrypt_identity(rec.identity_ct)["uniquepid"] == records[1]["uniquepid"]


def test_cloud_hanya_menjumlahkan_sebagian():
    records = sample_records()
    _, trc, _, cloud, ids = build(records)
    batch = cloud.stored_batch("uji-1", "admissionheight")
    batch.records = batch.records[: len(batch.records) // 2]          # cloud memanipulasi hasil
    agg = cloud.additive_aggregation("uji-1", "admissionheight")
    with pytest.raises(VerificationError):
        trc.verify_and_translate(agg, ids)


def test_cloud_mengubah_hasil():
    records = sample_records()
    _, trc, _, cloud, ids = build(records)
    agg = cloud.additive_aggregation("uji-1", "admissionheight")
    with pytest.raises(VerificationError):
        trc.verify_and_translate(replace(agg, c_add=agg.c_add + 12345), ids)


def test_semua_data_kosong_dihentikan():
    records = sample_records(5, missing_every=1)
    _, trc, _, cloud, ids = build(records)
    agg = cloud.additive_aggregation("uji-1", "admissionheight")
    with pytest.raises(EmptyDataError):
        trc.verify_and_translate(agg, ids)


def test_contoh_soal_2_lengkap():
    """
    Soal 2 sempro: A = 0,4; B = 0,3; C kosong; sigma = 10. Hasil akhir 0,35.
    Angka cek: Csum = 205242, Fsum = 172340, S = 7, n = 2, u = 87, MEEA 7/2.
    """
    fkey = fahe2.keygen(lam=4, mmax=7, alpha=2, p=16411, pos=2)
    x = [quantization.quantize(v, 10) for v in (0.4, 0.3)] + [0]
    d = [1, 1, 0]
    rnd_x = [(6, 2, 1), (2, 1, 2), (4, 3, 1)]
    rnd_d = [(3, 3, 2), (5, 2, 1), (2, 1, 1)]
    cx = [fahe2.encrypt(m, fkey, q=a, noise1=b, noise2=c) for m, (a, b, c) in zip(x, rnd_x)]
    cd = [fahe2.encrypt(m, fkey, q=a, noise1=b, noise2=c) for m, (a, b, c) in zip(d, rnd_d)]

    mkey = mac.keygen(1000, k=3, fixed_masks={"nA": 17, "nB": 25, "nC": 9,
                                              "fA": 31, "fB": 12, "fC": 40})
    tx = [mac.auth(mkey, "s2", l, c) for l, c in zip(["nA", "nB", "nC"], cx)]
    td = [mac.auth(mkey, "s2", l, c) for l, c in zip(["fA", "fB", "fC"], cd)]

    c_add, c_jml = sum(cx), sum(cd)
    assert (c_add, c_jml) == (205242, 172340)
    assert mac.verify(mkey, "s2", ["nA", "nB", "nC"], c_add, mac.eval_sum(tx, 1000))
    assert mac.verify(mkey, "s2", ["fA", "fB", "fC"], c_jml, mac.eval_sum(td, 1000))

    S, n = fahe2.decrypt(c_add, fkey), fahe2.decrypt(c_jml, fkey)
    assert (S, n) == (7, 2)

    pub, priv = elgamal.keygen(p=167, q=83, g=4, x=37)
    div = elgamal.homomorphic_divide(elgamal.encrypt(S, pub, r=5), elgamal.encrypt(n, pub, r=12), pub)
    u = elgamal.decrypt(div, priv, pub)
    assert u == 87
    frac = meea.reconstruct_average(u, pub.p)
    assert quantization.dequantize(frac, 10) == 0.35