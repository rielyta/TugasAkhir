"""Skema pembanding Paillier-ElGamal pada arsitektur yang sama."""
import pytest

from benchmark import dataset
from entities.baseline import PaillierCloud, PaillierPengirim, PaillierTRC
from entities.penerima import Penerima


def test_paillier_elgamal_rata_rata_sama_dengan_data_asli():
    records = dataset.load_patients(limit=60)
    penerima = Penerima()
    trc = PaillierTRC(n_length=1024)                 # kunci kecil supaya test cepat
    trc.receive_elgamal_public_key(penerima.public_key)
    pengirim = PaillierPengirim(trc.paillier_public_key)
    cloud = PaillierCloud(trc.paillier_public_key, penerima.public_key)

    cloud.store(pengirim.prepare_batch(records, "admissionweight", 100, "uji"))
    agg = cloud.additive_aggregation("uji", "admissionweight")
    result = cloud.multiplicative_aggregation(trc.translate(agg))
    _, rata = penerima.decrypt_average(result)
    assert rata == pytest.approx(dataset.plaintext_average(records, "admissionweight"), abs=1e-9)


def test_dataset_eicu():
    records = dataset.load_patients()
    info = dataset.describe(records)
    assert info["jumlah_baris"] == 2520
    assert info["pasien_unik"] == 1841
    assert info["admissionheight_kosong"] == 69
    assert info["admissionweight_kosong"] == 198