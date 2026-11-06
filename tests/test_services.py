"""Pesan antarlayanan tidak boleh berubah setelah diubah ke JSON dan dibaca kembali."""
import json

from crypto import elgamal, fahe2, mac
from entities.messages import Aggregate, DivisionResult, EncryptedBatch, EncryptedRecord, Translated
from services import common as cm


def roundtrip(d):
    return json.loads(json.dumps(d))


def test_bilangan_besar():
    for n in [0, 1, 255, 256, 2 ** 3072 - 1, 2 ** 31359 + 12345]:
        assert cm.s2i(cm.i2s(n)) == n


def test_kunci():
    fk = fahe2.keygen()
    mk = mac.keygen()
    pub, _ = elgamal.keygen()
    assert cm.fahe2_key_from_dict(roundtrip(cm.fahe2_key_to_dict(fk))) == fk
    mk2 = cm.mac_key_from_dict(roundtrip(cm.mac_key_to_dict(mk)))
    assert (mk2.k, mk2.modulus, mk2.prf_key) == (mk.k, mk.modulus, mk.prf_key)
    assert cm.elgamal_pub_from_dict(roundtrip(cm.elgamal_pub_to_dict(pub))) == pub


def test_pesan():
    b = EncryptedBatch("ds", "admissionheight", "100",
                       [EncryptedRecord("1", b"\x00abc", 2 ** 31000 + 7, 99, 2 ** 31000 + 1, 5)])
    b2 = cm.batch_from_dict(roundtrip(cm.batch_to_dict(b)))
    assert b2 == b
    a = Aggregate("ds", "admissionheight", "100", 2 ** 31359, 3, 2 ** 31000, 4, ["1", "2"])
    assert cm.aggregate_from_dict(roundtrip(cm.aggregate_to_dict(a))) == a
    t = Translated("admissionheight", "100", (2 ** 3000, 5), (7, 2 ** 3071))
    assert cm.translated_from_dict(roundtrip(cm.translated_to_dict(t))) == t
    r = DivisionResult("admissionheight", "100", (11, 2 ** 3071 + 3))
    assert cm.division_from_dict(roundtrip(cm.division_to_dict(r))) == r