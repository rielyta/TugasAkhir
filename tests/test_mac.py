import random

from crypto import fahe2, mac

# Contoh hitungan di proposal: sigma = (3*c + r) mod 1000
TOY_MASKS = {"A": 17, "B": 25, "C": 9}


def test_contoh_soal_2():
    key = mac.keygen(1000, k=3, fixed_masks=TOY_MASKS)
    c = {"A": 100580, "B": 36967, "C": 67695}
    tags = {l: mac.auth(key, "soal2", l, c[l]) for l in c}
    assert tags == {"A": 757, "B": 926, "C": 94}
    c_add = sum(c.values())
    tag_add = mac.eval_sum(tags.values(), 1000)
    assert mac.verify(key, "soal2", ["A", "B", "C"], c_add, tag_add)
    # cloud hanya menjumlahkan A dan B
    assert not mac.verify(key, "soal2", ["A", "B", "C"], c["A"] + c["B"], tags["A"] + tags["B"])


def _setup(n=50):
    fkey = fahe2.keygen()
    mkey = mac.keygen()
    labels = [f"h|nilai|{i}" for i in range(n)]
    cts = [fahe2.encrypt(random.randint(0, 20_000), fkey) for _ in labels]
    tags = [mac.auth(mkey, "ds1", l, c) for l, c in zip(labels, cts)]
    return mkey, labels, cts, tags


def test_honest_cloud_passes():
    mkey, labels, cts, tags = _setup()
    assert mac.verify(mkey, "ds1", labels, sum(cts), mac.eval_sum(tags, mkey.modulus))


def test_subset_detected():
    mkey, labels, cts, tags = _setup()
    assert not mac.verify(mkey, "ds1", labels, sum(cts[:25]), mac.eval_sum(tags[:25], mkey.modulus))


def test_modified_result_detected():
    mkey, labels, cts, tags = _setup()
    assert not mac.verify(mkey, "ds1", labels, sum(cts) + 1, mac.eval_sum(tags, mkey.modulus))


def test_other_dataset_id_rejected():
    mkey, labels, cts, tags = _setup()
    assert not mac.verify(mkey, "ds2", labels, sum(cts), mac.eval_sum(tags, mkey.modulus))