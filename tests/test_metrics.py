import secrets
from crypto import fahe2
from benchmark import metrics


def test_throughput():
    assert metrics.throughput_ops_per_sec(1000, 2.0) == 500.0
    assert metrics.throughput_ops_per_sec(100, 0) == 0.0


def test_ciphertext_expansion_ratio():
    assert metrics.ciphertext_expansion_ratio(8, 40) == 5.0


def test_shannon_entropy_extremes():
    random_data = secrets.token_bytes(10000)
    constant_data = bytes([42] * 10000)
    assert metrics.shannon_entropy(random_data) > 7.9   # data acak ~mendekati 8 bit
    assert metrics.shannon_entropy(constant_data) == 0.0  # data konstan = 0 bit


def test_shannon_entropy_on_real_ciphertext():
    """Ciphertext FAHE2 sungguhan seharusnya berentropi tinggi (mendekati 8)."""
    key = fahe2.keygen()
    c = fahe2.encrypt(12345, key)
    c_bytes = c.to_bytes((c.bit_length() + 7) // 8, byteorder="big")
    assert metrics.shannon_entropy(c_bytes) > 7.5


def test_mean_squared_error():
    originals = [120.5, 98.6, 36.7]
    assert metrics.mean_squared_error(originals, originals) == 0.0
    assert metrics.mean_squared_error(originals, [120.6, 98.5, 36.7]) > 0.0