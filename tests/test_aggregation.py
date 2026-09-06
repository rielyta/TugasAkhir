import random
from crypto import fahe2, elgamal, trc, aggregation, quantization


def test_average_various_n():
    """Rata-rata harus presisi untuk N genap, ganjil, maupun prima."""
    fahe2_key = fahe2.keygen()
    elgamal_pub, elgamal_priv = elgamal.keygen(bits=512)
    sigma = 100.0

    for n_data in [2, 3, 5, 7, 17]:
        raw_values = [random.uniform(80, 180) for _ in range(n_data)]
        quantized = [quantization.quantize(v, sigma) for v in raw_values]
        scaled = [aggregation.scale_for_aggregation(q, n_data) for q in quantized]

        c_sum = fahe2.encrypt(scaled[0], fahe2_key)
        for s in scaled[1:]:
            c_sum = fahe2.homomorphic_add(c_sum, fahe2.encrypt(s, fahe2_key))

        c_sum_elgamal = trc.translate(c_sum, fahe2_key, elgamal_pub)
        c_normalized = aggregation.normalize_encrypted_sum(c_sum_elgamal, n_data, elgamal_pub)

        exact_sum = elgamal.decrypt(c_normalized, elgamal_priv, elgamal_pub)
        assert exact_sum == sum(quantized)

        avg_real = aggregation.finalize_average(exact_sum, n_data, sigma)
        expected = sum(raw_values) / n_data
        assert abs(avg_real - expected) < 0.01