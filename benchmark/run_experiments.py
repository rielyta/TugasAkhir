"""
Orkestrasi eksperimen: bandingkan skema usulan (FAHE2 aditif + TRC translasi +
ElGamal multiplikatif) dengan skema baseline (Paillier aditif + ElGamal
multiplikatif terpisah). Kunci dibangkitkan SEKALI di awal. Mengukur seluruh
6 metrik evaluasi: processing time, throughput, ciphertext expansion, MSE,
Shannon entropy, dan resource usage (RAM/CPU).
"""
import random
import statistics
import time

from crypto import fahe2, elgamal, quantization, trc
from phe import paillier as phe_paillier
from benchmark import metrics

REPETITIONS = 100
SIGMA = 100.0


def timed(fn, *args):
    t0 = time.perf_counter_ns()
    result = fn(*args)
    t1 = time.perf_counter_ns()
    return result, metrics.processing_time_ms(t0, t1)


def run_baseline_scenario(paillier_pub, paillier_priv, elgamal_pub, elgamal_priv, value_a, value_b):
    timings = {}
    (c1, t) = timed(paillier_pub.encrypt, value_a); timings["enc_aditif"] = t
    (c2, t) = timed(paillier_pub.encrypt, value_b); timings["enc_aditif"] += t
    (c_sum, t) = timed(lambda a, b: a + b, c1, c2); timings["agregasi_aditif"] = t
    (sum_result, t) = timed(paillier_priv.decrypt, c_sum); timings["dec_aditif"] = t

    (ce1, t) = timed(elgamal.encrypt, value_a, elgamal_pub); timings["enc_multiplikatif"] = t
    (ce2, t) = timed(elgamal.encrypt, value_b, elgamal_pub); timings["enc_multiplikatif"] += t
    (c_div, t) = timed(elgamal.homomorphic_divide, ce1, ce2, elgamal_pub); timings["agregasi_multiplikatif"] = t
    (div_result, t) = timed(elgamal.decrypt, c_div, elgamal_priv, elgamal_pub); timings["dec_multiplikatif"] = t
    timings["trc_translasi"] = 0.0

    c_sum_int = c_sum.ciphertext()
    ciphertext_bytes_raw = c_sum_int.to_bytes((c_sum_int.bit_length() + 7) // 8, "big")
    entropy = metrics.shannon_entropy(ciphertext_bytes_raw)

    return timings, sum_result, len(ciphertext_bytes_raw), entropy


def run_proposed_scenario(fahe2_key, elgamal_pub, elgamal_priv, value_a, value_b):
    timings = {}
    (c1, t) = timed(fahe2.encrypt, value_a, fahe2_key); timings["enc_aditif"] = t
    (c2, t) = timed(fahe2.encrypt, value_b, fahe2_key); timings["enc_aditif"] += t
    (c_sum, t) = timed(fahe2.homomorphic_add, c1, c2); timings["agregasi_aditif"] = t

    (c_sum_elgamal, t) = timed(trc.translate, c_sum, fahe2_key, elgamal_pub)
    timings["trc_translasi"] = t

    (count_enc, t) = timed(elgamal.encrypt, 2, elgamal_pub)
    (c_avg, t2) = timed(elgamal.homomorphic_divide, c_sum_elgamal, count_enc, elgamal_pub)
    timings["agregasi_multiplikatif"] = t + t2

    (avg_result, t) = timed(elgamal.decrypt, c_avg, elgamal_priv, elgamal_pub)
    timings["dec_multiplikatif"] = t
    timings["dec_aditif"] = 0.0
    timings["enc_multiplikatif"] = 0.0

    ciphertext_bytes_raw = c_sum.to_bytes((c_sum.bit_length() + 7) // 8, "big")
    entropy = metrics.shannon_entropy(ciphertext_bytes_raw)

    return timings, avg_result, len(ciphertext_bytes_raw), entropy


def summarize(all_timings, plaintext_bytes, ciphertext_bytes_list, mse_values, entropy_values, resource_info):
    stages = all_timings[0].keys()
    summary = {}
    for stage in stages:
        values = [t[stage] for t in all_timings]
        summary[stage] = {
            "mean_ms": statistics.mean(values),
            "stdev_ms": statistics.stdev(values) if len(values) > 1 else 0.0,
        }
    total_times = [sum(t.values()) for t in all_timings]
    summary["_total_processing_time"] = {
        "mean_ms": statistics.mean(total_times),
        "stdev_ms": statistics.stdev(total_times) if len(total_times) > 1 else 0.0,
    }
    summary["_throughput_ops_per_sec"] = metrics.throughput_ops_per_sec(len(all_timings), sum(total_times) / 1000)
    summary["_ciphertext_expansion_ratio"] = metrics.ciphertext_expansion_ratio(
        plaintext_bytes, statistics.mean(ciphertext_bytes_list)
    )
    summary["_mse"] = statistics.mean(mse_values)
    summary["_entropy_mean"] = statistics.mean(entropy_values)
    summary["_entropy_min"] = min(entropy_values)
    summary["_resource"] = resource_info
    return summary


def main():
    print(f"Membangkitkan kunci (sekali saja, sebelum {REPETITIONS} repetisi)...")
    paillier_pub, paillier_priv = phe_paillier.generate_paillier_keypair(n_length=3072)
    fahe2_key = fahe2.keygen()
    elgamal_pub, elgamal_priv = elgamal.keygen(bits=3072)
    print("Selesai.\n")

    proc, mem_before = metrics.start_resource_monitor()
    baseline_timings, baseline_ciphertexts, baseline_mse, baseline_entropy = [], [], [], []
    for i in range(REPETITIONS):
        raw_a = random.uniform(80, 180)
        raw_b = random.uniform(80, 180)
        value_a = quantization.quantize(raw_a, SIGMA)
        value_b = quantization.quantize(raw_b, SIGMA)
        expected_sum = quantization.dequantize(value_a, SIGMA) + quantization.dequantize(value_b, SIGMA)

        t, result, csize, ent = run_baseline_scenario(paillier_pub, paillier_priv, elgamal_pub, elgamal_priv, value_a, value_b)
        baseline_timings.append(t); baseline_ciphertexts.append(csize); baseline_entropy.append(ent)
        decoded_sum = quantization.dequantize(result, SIGMA)
        baseline_mse.append((decoded_sum - expected_sum) ** 2)

        if (i + 1) % 20 == 0:
            print(f"  [baseline] {i+1}/{REPETITIONS} repetisi selesai...")
    baseline_resource = metrics.stop_resource_monitor(proc, mem_before)

    proc, mem_before = metrics.start_resource_monitor()
    proposed_timings, proposed_ciphertexts, proposed_mse, proposed_entropy = [], [], [], []
    for i in range(REPETITIONS):
        raw_a = random.uniform(80, 180)
        raw_b = random.uniform(80, 180)
        value_a = quantization.quantize(raw_a, SIGMA)
        value_b = quantization.quantize(raw_b, SIGMA)
        expected_avg = (quantization.dequantize(value_a, SIGMA) + quantization.dequantize(value_b, SIGMA)) / 2

        t, result, csize, ent = run_proposed_scenario(fahe2_key, elgamal_pub, elgamal_priv, value_a, value_b)
        proposed_timings.append(t); proposed_ciphertexts.append(csize); proposed_entropy.append(ent)
        decoded_avg = quantization.dequantize(result, SIGMA)
        proposed_mse.append((decoded_avg - expected_avg) ** 2)

        if (i + 1) % 20 == 0:
            print(f"  [usulan] {i+1}/{REPETITIONS} repetisi selesai...")
    proposed_resource = metrics.stop_resource_monitor(proc, mem_before)

    plaintext_bytes = 8
    baseline_summary = summarize(baseline_timings, plaintext_bytes, baseline_ciphertexts, baseline_mse, baseline_entropy, baseline_resource)
    proposed_summary = summarize(proposed_timings, plaintext_bytes, proposed_ciphertexts, proposed_mse, proposed_entropy, proposed_resource)

    print(f"\n{'='*70}\nHASIL RINGKASAN ({REPETITIONS}x repetisi)\n{'='*70}")
    print(f"\n{'Tahap':<28}{'Baseline (Paillier) ms':<26}{'Usulan (FAHE2+TRC) ms':<20}")
    for stage in baseline_summary:
        if stage.startswith("_"):
            continue
        b, p = baseline_summary[stage], proposed_summary[stage]
        print(f"{stage:<28}{b['mean_ms']:>10.4f} ± {b['stdev_ms']:<10.4f}{p['mean_ms']:>10.4f} ± {p['stdev_ms']:<8.4f}")

    speedup = baseline_summary['_total_processing_time']['mean_ms'] / proposed_summary['_total_processing_time']['mean_ms']
    print(f"\nTotal waktu proses: baseline {baseline_summary['_total_processing_time']['mean_ms']:.4f} ms, "
          f"usulan {proposed_summary['_total_processing_time']['mean_ms']:.4f} ms ({speedup:.2f}x)")
    print(f"Biaya TRC: {proposed_summary['trc_translasi']['mean_ms']:.4f} ms "
          f"({proposed_summary['trc_translasi']['mean_ms']/proposed_summary['_total_processing_time']['mean_ms']*100:.1f}% dari total usulan)")
    print(f"Throughput: baseline {baseline_summary['_throughput_ops_per_sec']:.2f} ops/s, "
          f"usulan {proposed_summary['_throughput_ops_per_sec']:.2f} ops/s")
    print(f"Ciphertext expansion: baseline {baseline_summary['_ciphertext_expansion_ratio']:.2f}x, "
          f"usulan {proposed_summary['_ciphertext_expansion_ratio']:.2f}x")
    print(f"MSE: baseline {baseline_summary['_mse']:.6f}, usulan {proposed_summary['_mse']:.6f}")
    print(f"Shannon entropy (rata-rata): baseline {baseline_summary['_entropy_mean']:.4f}/8, "
          f"usulan {proposed_summary['_entropy_mean']:.4f}/8")
    print(f"Shannon entropy (minimum): baseline {baseline_summary['_entropy_min']:.4f}/8, "
          f"usulan {proposed_summary['_entropy_min']:.4f}/8")
    print(f"CPU usage: baseline {baseline_summary['_resource']['cpu_percent']:.2f}%, "
          f"usulan {proposed_summary['_resource']['cpu_percent']:.2f}%")
    print(f"RAM delta: baseline {baseline_summary['_resource']['ram_delta_mb']:.2f} MB, "
          f"usulan {proposed_summary['_resource']['ram_delta_mb']:.2f} MB")


if __name__ == "__main__":
    main()