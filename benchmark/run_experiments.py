"""
Pengujian kinerja: skema usulan FAHE2-ElGamal vs pembanding Paillier-ElGamal
pada arsitektur empat entitas yang sama (Bab 3, Metodologi bagian Pengujian).

- Dataset   : tabel patient eICU-CRD Demo v2.0.1 (2.520 baris), kolom
              admissionheight dan admissionweight, data kosong tetap ikut (penanda 0).
- Ulangan   : setiap skenario dijalankan 100 kali, lalu dirata-ratakan.
- Metrik    : processing time per tahap, throughput, ciphertext expansion,
              resource usage (psutil), Shannon entropy + histogram, dan MSE.
              (Big Theta dianalisis secara teoretis di docs/.)

Semua entitas dijalankan dalam satu proses agar yang diukur adalah waktu
komputasi kriptografi saja, tanpa latensi jaringan.

Contoh:
    python -m benchmark.run_experiments                      # lengkap (lama)
    python -m benchmark.run_experiments --reps 2 --limit 100 # uji coba cepat
    python -m benchmark.run_experiments --scheme usulan

Hasil setiap ulangan langsung disimpan. Jika proses terhenti, jalankan
perintah yang sama lagi, maka pengujian dilanjutkan dari ulangan terakhir.
"""
import argparse
import csv
import json
import statistics
import time
from pathlib import Path

from benchmark import dataset, metrics
from entities.baseline import PaillierCloud, PaillierPengirim, PaillierTRC
from entities.cloud_server import CloudServer
from entities.penerima import Penerima
from entities.pengirim import IDENTITY_COLUMNS, Pengirim
from entities.trc import TRC

RESULTS_DIR = Path(__file__).resolve().parent / "results"
PLAINTEXT_BYTES = 8          # pesan maksimum 64 bit (|mmax| = 64)
KEYGEN_STAGES = ["keygen_penerima", "keygen_trc"]
PROCESS_STAGES = ["enkripsi_aes", "kuantisasi", "enkripsi_aditif", "tag_mac",
                  "agregasi_aditif", "eval_mac", "verifikasi_mac", "dekripsi_menengah",
                  "enkripsi_ulang", "pembagian", "dekripsi_akhir", "rekonstruksi_dekuantisasi"]
MAC_STAGES = ["tag_mac", "eval_mac", "verifikasi_mac"]


def run_one_repetition(scheme: str, records: list[dict], columns: list[str], sigma, rep: int) -> list[dict]:
    """Satu ulangan: bangkitkan kunci, lalu jalankan langkah 1 sampai 10 untuk setiap kolom."""
    key_t: dict = {}
    penerima = Penerima(timings=key_t)                                         # langkah 1
    if scheme == "usulan":
        trc = TRC(timings=key_t)                                               # langkah 2
        trc.receive_elgamal_public_key(penerima.public_key)
        pengirim = Pengirim(*trc.keys_for_pengirim())
        cloud = CloudServer(trc.mac_eval_key, penerima.public_key)
    else:
        trc = PaillierTRC(timings=key_t)
        trc.receive_elgamal_public_key(penerima.public_key)
        pengirim = PaillierPengirim(trc.paillier_public_key)
        cloud = PaillierCloud(trc.paillier_public_key, penerima.public_key)

    ids = [str(r["patientunitstayid"]) for r in records]
    dataset_id = f"eicu-demo|{scheme}|sigma{sigma}|rep{rep}"
    rows = []
    for column in columns:
        t: dict = {}
        with metrics.ResourceMonitor() as res:
            batch = pengirim.prepare_batch(records, column, sigma, dataset_id, timings=t)   # 3-5
            cloud.store(batch)
            agg = cloud.additive_aggregation(dataset_id, column, timings=t)                  # 6
            if scheme == "usulan":
                translated = trc.verify_and_translate(agg, ids, timings=t)                   # 7-8
            else:
                translated = trc.translate(agg, timings=t)
            result = cloud.multiplicative_aggregation(translated, timings=t)                 # 9
            _, rata_enkripsi = penerima.decrypt_average(result, timings=t)                   # 10

        rata_asli = dataset.plaintext_average(records, column)
        additive_bytes = b"".join(metrics.int_to_bytes(r.value_ct) for r in batch.records)
        additive_sizes = [len(metrics.int_to_bytes(r.value_ct)) for r in batch.records]
        elgamal_size = sum(len(metrics.int_to_bytes(v)) for v in translated.c_sum)
        aes_sizes = [len(r.identity_ct) for r in batch.records]
        aes_plain = [len(pengirim_identity_plain(r)) for r in records]

        total = sum(t.get(s, 0.0) for s in PROCESS_STAGES)
        row = {"skema": scheme, "ulangan": rep + 1, "sigma": sigma, "kolom": column,
               "jumlah_data": len(records), "data_terisi": sum(1 for r in records if r[column] is not None)}
        row.update({s: key_t.get(s, 0.0) for s in KEYGEN_STAGES})
        row.update({s: t.get(s, 0.0) for s in PROCESS_STAGES})
        row["total_proses_ms"] = total
        row["total_tanpa_mac_ms"] = total - sum(t.get(s, 0.0) for s in MAC_STAGES)
        row["throughput_enkripsi_ops_s"] = metrics.throughput_ops_per_sec(
            2 * len(records), t["enkripsi_aditif"] / 1000)
        row["throughput_dekripsi_ops_s"] = metrics.throughput_ops_per_sec(
            2, t["dekripsi_menengah"] / 1000)
        row["ukuran_ct_aditif_byte"] = statistics.mean(additive_sizes)
        row["expansion_aditif"] = metrics.ciphertext_expansion_ratio(PLAINTEXT_BYTES, row["ukuran_ct_aditif_byte"])
        row["ukuran_ct_elgamal_byte"] = elgamal_size
        row["expansion_elgamal"] = metrics.ciphertext_expansion_ratio(PLAINTEXT_BYTES, elgamal_size)
        row["expansion_aes"] = statistics.mean(aes_sizes) / statistics.mean(aes_plain)
        row["entropy_aditif"] = metrics.shannon_entropy(additive_bytes)
        row["rata_enkripsi"] = rata_enkripsi
        row["rata_asli"] = rata_asli
        row["galat_kuadrat"] = (rata_enkripsi - rata_asli) ** 2
        row.update(res.result)
        rows.append(row)

        if rep == 0:
            save_histogram(scheme, sigma, column, metrics.byte_histogram(additive_bytes))
    return rows


def pengirim_identity_plain(record: dict) -> bytes:
    """Ukuran data identitas sebelum dienkripsi AES (untuk ciphertext expansion AES)."""
    return json.dumps({c: record.get(c) for c in IDENTITY_COLUMNS}).encode()


def save_histogram(scheme, sigma, column, hist):
    path = RESULTS_DIR / f"histogram_{scheme}_sigma{sigma}_{column}.csv"
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["nilai_byte", "frekuensi"])
        w.writerows(enumerate(hist))
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(8, 3.5))
        ax.bar(range(256), hist, width=1.0)
        ax.set_xlabel("Nilai byte")
        ax.set_ylabel("Frekuensi")
        ax.set_title(f"Sebaran byte ciphertext {scheme} ({column}, σ={sigma})")
        fig.tight_layout()
        fig.savefig(path.with_suffix(".png"), dpi=150)
        plt.close(fig)
    except ImportError:
        pass


def write_rows(path: Path, rows: list[dict]):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def summarize(rows: list[dict]) -> list[dict]:
    """Rata-rata dan simpangan baku setiap metrik per (skema, sigma, kolom). MSE = rata-rata galat kuadrat."""
    groups: dict = {}
    for r in rows:
        groups.setdefault((r["skema"], r["sigma"], r["kolom"]), []).append(r)
    numeric = [k for k, v in rows[0].items()
               if isinstance(v, (int, float)) and k not in ("ulangan", "sigma", "jumlah_data", "data_terisi")]
    out = []
    for (scheme, sigma, column), rs in groups.items():
        for k in numeric:
            vals = [r[k] for r in rs]
            out.append({"skema": scheme, "sigma": sigma, "kolom": column, "metrik": k,
                        "rata_rata": statistics.mean(vals),
                        "simpangan_baku": statistics.stdev(vals) if len(vals) > 1 else 0.0,
                        "n_ulangan": len(vals)})
        out.append({"skema": scheme, "sigma": sigma, "kolom": column, "metrik": "MSE",
                    "rata_rata": statistics.mean(r["galat_kuadrat"] for r in rs),
                    "simpangan_baku": 0.0, "n_ulangan": len(rs)})
    return out


def print_comparison(summary: list[dict]):
    lookup = {(s["skema"], s["sigma"], s["kolom"], s["metrik"]): s["rata_rata"] for s in summary}
    combos = sorted({(s["sigma"], s["kolom"]) for s in summary})
    keys = ["total_proses_ms", "total_tanpa_mac_ms", "enkripsi_aditif", "agregasi_aditif",
            "dekripsi_menengah", "throughput_enkripsi_ops_s", "expansion_aditif",
            "entropy_aditif", "MSE", "cpu_percent", "ram_delta_mb"]
    for sigma, column in combos:
        print(f"\n=== {column}, sigma = {sigma} ===")
        print(f"{'metrik':<28}{'usulan':>18}{'pembanding':>18}")
        for k in keys:
            u = lookup.get(("usulan", sigma, column, k))
            b = lookup.get(("pembanding", sigma, column, k))
            fmt = lambda v: f"{v:>18.4f}" if v is not None else f"{'-':>18}"
            print(f"{k:<28}{fmt(u)}{fmt(b)}")


def read_rows(path: Path) -> list[dict]:
    """Baca CSV hasil mentah; kolom angka diubah kembali menjadi float."""
    text_cols = {"skema", "kolom", "sigma"}
    rows = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            rows.append({k: (v if k in text_cols else float(v)) for k, v in r.items()})
    return rows


def append_rows(path: Path, rows: list[dict]):
    """Simpan hasil SETIAP ulangan langsung ke CSV, supaya tidak hilang jika proses terhenti."""
    new_file = not path.exists()
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        if new_file:
            w.writeheader()
        w.writerows(rows)


def load_valid_reps(path: Path, n_records: int, columns: list[str]) -> set[int]:
    """
    Nomor ulangan yang sudah lengkap untuk dataset yang sama. Baris dari uji coba
    dengan jumlah data berbeda (misalnya --limit 100) dibuang dari file, supaya
    tidak tercampur dengan hasil pengujian sebenarnya.
    """
    rows = read_rows(path)
    valid = [r for r in rows if int(r["jumlah_data"]) == n_records and r["kolom"] in columns]
    if len(valid) != len(rows):
        print(f"  Peringatan: {len(rows) - len(valid)} baris di {path.name} berasal dari "
              f"jumlah data yang berbeda dan dibuang")
        if valid:
            write_rows(path, valid)
        else:
            path.unlink()
    per_rep: dict = {}
    for r in valid:
        per_rep.setdefault(int(r["ulangan"]), set()).add(r["kolom"])
    return {rep for rep, cols in per_rep.items() if set(columns) <= cols}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reps", type=int, default=100, help="jumlah ulangan (default 100)")
    ap.add_argument("--scheme", choices=["usulan", "pembanding", "keduanya"], default="keduanya")
    ap.add_argument("--sigma", nargs="+", default=["100", "10"], help="faktor skala untuk skema usulan")
    ap.add_argument("--sigma-pembanding", nargs="+", default=["100"],
                    help="faktor skala untuk pembanding (MSE tidak bergantung skema)")
    ap.add_argument("--columns", nargs="+", default=dataset.CLINICAL_COLUMNS)
    ap.add_argument("--limit", type=int, default=None, help="batasi jumlah baris (untuk uji coba)")
    ap.add_argument("--data", default=str(dataset.DEFAULT_PATH))
    ap.add_argument("--ulang-dari-awal", action="store_true",
                    help="hapus hasil lama skema ini dan mulai dari ulangan 1 "
                         "(tanpa opsi ini, pengujian otomatis dilanjutkan)")
    args = ap.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    records = dataset.load_patients(args.data, args.limit)
    print("Dataset:", dataset.describe(records))

    plan = []
    if args.scheme in ("usulan", "keduanya"):
        plan += [("usulan", s) for s in args.sigma]
    if args.scheme in ("pembanding", "keduanya"):
        plan += [("pembanding", s) for s in args.sigma_pembanding]

    for scheme, sigma in plan:
        path = RESULTS_DIR / f"mentah_{scheme}_sigma{sigma}.csv"
        if args.ulang_dari_awal and path.exists():
            path.unlink()
        done_reps = load_valid_reps(path, len(records), args.columns) if path.exists() else set()
        todo = [rep for rep in range(args.reps) if rep + 1 not in done_reps]
        if not todo:
            print(f"  [{scheme}, sigma={sigma}] sudah lengkap ({len(done_reps)} ulangan), dilewati")
            continue
        if done_reps:
            print(f"  [{scheme}, sigma={sigma}] {len(done_reps)} ulangan sudah ada, "
                  f"menjalankan {len(todo)} ulangan yang belum")

        t_start = time.perf_counter()
        for i, rep in enumerate(todo, start=1):
            t_rep = time.perf_counter()
            append_rows(path, run_one_repetition(scheme, records, args.columns, sigma, rep))
            per_rep = (time.perf_counter() - t_start) / i
            print(f"  [{scheme}, sigma={sigma}] ulangan {rep + 1}/{args.reps} tersimpan "
                  f"({(time.perf_counter() - t_rep) / 60:.1f} menit; "
                  f"sisa sekitar {per_rep * (len(todo) - i) / 60:.0f} menit)", flush=True)

    # Ringkasan dari SEMUA hasil mentah yang ada (usulan dan pembanding sekaligus)
    all_rows = []
    for f in sorted(RESULTS_DIR.glob("mentah_*.csv")):
        all_rows += read_rows(f)
    summary = summarize(all_rows)
    write_rows(RESULTS_DIR / "ringkasan.csv", summary)
    print_comparison(summary)
    print(f"\nHasil tersimpan di {RESULTS_DIR}")


if __name__ == "__main__":
    main()