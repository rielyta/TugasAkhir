"""
Pengujian kinerja dengan keempat entitas sebagai LAYANAN TERPISAH:
Pengirim, TRC, dan Penerima di komputer lokal, Cloud Server di VM cloud publik.

Berbeda dengan run_experiments.py (satu proses), di sini pesan antarentitas
benar-benar dikirim lewat HTTP, sehingga selain waktu komputasi setiap tahap
juga tercatat waktu jaringan dan ukuran pesan.

Sebelum menjalankan, keempat layanan harus sudah hidup (lihat docs/deploy.md):
    uvicorn services.pengirim.app:app --port 8001
    uvicorn services.trc.app:app      --port 8003
    uvicorn services.penerima.app:app --port 8004
    (Cloud Server di VM, alamatnya di CLOUD_SERVER_URL pada file .env)

Contoh:
    python -m benchmark.run_network --reps 2 --limit 100      # uji coba cepat
    python -m benchmark.run_network --scheme usulan
    python -m benchmark.run_network                            # lengkap

Hasil disimpan di benchmark/results_cloud/ dan dapat dilanjutkan jika terhenti.
"""
import argparse
import time
from pathlib import Path

from benchmark import dataset
from benchmark.run_experiments import (KEYGEN_STAGES, MAC_STAGES, PROCESS_STAGES,
                                       append_rows, load_valid_reps, print_comparison,
                                       read_rows, summarize, write_rows)
from benchmark import metrics
from services import common as cm

RESULTS_DIR = Path(__file__).resolve().parent / "results_cloud"
PLAINTEXT_BYTES = 8
NET_STAGES = ["jaringan_kirim_batch", "jaringan_program_trc", "jaringan_ambil_agregat",
              "jaringan_kirim_translasi", "jaringan_ambil_hasil"]
MAX_ATTEMPTS = 5            # percobaan per ulangan jika terjadi gangguan
WAIT_BEFORE_RETRY_S = 60    # jeda sebelum mencoba lagi
KEY_NET_STAGES = ["jaringan_kunci_penerima_trc", "jaringan_setup_cloud", "jaringan_kunci_trc_pengirim"]


def run_one_repetition(c: dict, scheme: str, records: list[dict], columns: list[str], sigma, rep: int) -> list[dict]:
    ds = f"eicu-demo|{scheme}|sigma{sigma}|rep{rep}|{int(time.time())}"
    key_t: dict = {}
    key_net: dict = {}
    try:
        # langkah 1 dan 2: pembangkitan dan distribusi kunci
        key_t.update(c["penerima"].call("POST", "/keygen", {"dataset_id": ds})["timings"])
        key_t.update(c["trc"].call("POST", "/keygen", {"dataset_id": ds, "skema": scheme})["timings"])
        key_net.update(c["penerima"].call("POST", "/kirim-kunci", {"dataset_id": ds})["net"])
        key_net.update(c["pengirim"].call("POST", "/ambil-kunci", {"dataset_id": ds})["net"])

        rows = []
        for column in columns:
            t: dict = {}
            net: dict = {}
            size: dict = {}
            # langkah 3 sampai 5 (Pengirim -> Cloud Server, label -> TRC)
            r5 = c["pengirim"].call("POST", "/enkripsi-kirim", {"dataset_id": ds, "column": column, "sigma": sigma})
            t.update(r5["timings"]); net.update(r5["net"]); size.update(r5["size"])
            # langkah 6 (di Cloud Server, dipicu operator)
            r6 = c["cloud"].call("POST", "/agregasi", {"dataset_id": ds, "column": column})
            t.update(r6["timings"])
            # langkah 7 dan 8 (TRC mengambil agregat, mengirim ciphertext ElGamal)
            r8 = c["trc"].call("POST", "/verifikasi-translasi", {"dataset_id": ds, "column": column})
            t.update(r8["timings"]); net.update(r8["net"]); size.update(r8["size"])
            # langkah 9 (di Cloud Server)
            r9 = c["cloud"].call("POST", "/pembagian", {"dataset_id": ds, "column": column})
            t.update(r9["timings"])
            # langkah 10 (Penerima mengambil hasil pembagian)
            r10 = c["penerima"].call("POST", "/dekripsi", {"dataset_id": ds, "column": column})
            t.update(r10["timings"]); net.update(r10["net"]); size.update(r10["size"])

            rata_asli = dataset.plaintext_average(records, column)
            info = r5["info"]
            total = sum(t.get(s, 0.0) for s in PROCESS_STAGES)
            total_net = sum(net.get(s, 0.0) for s in NET_STAGES)
            row = {"skema": scheme, "ulangan": rep + 1, "sigma": sigma, "kolom": column,
                   "jumlah_data": len(records),
                   "data_terisi": sum(1 for r in records if r[column] is not None)}
            row.update({s: key_t.get(s, 0.0) for s in KEYGEN_STAGES})
            row.update({s: key_net.get(s, 0.0) for s in KEY_NET_STAGES})
            row.update({s: t.get(s, 0.0) for s in PROCESS_STAGES})
            row.update({s + "_ms": net.get(s, 0.0) for s in NET_STAGES})
            row.update({"ukuran_" + s.replace("jaringan_", "") + "_byte": size.get(s, 0)
                        for s in NET_STAGES if s != "jaringan_program_trc"})
            row["total_proses_ms"] = total
            row["total_tanpa_mac_ms"] = total - sum(t.get(s, 0.0) for s in MAC_STAGES)
            row["total_jaringan_ms"] = total_net
            row["total_end_to_end_ms"] = total + total_net
            row["throughput_enkripsi_ops_s"] = metrics.throughput_ops_per_sec(2 * len(records), t["enkripsi_aditif"] / 1000)
            row["throughput_dekripsi_ops_s"] = metrics.throughput_ops_per_sec(2, t["dekripsi_menengah"] / 1000)
            row["ukuran_ct_aditif_byte"] = info["ukuran_ct_aditif_byte"]
            row["expansion_aditif"] = metrics.ciphertext_expansion_ratio(PLAINTEXT_BYTES, info["ukuran_ct_aditif_byte"])
            row["ukuran_ct_elgamal_byte"] = r8["ukuran_ct_elgamal_byte"]
            row["expansion_elgamal"] = metrics.ciphertext_expansion_ratio(PLAINTEXT_BYTES, r8["ukuran_ct_elgamal_byte"])
            row["expansion_aes"] = info["expansion_aes"]
            row["entropy_aditif"] = info["entropy_aditif"]
            row["rata_enkripsi"] = r10["rata_rata"]
            row["rata_asli"] = rata_asli
            row["galat_kuadrat"] = (r10["rata_rata"] - rata_asli) ** 2
            for who, res in (("pengirim", r5["resource"]), ("cloud", r6["resource"]), ("trc", r8["resource"])):
                for k, v in res.items():
                    row[f"{k}_{who}"] = v
            rows.append(row)
            if rep == 0:
                save_histogram(scheme, sigma, column, info["histogram"])
        return rows
    finally:
        for name in ("pengirim", "trc", "penerima", "cloud"):
            try:
                c[name].call("DELETE", f"/sesi/{ds}")
            except Exception:
                pass


def save_histogram(scheme, sigma, column, hist):
    import csv
    path = RESULTS_DIR / f"histogram_{scheme}_sigma{sigma}_{column}.csv"
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["nilai_byte", "frekuensi"])
        w.writerows(enumerate(hist))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reps", type=int, default=100)
    ap.add_argument("--scheme", choices=["usulan", "pembanding", "keduanya"], default="keduanya")
    ap.add_argument("--sigma", nargs="+", default=["100"],
                    help="sigma = 10 cukup dari run_experiments.py (hanya memengaruhi MSE)")
    ap.add_argument("--sigma-pembanding", nargs="+", default=["100"])
    ap.add_argument("--columns", nargs="+", default=dataset.CLINICAL_COLUMNS)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--ulang-dari-awal", action="store_true")
    args = ap.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    c = {"pengirim": cm.Client(cm.PENGIRIM_URL), "trc": cm.Client(cm.TRC_URL),
         "penerima": cm.Client(cm.PENERIMA_URL), "cloud": cm.Client(cm.CLOUD_SERVER_URL, cm.CLOUD_API_KEY)}
    for name, client in c.items():
        print(f"  {name:<9}", client.call("GET", "/health"))

    records = dataset.load_patients(limit=args.limit)
    print("Dataset:", c["pengirim"].call("POST", "/muat-data", {"limit": args.limit}))

    plan = []
    if args.scheme in ("usulan", "keduanya"):
        plan += [("usulan", s) for s in args.sigma]
    if args.scheme in ("pembanding", "keduanya"):
        plan += [("pembanding", s) for s in args.sigma_pembanding]

    for scheme, sigma in plan:
        path = RESULTS_DIR / f"mentah_{scheme}_sigma{sigma}.csv"
        if args.ulang_dari_awal and path.exists():
            path.unlink()
        done = load_valid_reps(path, len(records), args.columns) if path.exists() else set()
        todo = [r for r in range(args.reps) if r + 1 not in done]
        t_start = time.perf_counter()
        for i, rep in enumerate(todo, start=1):
            t_rep = time.perf_counter()
            rows = None
            for attempt in range(1, MAX_ATTEMPTS + 1):
                try:
                    rows = run_one_repetition(c, scheme, records, args.columns, sigma, rep)
                    break
                except Exception as e:      # gangguan jaringan atau layanan sesaat
                    print(f"  ! ulangan {rep + 1} gagal (percobaan {attempt}/{MAX_ATTEMPTS}): "
                          f"{str(e)[:200]}", flush=True)
                    if attempt == MAX_ATTEMPTS:
                        raise
                    time.sleep(WAIT_BEFORE_RETRY_S)
                    t_rep = time.perf_counter()
            # ulangan yang gagal dibuang seluruhnya dan diulang dari awal,
            # sehingga waktu yang tercatat tidak tercampur waktu percobaan ulang
            append_rows(path, rows)
            per = (time.perf_counter() - t_start) / i
            print(f"  [{scheme}, sigma={sigma}] ulangan {rep + 1}/{args.reps} tersimpan "
                  f"({(time.perf_counter() - t_rep) / 60:.1f} menit; sisa sekitar "
                  f"{per * (len(todo) - i) / 60:.0f} menit)", flush=True)

    all_rows = []
    for f in sorted(RESULTS_DIR.glob("mentah_*.csv")):
        all_rows += read_rows(f)
    if all_rows:
        summary = summarize(all_rows)
        write_rows(RESULTS_DIR / "ringkasan.csv", summary)
        print_comparison(summary)
        lookup = {(s["skema"], s["sigma"], s["kolom"], s["metrik"]): s["rata_rata"] for s in summary}
        for key in sorted({(s["skema"], s["sigma"], s["kolom"]) for s in summary}):
            print(f"  {key}: jaringan {lookup.get(key + ('total_jaringan_ms',), 0):.1f} ms, "
                  f"end-to-end {lookup.get(key + ('total_end_to_end_ms',), 0):.1f} ms")
    print(f"\nHasil tersimpan di {RESULTS_DIR}")


if __name__ == "__main__":
    main()