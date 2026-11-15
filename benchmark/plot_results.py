"""
Membuat grafik dan tabel Bab 4 dari benchmark/results/ringkasan.csv.

    python -m benchmark.plot_results            # sigma = 100 (default)
    python -m benchmark.plot_results --sigma 10
    python -m benchmark.plot_results --folder benchmark/results_cloud

Keluaran (folder benchmark/results/bab4/):
    gambar_1_waktu_per_tahap.png        perbandingan waktu tiap tahap (skala log)
    gambar_2_throughput.png             throughput enkripsi
    gambar_3_ukuran_ciphertext.png      ukuran ciphertext aditif dan ekspansinya
    gambar_4_komposisi_usulan.png       porsi waktu tiap tahap pada skema usulan
    gambar_5_komputasi_dan_jaringan.png waktu komputasi dan jaringan (khusus results_cloud)
    tabel_bab4.csv                      tabel rata-rata dan simpangan baku per kolom
"""
import argparse
import csv
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

RESULTS_DIR = Path(__file__).resolve().parent / "results"
OUT_DIR = RESULTS_DIR / "bab4"

# Warna lolos uji buta warna (CVD) dan kontras 3:1 pada latar putih
COLOR = {"usulan": "#2a78d6", "pembanding": "#eb6834"}
LABEL = {"usulan": "FAHE2–ElGamal (usulan)", "pembanding": "Paillier–ElGamal (pembanding)"}
INK, INK_2, MUTED, GRID = "#0b0b0b", "#52514e", "#898781", "#e1e0d9"

STAGE_NAME = {
    "enkripsi_aes": "Enkripsi AES-256 (identitas)",
    "kuantisasi": "Kuantisasi",
    "enkripsi_aditif": "Enkripsi aditif (FAHE2 / Paillier)",
    "tag_mac": "Pembuatan tag MAC",
    "agregasi_aditif": "Agregasi aditif (cloud)",
    "eval_mac": "Eval MAC (cloud)",
    "verifikasi_mac": "Verifikasi MAC (TRC)",
    "dekripsi_menengah": "Dekripsi menengah (TRC)",
    "enkripsi_ulang": "Enkripsi ulang ElGamal (TRC)",
    "pembagian": "Pembagian ElGamal (cloud)",
    "dekripsi_akhir": "Dekripsi akhir (Penerima)",
    "rekonstruksi_dekuantisasi": "MEEA dan dekuantisasi",
    "total_proses_ms": "Total waktu proses",
}
COMMON_STAGES = ["enkripsi_aes", "kuantisasi", "enkripsi_aditif", "agregasi_aditif",
                 "dekripsi_menengah", "enkripsi_ulang", "pembagian", "dekripsi_akhir",
                 "rekonstruksi_dekuantisasi", "total_proses_ms"]

TABLE_METRICS = [
    ("total_proses_ms", "Total waktu proses (ms)"),
    ("total_tanpa_mac_ms", "Total tanpa MAC (ms)"),
    ("enkripsi_aditif", "Enkripsi aditif (ms)"),
    ("agregasi_aditif", "Agregasi aditif (ms)"),
    ("dekripsi_menengah", "Dekripsi menengah (ms)"),
    ("enkripsi_ulang", "Enkripsi ulang ElGamal (ms)"),
    ("pembagian", "Pembagian ElGamal (ms)"),
    ("dekripsi_akhir", "Dekripsi akhir (ms)"),
    ("tag_mac", "Pembuatan tag MAC (ms)"),
    ("verifikasi_mac", "Verifikasi MAC (ms)"),
    ("keygen_trc", "Pembangkitan kunci TRC (ms)"),
    ("keygen_penerima", "Pembangkitan kunci Penerima (ms)"),
    ("throughput_enkripsi_ops_s", "Throughput enkripsi (operasi/detik)"),
    ("ukuran_ct_aditif_byte", "Ukuran ciphertext aditif (byte)"),
    ("expansion_aditif", "Ciphertext expansion aditif (kali)"),
    ("expansion_elgamal", "Ciphertext expansion ElGamal (kali)"),
    ("expansion_aes", "Ciphertext expansion AES (kali)"),
    ("entropy_aditif", "Shannon entropy (bit)"),
    ("MSE", "MSE"),
    # pengujian satu proses (run_experiments.py)
    ("cpu_percent", "Penggunaan CPU (%)"),
    ("ram_delta_mb", "Kenaikan RAM (MB)"),
    # pengujian lewat jaringan (run_network.py): sumber daya per entitas
    ("cpu_percent_pengirim", "Penggunaan CPU Pengirim (%)"),
    ("ram_rss_mb_pengirim", "RAM Pengirim (MB)"),
    ("cpu_percent_cloud", "Penggunaan CPU Cloud Server (%)"),
    ("ram_rss_mb_cloud", "RAM Cloud Server (MB)"),
    ("cpu_percent_trc", "Penggunaan CPU TRC (%)"),
    ("ram_rss_mb_trc", "RAM TRC (MB)"),
    # pengujian lewat jaringan: waktu dan ukuran pesan
    ("jaringan_kirim_batch_ms", "Jaringan: kirim ciphertext Pengirim ke Cloud (ms)"),
    ("jaringan_ambil_agregat_ms", "Jaringan: TRC ambil agregat dari Cloud (ms)"),
    ("jaringan_kirim_translasi_ms", "Jaringan: TRC kirim ciphertext ElGamal ke Cloud (ms)"),
    ("jaringan_ambil_hasil_ms", "Jaringan: Penerima ambil hasil dari Cloud (ms)"),
    ("total_jaringan_ms", "Total waktu jaringan (ms)"),
    ("total_end_to_end_ms", "Total end-to-end, proses dan jaringan (ms)"),
    ("ukuran_kirim_batch_byte", "Ukuran pesan Pengirim ke Cloud (byte)"),
]


def load(path: Path):
    """data[(skema, sigma, kolom, metrik)] = (rata_rata, simpangan_baku)"""
    data = {}
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            sigma = str(int(float(r["sigma"])))
            data[(r["skema"], sigma, r["kolom"], r["metrik"])] = (float(r["rata_rata"]),
                                                                   float(r["simpangan_baku"]))
    return data


def mean_over_columns(data, scheme, sigma, metric, columns):
    vals = [data[(scheme, sigma, c, metric)][0] for c in columns if (scheme, sigma, c, metric) in data]
    return sum(vals) / len(vals) if vals else None


def fmt_num(v):
    if v >= 1000:
        return f"{v:,.0f}".replace(",", ".")
    if v >= 10:
        return f"{v:.1f}".replace(".", ",")
    if v >= 0.1:
        return f"{v:.2f}".replace(".", ",")
    return f"{v:.3f}".replace(".", ",")


def fmt_tick(x, _=None):
    """Label sumbu: 0,1 / 1 / 10 / 1.000 (tanpa angka desimal yang tidak perlu)."""
    if x >= 1:
        return f"{x:,.0f}".replace(",", ".")
    return f"{x:g}".replace(".", ",")


def style(ax):
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color("#c3c2b7")
    ax.tick_params(colors=INK_2, labelsize=9, length=0)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def save(fig, name):
    fig.savefig(OUT_DIR / name, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def figure_stage_times(data, sigma, columns):
    stages = [s for s in COMMON_STAGES
              if mean_over_columns(data, "pembanding", sigma, s, columns) is not None]
    fig, ax = plt.subplots(figsize=(8, 0.55 * len(stages) + 1.2))
    h = 0.36
    for i, scheme in enumerate(["usulan", "pembanding"]):
        for j, s in enumerate(stages):
            v = mean_over_columns(data, scheme, sigma, s, columns)
            y = j + (i - 0.5) * (h + 0.04)
            ax.barh(y, v, height=h, color=COLOR[scheme], label=LABEL[scheme] if j == 0 else None)
            ax.text(v * 1.12, y, fmt_num(v), va="center", fontsize=8, color=INK_2)
    ax.set_xscale("log")
    ax.set_yticks(range(len(stages)))
    ax.set_yticklabels([STAGE_NAME[s] for s in stages], color=INK)
    ax.invert_yaxis()
    ax.set_xlabel("Waktu (ms, skala logaritmik)", color=INK_2, fontsize=9)
    ax.xaxis.set_major_formatter(FuncFormatter(fmt_tick))
    ax.set_xlim(right=ax.get_xlim()[1] * 8)
    style(ax)
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2, frameon=False, fontsize=9)
    save(fig, "gambar_1_waktu_per_tahap.png")


def figure_simple_bars(data, sigma, columns, metric, xlabel, name, log=False, suffix="", integer=False):
    fig, ax = plt.subplots(figsize=(7, 2.0))
    schemes = ["usulan", "pembanding"]
    vals = [mean_over_columns(data, s, sigma, metric, columns) for s in schemes]
    ax.barh(range(2), vals, height=0.5, color=[COLOR[s] for s in schemes])
    for y, v in enumerate(vals):
        ax.text(v * (1.12 if log else 1.02), y, (fmt_tick(round(v)) if integer else fmt_num(v)) + suffix, va="center", fontsize=9, color=INK)
    ax.set_yticks(range(2))
    ax.set_yticklabels([LABEL[s] for s in schemes], color=INK)
    ax.invert_yaxis()
    if log:
        ax.set_xscale("log")
        ax.set_xlim(right=max(vals) * 20)
    else:
        ax.set_xlim(right=max(vals) * 1.25)
    ax.xaxis.set_major_formatter(FuncFormatter(fmt_tick))
    ax.set_xlabel(xlabel, color=INK_2, fontsize=9)
    style(ax)
    save(fig, name)


def figure_composition(data, sigma, columns):
    stages = [s for s in COMMON_STAGES[:-1] + ["tag_mac", "eval_mac", "verifikasi_mac"]]
    vals = {s: mean_over_columns(data, "usulan", sigma, s, columns) for s in stages}
    total = mean_over_columns(data, "usulan", sigma, "total_proses_ms", columns)
    order = sorted(stages, key=lambda s: vals[s], reverse=True)
    fig, ax = plt.subplots(figsize=(8, 0.42 * len(order) + 1.0))
    ax.barh(range(len(order)), [vals[s] for s in order], height=0.6, color=COLOR["usulan"])
    for y, s in enumerate(order):
        pct = vals[s] / total * 100
        ax.text(vals[s] + total * 0.01, y, f"{fmt_num(vals[s])} ms ({pct:.1f}%)".replace(".", ","),
                va="center", fontsize=8, color=INK_2)
    ax.set_yticks(range(len(order)))
    names = dict(STAGE_NAME, enkripsi_aditif="Enkripsi FAHE2")
    ax.set_yticklabels([names[s] for s in order], color=INK)
    ax.invert_yaxis()
    ax.set_xlim(right=max(vals.values()) * 1.35)
    ax.set_xlabel("Waktu (ms)", color=INK_2, fontsize=9)
    style(ax)
    save(fig, "gambar_4_komposisi_usulan.png")


MAC_ONLY = {"tag_mac", "eval_mac", "verifikasi_mac"}


def cell(x, key):
    if x is None:
        return "-"
    mean, sd = x
    if key == "entropy_aditif":
        return f"{mean:.4f} ± {sd:.6f}".replace(".", ",")
    if key == "MSE":
        return "0" if mean == 0 else f"{mean:.2e}".replace(".", ",")
    return f"{fmt_num(mean) if mean else '0'} ± {fmt_num(sd) if sd else '0'}"


def ratio(u, b):
    if not (u and b and u[0] and b[0]):
        return "-"
    r = b[0] / u[0]
    return (f"{r:,.1f}" if r >= 10 else f"{r:.2f}" if r >= 0.01 else f"{r:.5f}").replace(",", "_").replace(".", ",").replace("_", ".")


def write_table(data, sigma, columns):
    path = OUT_DIR / "tabel_bab4.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        header = ["Metrik"]
        for c in columns:
            header += [f"Usulan ({c})", f"Pembanding ({c})", f"Rasio pembanding/usulan ({c})"]
        w.writerow(header)
        for key, name in TABLE_METRICS:
            if not any((sch, sigma, c, key) in data for sch in ("usulan", "pembanding") for c in columns):
                continue                          # metrik tidak dicatat pada jenis pengujian ini
            row = [name]
            for c in columns:
                u = data.get(("usulan", sigma, c, key))
                b = data.get(("pembanding", sigma, c, key))
                if key in MAC_ONLY:
                    b = None                      # MAC tidak diterapkan pada pembanding
                row += [cell(u, key), cell(b, key), ratio(u, b)]
            w.writerow(row)
    return path


def figure_network(data, sigma, columns):
    """Komposisi waktu end-to-end: komputasi dan jaringan (hanya untuk results_cloud)."""
    if mean_over_columns(data, "usulan", sigma, "total_jaringan_ms", columns) is None:
        return False
    from matplotlib.patches import Patch
    schemes = ["usulan", "pembanding"]
    fig, axes = plt.subplots(2, 1, figsize=(8, 3.4), gridspec_kw={"hspace": 1.1})
    for ax, scheme in zip(axes, schemes):
        proc = mean_over_columns(data, scheme, sigma, "total_proses_ms", columns) / 1000
        net = mean_over_columns(data, scheme, sigma, "total_jaringan_ms", columns) / 1000
        tot = proc + net
        ax.barh([0], [proc], height=0.6, color=COLOR[scheme])
        ax.barh([0], [net], left=[proc], height=0.6, color=COLOR[scheme], alpha=0.35)
        ax.text(tot + tot * 0.015, 0, f"{fmt_num(tot)} detik", va="center", fontsize=9, color=INK)
        ax.set_xlim(0, tot * 1.18)
        ax.set_yticks([])
        ax.set_title(f"{LABEL[scheme]}:  komputasi {fmt_num(proc)} detik, jaringan {fmt_num(net)} detik",
                     fontsize=9, color=INK, loc="left")
        ax.xaxis.set_major_formatter(FuncFormatter(fmt_tick))
        ax.set_xlabel("Waktu (detik)", color=INK_2, fontsize=8.5)
        style(ax)
    axes[0].legend(handles=[Patch(color="#6b6b6b", label="Komputasi"),
                            Patch(color="#6b6b6b", alpha=0.35, label="Jaringan")],
                   loc="lower right", bbox_to_anchor=(1, 1.25), ncol=2, frameon=False, fontsize=9)
    save(fig, "gambar_5_komputasi_dan_jaringan.png")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigma", default="100")
    ap.add_argument("--folder", default=str(RESULTS_DIR),
                    help="folder hasil, misalnya benchmark/results_cloud untuk pengujian lewat jaringan")
    args = ap.parse_args()

    global OUT_DIR
    OUT_DIR = Path(args.folder) / "bab4"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    data = load(Path(args.folder) / "ringkasan.csv")
    columns = sorted({k[2] for k in data})
    plt.rcParams.update({"font.family": "DejaVu Sans"})

    figure_stage_times(data, args.sigma, columns)
    figure_simple_bars(data, args.sigma, columns, "throughput_enkripsi_ops_s",
                       "Operasi enkripsi per detik (skala logaritmik)", "gambar_2_throughput.png", log=True)
    figure_simple_bars(data, args.sigma, columns, "ukuran_ct_aditif_byte",
                       "Ukuran satu ciphertext aditif (byte)", "gambar_3_ukuran_ciphertext.png", suffix=" byte", integer=True)
    figure_composition(data, args.sigma, columns)
    figure_network(data, args.sigma, columns)
    path = write_table(data, args.sigma, columns)
    print(f"Grafik dan tabel tersimpan di {OUT_DIR}")
    print(f"Tabel: {path.name} (dipisah titik koma, bisa dibuka di Excel)")


if __name__ == "__main__":
    main()