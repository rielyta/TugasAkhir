"""
Pembaca dataset eICU Collaborative Research Database Demo v2.0.1
(Johnson, et al., 2021), tabel patient.

Kolom yang dipakai (batasan masalah nomor 4):
- data identitas statis : uniquepid, patientunitstayid, gender, ethnicity
- data klinis numerik   : admissionheight, admissionweight

Data kosong TIDAK dihapus. Nilainya dibiarkan None, lalu Pengirim memberi
penanda 0 (langkah 4 pada alur sistem).
"""
import csv
from decimal import Decimal
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "dataset" / "raw" / "patient.csv"
IDENTITY_COLUMNS = ["uniquepid", "patientunitstayid", "gender", "ethnicity"]
CLINICAL_COLUMNS = ["admissionheight", "admissionweight"]


def load_patients(path: str | Path = DEFAULT_PATH, limit: int | None = None) -> list[dict]:
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rec = {c: (row.get(c) or None) for c in IDENTITY_COLUMNS}
            for c in CLINICAL_COLUMNS:
                v = (row.get(c) or "").strip()
                rec[c] = v if v else None          # disimpan sebagai teks agar tepat
            rows.append(rec)
            if limit and len(rows) >= limit:
                break
    return rows


def plaintext_average(records: list[dict], column: str) -> float:
    """Rata-rata pada data asli (tanpa enkripsi), pembanding untuk MSE."""
    values = [Decimal(r[column]) for r in records if r[column] is not None]
    return float(sum(values) / len(values))


def describe(records: list[dict]) -> dict:
    info = {"jumlah_baris": len(records),
            "pasien_unik": len({r["uniquepid"] for r in records})}
    for c in CLINICAL_COLUMNS:
        info[f"{c}_kosong"] = sum(1 for r in records if r[c] is None)
    return info