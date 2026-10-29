"""
Bentuk data yang dikirim antarentitas. Semua field berupa int/str/bytes biasa
supaya mudah diubah ke JSON saat dipakai lewat FastAPI.
"""
from dataclasses import dataclass, field


@dataclass
class EncryptedRecord:
    """Satu baris data dari Pengirim ke Cloud Server (langkah 3 sampai 5)."""
    record_id: str          # patientunitstayid
    identity_ct: bytes      # AES-256-CBC atas uniquepid, gender, ethnicity (IV di depan)
    value_ct: int           # FAHE2(x_bar), x_bar = 0 jika data kosong
    value_tag: int          # tag MAC atas value_ct
    flag_ct: int            # FAHE2(d), d = 1 jika terisi, 0 jika kosong
    flag_tag: int           # tag MAC atas flag_ct


@dataclass
class EncryptedBatch:
    """Kumpulan data terenkripsi untuk satu kolom klinis."""
    dataset_id: str         # Delta pada homomorphic MAC
    column: str             # admissionheight atau admissionweight
    sigma: str              # faktor skala, disimpan sebagai teks agar tepat
    records: list[EncryptedRecord] = field(default_factory=list)


@dataclass
class Aggregate:
    """Hasil Additive Aggregation dari Cloud Server ke TRC (langkah 6)."""
    dataset_id: str
    column: str
    sigma: str
    c_add: int              # c1 + ... + cn
    tag_add: int            # Eval atas tag nilai
    c_jml: int              # d1 + ... + dn
    tag_jml: int            # Eval atas tag penanda
    record_ids: list[str]   # label data yang diklaim cloud sudah dijumlahkan


@dataclass
class Translated:
    """Hasil TRC ke Cloud Server (langkah 8)."""
    column: str
    sigma: str
    c_sum: tuple[int, int]   # (a1, b1), ElGamal atas total nilai S
    c_count: tuple[int, int] # (a2, b2), ElGamal atas jumlah data n


@dataclass
class DivisionResult:
    """Hasil Multiplicative Aggregation dari Cloud Server ke Penerima (langkah 9)."""
    column: str
    sigma: str
    div: tuple[int, int]     # (DIV_a, DIV_b)


def value_label(column: str, record_id: str) -> str:
    return f"{column}|nilai|{record_id}"


def flag_label(column: str, record_id: str) -> str:
    return f"{column}|flag|{record_id}"