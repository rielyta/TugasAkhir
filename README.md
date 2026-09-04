# Skema Kriptografi Homomorfik FAHE2–ElGamal untuk Pengamanan Data Rekam Medis pada Infrastruktur Cloud

Skripsi S1 — Ilmu Komputer, Universitas Sumatera Utara

## Struktur proyek

```
.
├── crypto/                    # Library kriptografi inti (kontribusi utama skripsi)
│   ├── aes256.py               # Enkripsi data identitas statis
│   ├── paillier_baseline.py    # Skema pembanding
│   ├── fahe2.py                # Skema usulan (aditif)
│   ├── elgamal.py               # Skema usulan (multiplikatif)
│   └── quantization.py         # Kuantisasi probabilistik desimal <-> integer
│
├── services/                   # 4 entitas arsitektur, masing-masing service terpisah
│   ├── information_source/     # Klinik (IS)
│   ├── cloud_server/           # Cloud Server (CS) — nanti di-deploy ke cloud publik
│   ├── trc/                    # Trusted Research Center
│   └── researcher/             # Peneliti
│
├── benchmark/                  # Skrip pengujian & pengumpulan metrik performa
│   ├── run_experiments.py      # Orkestrasi 100x repetisi per skenario
│   ├── metrics.py               # Processing time, throughput, entropy, MSE, dsb.
│   └── results/                 # Output mentah (CSV/JSON) per run
│
├── dataset/
│   ├── raw/                    # EHR_Dataset.csv asli (belum dibersihkan)
│   └── processed/              # Hasil setelah cleaning/preprocessing
│
├── tests/                      # Unit test korektnas matematis tiap algoritma
│
├── docs/
│   └── architecture.md         # Catatan desain & keputusan arsitektur
│
├── docker-compose.yml          # Orkestrasi lokal (IS, TRC, Researcher)
├── docker-compose.cloud.yml    # Override: Cloud Server menunjuk ke VM cloud asli
├── .env.example
└── requirements-dev.txt
```

## Status pengerjaan

- [x] Parameter kriptografi ditentukan (lihat `docs/architecture.md`)
- [ ] Implementasi algoritma inti (`crypto/`)
- [ ] Unit test korektnas (`tests/`)
- [ ] Service per entitas (`services/`)
- [ ] Containerisasi & deployment cloud
- [ ] Skrip benchmark & pengujian
- [ ] Dashboard visualisasi (opsional)

## Menjalankan (setelah implementasi selesai)

```bash
cp .env.example .env
pip install -r requirements-dev.txt
pytest tests/                    # verifikasi korektnas dulu, sebelum jalankan service apapun
docker compose up                # jalankan IS, TRC, Researcher secara lokal
```
