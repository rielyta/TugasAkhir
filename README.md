# Skema Kriptografi Homomorfik FAHE2–ElGamal untuk Pengamanan Data Rekam Medis pada Infrastruktur Cloud

Skripsi S1 Ilmu Komputer, Universitas Sumatera Utara — Desi Maria Elita Silalahi (231401044)

## Struktur proyek

```
crypto/        algoritma: aes256, quantization, fahe2, mac, elgamal, meea, paillier_baseline
entities/      logika keempat entitas (Pengirim, Cloud Server, TRC, Penerima) + skema pembanding
services/      keempat entitas sebagai layanan FastAPI terpisah
  common.py      format pesan JSON, klien HTTP, kunci API
  pengirim/      :8001  (laptop)
  cloud_server/  :8002  (VM cloud publik)
  trc/           :8003  (laptop)
  penerima/      :8004  (laptop)
benchmark/
  run_experiments.py   pengujian satu proses (waktu komputasi murni)
  run_network.py       pengujian lewat jaringan (Cloud Server di VM)
  plot_results.py      grafik dan tabel Bab 4
  results/             hasil satu proses
  results_cloud/       hasil lewat jaringan
dataset/raw/   patient.csv (eICU-CRD Demo v2.0.1)
tests/         pengujian otomatis (pytest)
docs/          architecture.md, deploy.md
Dockerfile, docker-compose.cloud.yml, Caddyfile   untuk VM cloud
jalankan_lokal.ps1                                menjalankan layanan lokal di Windows
```

## Menjalankan

```bash
pip install -r requirements-dev.txt
pytest -q                                    # semua tes harus lulus
python -m benchmark.run_experiments          # pengujian satu proses
```

Deploy Cloud Server dan pengujian lewat jaringan: lihat `docs/deploy.md`.