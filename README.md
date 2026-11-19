# Skema Kriptografi Homomorfik FAHE2–ElGamal untuk Pengamanan Data Rekam Medis pada Infrastruktur Cloud

Skripsi S1 Ilmu Komputer, Universitas Sumatera Utara, oleh Desi Maria Elita Silalahi (231401044).

## Struktur proyek

```
crypto/        algoritma: aes256, quantization, fahe2, mac, elgamal, meea, paillier_baseline
entities/      logika keempat entitas (Pengirim, Cloud Server, TRC, Penerima) dan skema pembanding
services/      keempat entitas sebagai layanan FastAPI terpisah
  common.py      format pesan JSON, klien HTTP, kunci API
  pengirim/      :8001  (laptop)
  cloud_server/  :8002  (VM cloud publik)
  trc/           :8003  (laptop)
  penerima/      :8004  (laptop)
  web/           :8000  (laptop) halaman web demonstrasi, tidak memegang kunci
benchmark/
  run_experiments.py   pengujian satu proses (waktu komputasi murni)
  run_network.py       pengujian lewat jaringan (Cloud Server di VM)
  plot_results.py      grafik dan tabel Bab 4
  results/             hasil satu proses
  results_cloud/       hasil lewat jaringan
dataset/raw/   patient.csv (eICU-CRD Demo v2.0.1, tidak disertakan di repo)
tests/         pengujian otomatis (pytest)
docs/          architecture.md, deploy.md
Dockerfile, docker-compose.cloud.yml, Caddyfile   untuk VM cloud
jalankan_lokal.ps1                                menjalankan layanan lokal dan halaman web di Windows
```

## Dataset

Dataset tidak disertakan karena terikat lisensi PhysioNet. Unduh eICU Collaborative
Research Database Demo v2.0.1 dari https://physionet.org/content/eicu-crd-demo/2.0.1/,
ambil file `patient.csv`, lalu simpan di `dataset/raw/patient.csv`.

## Menjalankan

```bash
pip install -r requirements-dev.txt
pytest -q                                    # semua tes harus lulus (butuh dataset/raw/patient.csv)
python -m benchmark.run_experiments          # pengujian satu proses
```

## Halaman web demonstrasi

1. Salin `.env.example` menjadi `.env`, lalu isi alamat Cloud Server dan kunci API.
2. Jalankan layanan lokal dan halaman web (Windows):
   ```
   powershell -ExecutionPolicy Bypass -File .\jalankan_lokal.ps1
   ```
   Tambahkan `-DenganCloud` untuk ikut menjalankan Cloud Server di laptop tanpa VM.
3. Buka http://127.0.0.1:8000, lalu ikuti urutan langkah di bawah menu navigasi.

Deploy Cloud Server dan pengujian lewat jaringan: lihat `docs/deploy.md`.