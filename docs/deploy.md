# Deploy Cloud Server ke Azure dan menjalankan pengujian lewat jaringan

Susunan saat pengujian:

```
LAPTOP (lingkungan lokal)                         VM AZURE (cloud publik)
  Pengirim  :8001  ── ciphertext + tag ──────────▶  Cloud Server (HTTPS, kunci API)
  TRC       :8003  ◀── ambil agregat ─────────────
                   ── ciphertext ElGamal ────────▶
  Penerima  :8004  ◀── ambil hasil pembagian ─────
```

Laptop berada di balik NAT, jadi Cloud Server tidak pernah menghubungi laptop.
Layanan di laptop yang mengambil hasil dari Cloud Server.

---

## A. Membuat VM (sekali saja)

1. Daftar **Azure for Students** di https://azure.microsoft.com/free/students
   memakai email kampus USU. Tidak perlu kartu kredit.
2. Di portal Azure: **Create a resource → Virtual machine**.
   - Region: **Indonesia Central** (Jakarta) jika tersedia, jika tidak **Southeast Asia** (Singapura)
   - Image: **Ubuntu Server 24.04 LTS**
   - Size: **Standard_B1s** (1 vCPU, 1 GB RAM). Jika nanti kehabisan memori, ganti ke B2s.
   - Authentication: **Password** (paling mudah) atau SSH key
   - Inbound ports: centang **SSH (22), HTTP (80), HTTPS (443)**
3. Setelah jadi, catat **Public IP address**, misalnya `20.195.10.11`.
   Alamat Cloud Server nanti: `https://20-195-10-11.sslip.io`
   (titik pada IP diganti tanda hubung; sslip.io otomatis mengarah ke IP tersebut,
   sehingga Caddy bisa memasang sertifikat HTTPS tanpa membeli domain).

## B. Menyiapkan VM

Dari PowerShell di laptop:

```powershell
ssh namauser@20.195.10.11
```

Di dalam VM:

```bash
sudo apt update && sudo apt install -y docker.io docker-compose-v2 git
sudo usermod -aG docker $USER && exit      # keluar lalu ssh lagi
```

Salin proyek ke VM. Pilih salah satu:

```bash
# (a) dari GitHub, jika proyek sudah di-push
git clone https://github.com/USERNAME/TugasAkhir.git
# (b) atau dari laptop (jalankan di PowerShell laptop, bukan di VM)
#     scp -r crypto entities services benchmark Dockerfile docker-compose.cloud.yml Caddyfile requirements-service.txt namauser@20.195.10.11:~/TugasAkhir/
```

Buat file `.env` di VM (`nano ~/TugasAkhir/.env`):

```
CLOUD_API_KEY=isi-kunci-acak-yang-sama-dengan-di-laptop
DOMAIN=20-195-10-11.sslip.io
```

Kunci acak dibuat di laptop dengan:
`python -c "import secrets; print(secrets.token_urlsafe(32))"`

Jalankan:

```bash
cd ~/TugasAkhir
docker compose -f docker-compose.cloud.yml up -d --build
docker compose -f docker-compose.cloud.yml logs -f      # Ctrl+C untuk keluar
```

Cek dari browser laptop: `https://20-195-10-11.sslip.io/health`
harus menampilkan `{"status":"ok","entitas":"cloud_server",...}`.

## C. Menyiapkan laptop

1. Pasang pustaka: `pip install -r requirements-dev.txt`
2. Buat file `.env` di folder proyek (salin dari `.env.example`):

```
PENGIRIM_URL=http://127.0.0.1:8001
TRC_URL=http://127.0.0.1:8003
PENERIMA_URL=http://127.0.0.1:8004
CLOUD_SERVER_URL=https://20-195-10-11.sslip.io
CLOUD_API_KEY=kunci-yang-sama-dengan-di-VM
```

3. Jalankan ketiga layanan lokal:
   `powershell -ExecutionPolicy Bypass -File .\jalankan_lokal.ps1`
   (akan terbuka tiga jendela: pengirim, trc, penerima)

## D. Pengujian

```powershell
# 1. uji coba cepat (sekitar 1 menit)
python -m benchmark.run_network --reps 2 --limit 100

# 2. hapus hasil uji coba, lalu skema usulan lengkap (sekitar 1 sampai 2 jam, tergantung kecepatan upload)
Remove-Item benchmark\results_cloud\* 
python -m benchmark.run_network --scheme usulan

# 3. skema pembanding (sekitar 14 jam, jalankan semalaman)
python -m benchmark.run_network --scheme pembanding
```

Selama pengujian:
- Atur laptop agar **tidak sleep** (Settings → System → Power → Sleep: Never) dan colokkan charger.
- Jangan menjalankan aplikasi berat lain, karena memengaruhi waktu komputasi.
- Jika terhenti, jalankan perintah yang sama lagi; pengujian dilanjutkan dari ulangan terakhir.

Hasil ada di `benchmark/results_cloud/`. Kolom tambahan dibanding pengujian satu proses:
`jaringan_*_ms` (waktu kirim/ambil pesan), `ukuran_*_byte` (ukuran pesan),
`total_jaringan_ms`, `total_end_to_end_ms`, serta penggunaan CPU/RAM per entitas
(`*_pengirim`, `*_cloud`, `*_trc`).

## E. Setelah selesai

Di portal Azure, buka VM → **Stop** supaya kredit tidak terus terpakai.
Jalankan lagi (**Start**) saat demo; IP publik bisa berubah, jadi periksa lagi
dan sesuaikan `DOMAIN` serta `CLOUD_SERVER_URL`.