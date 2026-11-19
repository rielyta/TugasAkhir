# Catatan Arsitektur

Skema kriptografi homomorfik FAHE2 dan ElGamal untuk pengamanan data rekam medis
pada infrastruktur cloud. Dokumen ini merangkum rancangan yang dipakai di kode dan
di skripsi (Bab 3). Jika ada perbedaan, yang berlaku adalah isi skripsi.

## Entitas

| Entitas | Lokasi | Kunci yang dipegang | Kode |
|---|---|---|---|
| Pengirim | laptop (lokal) | kunci AES-256, kunci FAHE2, kunci MAC | `entities/pengirim.py`, `services/pengirim/` (port 8001) |
| Cloud Server | VM Azure (cloud publik) | tidak ada kunci rahasia; hanya ek (modulus MAC) dan kunci publik | `entities/cloud_server.py`, `services/cloud_server/` (port 8002) |
| TRC | laptop (lokal) | kunci FAHE2, kunci MAC, kunci publik ElGamal | `entities/trc.py`, `services/trc/` (port 8003) |
| Penerima | laptop (lokal) | kunci privat ElGamal x | `entities/penerima.py`, `services/penerima/` (port 8004) |

Halaman web demonstrasi ada di `services/web/` (port 8000). Halaman ini hanya
meneruskan perintah ke keempat layanan dan tidak memegang kunci apa pun.

## Parameter kriptografi

| Skema | Parameter |
|---|---|
| AES-256 | kunci 256 bit, mode CBC, untuk data identitas statis (uniquepid, gender, ethnicity) |
| FAHE2 (usulan) | lambda = 128, \|mmax\| = 64 bit, alpha = 33, rho = 225 bit, eta = 258 bit, ciphertext sekitar 31.359 bit (3.920 byte) |
| ElGamal | safe prime 3072 bit dari RFC 3526, g = 4, pesan dipetakan ke subgrup G |
| Homomorphic MAC | modulus P = 2^255 - 19, r = HMAC-SHA256(kunci, Delta \| label), tag = k * c + r mod P |
| Paillier (pembanding) | modulus n = 3072 bit, ciphertext mod n^2 (6144 bit) |

Turunan parameter FAHE2 mengikuti Cominetti dan Simplicio (2020):
rho = lambda + alpha + |mmax|, eta = rho + alpha, gamma = (rho / log2 rho) * (eta - rho)^2.

## Alur sistem (10 langkah, sesuai subbab 3.2.5)

1. Penerima membangkitkan pasangan kunci ElGamal dan mengirim kunci publiknya ke TRC.
2. TRC membangkitkan kunci FAHE2 dan kunci MAC, lalu memberikannya kepada Pengirim.
3. Pengirim mengenkripsi data identitas dengan AES-256.
4. Pengirim melakukan kuantisasi probabilistik (faktor skala sigma) dan memberi penanda
   0 untuk data kosong atau 1 untuk data terisi.
5. Pengirim mengenkripsi nilai dan penanda dengan FAHE2, membuat tag MAC, lalu
   mengirimkannya ke Cloud Server. Daftar label data dikirim ke TRC sebagai acuan verifikasi.
6. Cloud Server melakukan Additive Aggregation dan Eval atas tag.
7. TRC memverifikasi tag agregat. Jika tidak valid, proses berhenti. Jika valid, TRC
   melakukan dekripsi menengah untuk memperoleh total nilai S dan jumlah data n.
   Jika n = 0, proses berhenti.
8. TRC mengenkripsi ulang S dan n dengan kunci publik ElGamal, lalu mengirimkannya ke
   Cloud Server.
9. Cloud Server melakukan Multiplicative Aggregation (DIV_a = a1 * a2^-1, DIV_b = b1 * b2^-1).
10. Penerima mendekripsi hasil pembagian, melakukan rational reconstruction (MEEA),
    lalu dekuantisasi untuk memperoleh nilai rata-rata.

Label data dibentuk dari nama kolom, jenis ciphertext (nilai atau penanda), dan
patientunitstayid, misalnya `admissionheight|nilai|839554`. Label bersifat publik;
yang menjamin tag tidak dapat dipalsukan adalah kunci MAC.

## Penempatan dan komunikasi

- Pengirim, TRC, dan Penerima berjalan di laptop. Cloud Server berjalan di VM Azure
  Standard_B2ats_v2 (2 vCPU, 1 GiB RAM, Ubuntu 24.04, region Malaysia West) di dalam
  Docker, dengan Caddy sebagai HTTPS (alamat `https://<ip>.sslip.io`).
- Laptop berada di balik NAT, sehingga Cloud Server tidak pernah menghubungi laptop.
  TRC mengambil agregat dari Cloud Server dan Penerima mengambil hasil pembagian
  (pola tarik).
- Setiap permintaan ke Cloud Server memakai kunci API (header `X-API-Key`).
- Pesan dikirim sebagai JSON; bilangan besar ditulis dalam base64.
- Panduan deploy: `docs/deploy.md`.

## Dataset

eICU Collaborative Research Database Demo v2.0.1 (Johnson et al., 2021), tabel
`patient` (`dataset/raw/patient.csv`, 2.520 baris).

- Data identitas statis (AES-256): uniquepid, gender, ethnicity
- Label data MAC: patientunitstayid (tidak dienkripsi)
- Data klinis numerik (FAHE2): admissionheight, admissionweight
- Data kosong tidak dihapus; nilainya 0 dengan penanda 0 (admissionheight 69 kosong,
  admissionweight 198 kosong)

## Pengujian

- `benchmark/run_experiments.py`: satu proses, waktu komputasi murni
  (hasil di `benchmark/results/`, sigma 100 dan 10).
- `benchmark/run_network.py`: keempat entitas sebagai layanan terpisah dengan
  Cloud Server di Azure (hasil di `benchmark/results_cloud/`, sigma 100).
- Masing-masing 100 ulangan untuk skema usulan dan skema pembanding Paillier dan ElGamal.
  Pembanding memakai arsitektur yang sama tanpa homomorphic MAC.
- `benchmark/plot_results.py`: grafik dan tabel Bab 4 (`bab4/` di masing-masing folder hasil).

## Metrik evaluasi (`benchmark/metrics.py`)

1. Processing time (ms) per tahap
2. Throughput (operasi per detik)
3. Ciphertext expansion (ukuran ciphertext dibanding plaintext)
4. Resource usage (CPU dan RAM, per entitas pada pengujian lewat jaringan)
5. Shannon entropy dan histogram byte ciphertext
6. MSE antara rata-rata hasil dekripsi dan rata-rata data asli
7. Kompleksitas algoritma (notasi Big Theta), dianalisis secara teoretis di Bab 4