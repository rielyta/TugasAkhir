# Catatan Arsitektur

## Parameter kriptografi (standar keamanan setara ~128-bit)

| Skema | Parameter |
|---|---|
| AES-256 | Kunci 256-bit, mode CBC — untuk data identitas statis |
| Paillier (baseline) | Modulus N = 3072-bit (ciphertext mod N² = 6144-bit) |
| FAHE2 (usulan) | λ=128, \|mmax\|=64 bit, α=33 → ρ=225 bit, η=258 bit, γ≈31.359 bit |
| ElGamal (usulan) | Modulus prima p = 3072-bit |

Rujukan turunan parameter FAHE2: Cominetti & Simplicio (2020), rumus KeyGen FAHE2
(ρ = λ + α + |mmax|, η = ρ + α, γ = (ρ/log₂ρ)·(η−ρ)²) — sudah diverifikasi cocok
dengan angka di atas.

## Alur data 6 tahap

1. Key Generation — TRC bangkitkan Kfahe (ke IS) dan kunci ElGamal (privat x hanya di Researcher)
2. Quantization & Encryption — IS enkripsi (AES-256 identitas, FAHE2 numerik)
3. Additive Aggregation — CS jumlahkan ciphertext FAHE2 (cadd = c1 + c2)
4. Intermediate Decryption & Translation — TRC: dekripsi FAHE2 → enkripsi ulang ElGamal
5. Multiplicative Aggregation — CS eksekusi pembagian homomorfik ElGamal (invers modular)
6. Final Decryption — Researcher dekripsi ElGamal + de-kuantisasi ke desimal

## Keputusan penempatan (dimensi cloud computing)

- IS, TRC, Researcher: container lokal, jaringan terisolasi per pasangan komunikasi
- Cloud Server: di-deploy ke satu instance cloud publik terpisah (rencana utama)
- Fallback jika deployment cloud bermasalah: injeksi latensi buatan
  (`asyncio.sleep()` berbasis distribusi latensi yang diukur sekali dari VM asli)

## Dataset

Sumber: `EHR_Dataset.csv` (Kaggle, skema mirip eICU-CRD).
**Perlu diverifikasi sebelum dipakai**: lisensi & provenance di halaman Kaggle-nya.
Kolom non-klinis (`search_query`, `permission_level`, `access_hash`,
`relevance_score`, `clinical_text`) dikecualikan dari eksperimen — bukan bagian
skema klinis asli.

Kolom numerik target: `age`, `admissionheight`, `admissionweight`, `dischargeweight`.
Missing values: keputusan cleaning (drop vs impute) — TODO, isi setelah dataset
final diverifikasi.

## Metrik evaluasi (lihat `benchmark/metrics.py`)

1. Processing time (ms) per tahap
2. Operational throughput (operasi/detik)
3. Ciphertext expansion (rasio ukuran vs plaintext)
4. Resource usage (RAM, CPU)
5. Shannon entropy & histogram ciphertext
6. MSE (target 0.0) — akurasi hasil de-kuantisasi
