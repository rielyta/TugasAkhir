# Menjalankan layanan lokal (Pengirim, TRC, Penerima) di Windows, masing-masing di jendela sendiri.
# Jalankan dari folder proyek:   powershell -ExecutionPolicy Bypass -File .\jalankan_lokal.ps1
# Tambahkan  -DenganCloud  untuk ikut menjalankan Cloud Server di laptop (uji coba tanpa VM).
param([switch]$DenganCloud)

$layanan = @(
    @{ nama = "pengirim"; port = 8001 },
    @{ nama = "trc";      port = 8003 },
    @{ nama = "penerima"; port = 8004 }
)
if ($DenganCloud) { $layanan += @{ nama = "cloud_server"; port = 8002 } }

foreach ($l in $layanan) {
    $cmd = "python -m uvicorn services.$($l.nama).app:app --host 127.0.0.1 --port $($l.port)"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "`$host.UI.RawUI.WindowTitle='$($l.nama)'; cd '$PWD'; $cmd"
    Write-Host "$($l.nama) dijalankan di http://127.0.0.1:$($l.port)"
}