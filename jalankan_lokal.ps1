param([switch]$DenganCloud)

$layanan = @(
    @{ nama = "pengirim"; port = 8001 },
    @{ nama = "trc";      port = 8003 },
    @{ nama = "penerima"; port = 8004 }
)
if ($DenganCloud) { $layanan += @{ nama = "cloud_server"; port = 8002 } }
$layanan += @{ nama = "web"; port = 8000 }

foreach ($l in $layanan) {
    $cmd = "python -m uvicorn services.$($l.nama).app:app --host 127.0.0.1 --port $($l.port)"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "`$host.UI.RawUI.WindowTitle='$($l.nama)'; cd '$PWD'; $cmd"
    Write-Host "$($l.nama) dijalankan di http://127.0.0.1:$($l.port)"
}
Write-Host ""
Write-Host "Buka http://127.0.0.1:8000 di browser."