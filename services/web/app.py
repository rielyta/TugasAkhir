import csv
import threading
import time
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from benchmark import dataset
from services import common as cm

ROOT = Path(__file__).resolve().parents[2]
STATIC = Path(__file__).resolve().parent / "static"
UPLOAD_DIR = ROOT / "dataset" / "uploads"
RESULTS_CLOUD = ROOT / "benchmark" / "results_cloud"
COLUMNS = dataset.CLINICAL_COLUMNS

app = FastAPI(title="Web Demonstrasi FAHE2 dan ElGamal")
app.mount("/static", StaticFiles(directory=STATIC), name="static")
if (RESULTS_CLOUD / "bab4").exists():
    app.mount("/hasil", StaticFiles(directory=RESULTS_CLOUD / "bab4"), name="hasil")

C = {"pengirim": cm.Client(cm.PENGIRIM_URL), "trc": cm.Client(cm.TRC_URL),
     "penerima": cm.Client(cm.PENERIMA_URL), "cloud": cm.Client(cm.CLOUD_SERVER_URL, cm.CLOUD_API_KEY)}

STATE = {"dataset_id": None, "skema": "usulan", "sumber": None}
BENCH = {"berjalan": False, "selesai": 0, "total": 0, "baris": [], "galat": None}


def call(name: str, method: str, path: str, payload: dict | None = None) -> dict:
    """Meneruskan perintah ke satu layanan; pesan galat dibuat mudah dibaca di browser."""
    try:
        return C[name].call(method, path, payload)
    except RuntimeError as e:
        text = str(e)
        detail = text.split('"detail":"')[-1].rstrip('"}') if '"detail"' in text else text
        raise HTTPException(400, f"{name}: {detail}")
    except Exception as e:
        raise HTTPException(503, f"Layanan {name} tidak dapat dihubungi ({type(e).__name__}). "
                                 f"Pastikan layanan {name} sudah dijalankan.")


def need_session() -> str:
    if not STATE["dataset_id"]:
        raise HTTPException(400, "Buat sesi baru terlebih dahulu (tombol Sesi Baru di atas).")
    return STATE["dataset_id"]


def short(s: str, head: int = 12, tail: int = 6) -> str:
    return s if len(s) <= head + tail + 3 else f"{s[:head]}...{s[-tail:]}"


# ------------------------------------------------------------------ halaman dan sesi
@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/sesi")
def get_session():
    status = {}
    for name, client in C.items():
        try:
            client.call("GET", "/health")
            status[name] = True
        except Exception:
            status[name] = False
    return {**STATE, "layanan": status, "cloud_url": cm.CLOUD_SERVER_URL}


@app.post("/api/sesi")
async def new_session(request: Request):
    d = await request.json()
    skema = d.get("skema", "usulan")
    if skema not in ("usulan", "pembanding"):
        raise HTTPException(400, "Skema tidak dikenal")
    old = STATE["dataset_id"]
    if old:
        for name in C:
            try:
                C[name].call("DELETE", f"/sesi/{old}")
            except Exception:
                pass
    STATE.update(dataset_id=f"demo|{skema}|{int(time.time())}", skema=skema)
    return STATE


# ------------------------------------------------------------------ Penerima
@app.post("/api/penerima/keygen")
def penerima_keygen():
    ds = need_session()
    r = call("penerima", "POST", "/keygen", {"dataset_id": ds})
    return {"ok": True, "waktu_ms": sum(r["timings"].values()), "status": penerima_status()}


@app.post("/api/penerima/kirim-kunci")
def penerima_send_key():
    ds = need_session()
    call("penerima", "POST", "/kirim-kunci", {"dataset_id": ds})
    return {"ok": True}


@app.post("/api/penerima/dekripsi")
async def penerima_decrypt(request: Request):
    ds = need_session()
    column = (await request.json())["column"]
    r = call("penerima", "POST", "/dekripsi", {"dataset_id": ds, "column": column})
    records = dataset.load_patients(STATE["sumber"]) if STATE["sumber"] else dataset.load_patients()
    asli = dataset.plaintext_average(records, column)
    return {"ok": True, "kolom": column, "pecahan": r["pecahan"], "rata_rata": r["rata_rata"],
            "rata_asli": asli, "selisih": r["rata_rata"] - asli,
            "waktu_ms": sum(r["timings"].values()),
            "jaringan_ms": sum(r["net"].values())}


@app.get("/api/penerima/status")
def penerima_status():
    ds = need_session()
    try:
        return C["penerima"].call("GET", f"/status?dataset_id={ds}")
    except Exception:
        return {"kunci_publik": None, "hasil": {}}


# ------------------------------------------------------------------ TRC
@app.post("/api/trc/keygen")
def trc_keygen():
    ds = need_session()
    r = call("trc", "POST", "/keygen", {"dataset_id": ds, "skema": STATE["skema"]})
    return {"ok": True, "waktu_ms": sum(r["timings"].values())}


@app.post("/api/trc/kirim-pengirim")
def trc_send_to_pengirim():
    ds = need_session()
    call("pengirim", "POST", "/ambil-kunci", {"dataset_id": ds})
    return {"ok": True}


@app.get("/api/trc/agregat")
def trc_aggregate(column: str):
    ds = need_session()
    a = call("cloud", "GET", f"/agregat?dataset_id={ds}&column={column}")["agregat"]
    return {"kolom": column, "c_add": short(a["c_add"]), "c_jml": short(a["c_jml"]),
            "tag_add": short(a["tag_add"]), "tag_jml": short(a["tag_jml"]),
            "jumlah_label": len(a["record_ids"])}


@app.post("/api/trc/verifikasi")
async def trc_verify(request: Request):
    ds = need_session()
    column = (await request.json())["column"]
    try:
        r = C["trc"].call("POST", "/verifikasi-translasi", {"dataset_id": ds, "column": column})
    except RuntimeError as e:
        text = str(e)
        if "(409)" in text:
            return {"ok": False, "valid": False, "pesan": "Tag agregat TIDAK VALID. Hasil dari Cloud Server ditolak."}
        if "(422)" in text:
            return {"ok": False, "valid": True, "pesan": "Tidak ada data terisi (n = 0). Proses dihentikan."}
        raise HTTPException(400, f"trc: {text}")
    except Exception as e:
        raise HTTPException(503, f"Layanan TRC tidak dapat dihubungi ({type(e).__name__}).")
    t = r["translasi"]
    return {"ok": True, "valid": True, "skema": STATE["skema"],
            "a1": short(t["c_sum"][0]), "b1": short(t["c_sum"][1]),
            "a2": short(t["c_count"][0]), "b2": short(t["c_count"][1]),
            "waktu_ms": sum(r["timings"].values()), "jaringan_ms": sum(r["net"].values())}


@app.get("/api/trc/status")
def trc_status():
    ds = need_session()
    try:
        return C["trc"].call("GET", f"/status?dataset_id={ds}")
    except Exception:
        return {"log": [], "kunci_elgamal_diterima": False, "program": {}}


# ------------------------------------------------------------------ Pengirim
def preview(path: str | None) -> dict:
    records = dataset.load_patients(path) if path else dataset.load_patients()
    cols = ["uniquepid", "gender", "ethnicity"] + COLUMNS
    return {"info": dataset.describe(records),
            "kolom": cols,
            "baris": [[r.get(c) if r.get(c) is not None else "(kosong)" for c in cols] for r in records[:8]]}


@app.post("/api/pengirim/unggah")
async def pengirim_upload(file: UploadFile = File(...)):
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    name = Path(file.filename or "data.csv").name
    if not name.lower().endswith(".csv"):
        raise HTTPException(400, "File harus berformat CSV")
    path = UPLOAD_DIR / name
    path.write_bytes(await file.read())
    try:
        p = preview(str(path))
    except Exception as e:
        raise HTTPException(400, f"CSV tidak dapat dibaca: {e}")
    call("pengirim", "POST", "/muat-data", {"path": str(path)})
    STATE["sumber"] = str(path)
    return {"ok": True, "nama": name, **p}


@app.post("/api/pengirim/muat-bawaan")
def pengirim_load_default():
    call("pengirim", "POST", "/muat-data", {})
    STATE["sumber"] = None
    return {"ok": True, "nama": "patient.csv (eICU Demo)", **preview(None)}


@app.post("/api/pengirim/kirim")
async def pengirim_send(request: Request):
    ds = need_session()
    sigma = str((await request.json()).get("sigma", "100"))
    out = []
    for column in COLUMNS:
        r = call("pengirim", "POST", "/enkripsi-kirim", {"dataset_id": ds, "column": column, "sigma": sigma})
        out.append({"kolom": column, "jumlah": r["jumlah"], "waktu_ms": sum(r["timings"].values()),
                    "jaringan_ms": sum(r["net"].values()),
                    "ukuran_mb": sum(r["size"].values()) / 1_000_000,
                    "entropi": r["info"]["entropy_aditif"]})
    st = C["pengirim"].call("GET", f"/status?dataset_id={ds}")
    return {"ok": True, "kolom": out, "contoh": st.get("hasil", {})}


# ------------------------------------------------------------------ Cloud Server
@app.get("/api/cloud/status")
def cloud_status():
    ds = need_session()
    try:
        return C["cloud"].call("GET", f"/status?dataset_id={ds}")
    except Exception:
        return {"kolom": {}}


@app.post("/api/cloud/agregasi")
async def cloud_aggregate(request: Request):
    ds = need_session()
    d = await request.json()
    r = call("cloud", "POST", "/agregasi", {"dataset_id": ds, "column": d["column"],
                                            "manipulasi": bool(d.get("manipulasi"))})
    agg = trc_aggregate(d["column"])
    return {"ok": True, "manipulasi": r["manipulasi"], "waktu_ms": sum(r["timings"].values()), **agg}


@app.post("/api/cloud/pembagian")
async def cloud_divide(request: Request):
    ds = need_session()
    column = (await request.json())["column"]
    r = call("cloud", "POST", "/pembagian", {"dataset_id": ds, "column": column})
    h = call("cloud", "GET", f"/hasil?dataset_id={ds}&column={column}")["hasil"]
    return {"ok": True, "kolom": column, "div_a": short(h["div"][0]), "div_b": short(h["div"][1]),
            "waktu_ms": sum(r["timings"].values())}


# ------------------------------------------------------------------ Benchmark
@app.get("/api/benchmark/hasil")
def benchmark_results():
    table = RESULTS_CLOUD / "bab4" / "tabel_bab4.csv"
    rows = []
    if table.exists():
        with open(table, encoding="utf-8-sig") as f:
            rows = list(csv.reader(f, delimiter=";"))
    images = sorted(p.name for p in (RESULTS_CLOUD / "bab4").glob("gambar_*.png")) if (RESULTS_CLOUD / "bab4").exists() else []
    return {"tabel": rows, "gambar": images}


def _run_benchmark(skema_list: list[str], reps: int, limit: int, sigma: str):
    from benchmark import run_network as rn
    rn.save_histogram = lambda *a, **k: None       # jangan menimpa histogram hasil pengujian resmi
    try:
        C["pengirim"].call("POST", "/muat-data", {"limit": limit})
        records = dataset.load_patients(limit=limit)
        for skema in skema_list:
            for rep in range(reps):
                rows = rn.run_one_repetition(C, skema, records, COLUMNS, sigma, rep)
                for r in rows:
                    BENCH["baris"].append({
                        "skema": skema, "ulangan": rep + 1, "kolom": r["kolom"],
                        "total_proses_ms": r["total_proses_ms"], "total_jaringan_ms": r["total_jaringan_ms"],
                        "enkripsi_aditif": r["enkripsi_aditif"], "rata_enkripsi": r["rata_enkripsi"],
                        "rata_asli": r["rata_asli"]})
                BENCH["selesai"] += 1
    except Exception as e:
        BENCH["galat"] = str(e)[:300]
    finally:
        BENCH["berjalan"] = False
        try:                                       # kembalikan data Pengirim seperti sebelumnya
            C["pengirim"].call("POST", "/muat-data", {"path": STATE["sumber"]} if STATE["sumber"] else {})
        except Exception:
            pass


@app.post("/api/benchmark/jalankan")
async def benchmark_run(request: Request):
    if BENCH["berjalan"]:
        raise HTTPException(409, "Pengujian masih berjalan")
    d = await request.json()
    skema = d.get("skema", "keduanya")
    skema_list = ["usulan", "pembanding"] if skema == "keduanya" else [skema]
    reps = max(1, min(int(d.get("ulangan", 2)), 20))
    limit = max(10, min(int(d.get("jumlah_data", 100)), 2520))
    BENCH.update(berjalan=True, selesai=0, total=reps * len(skema_list), baris=[], galat=None)
    threading.Thread(target=_run_benchmark, args=(skema_list, reps, limit, str(d.get("sigma", "100"))),
                     daemon=True).start()
    return {"ok": True}


@app.get("/api/benchmark/progres")
def benchmark_progress():
    return BENCH