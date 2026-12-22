import json
import time
from dataclasses import replace

from fastapi import Depends, FastAPI, HTTPException, Request

from benchmark import metrics
from crypto import paillier
from entities.baseline import PaillierCloud
from entities.cloud_server import CloudServer
from services import common as cm

app = FastAPI(title="Cloud Server")
auth = [Depends(cm.require_api_key)]

SESSIONS: dict[str, dict] = {}   # dataset_id -> {"cloud": ..., "agg": {}, "trans": {}, "div": {}}


def session(dataset_id: str) -> dict:
    if dataset_id not in SESSIONS:
        raise HTTPException(404, f"Sesi {dataset_id} belum di-setup")
    return SESSIONS[dataset_id]


@app.get("/health")
def health():
    return {"status": "ok", "entitas": "cloud_server", "sesi_aktif": len(SESSIONS)}


@app.post("/setup", dependencies=auth)
async def setup(request: Request):
    """Dipanggil TRC: skema yang dipakai, ek, dan kunci publik yang dibutuhkan cloud."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    pub = cm.elgamal_pub_from_dict(d["elgamal_pub"])
    if d["skema"] == "usulan":
        cloud = CloudServer(cm.s2i(d["mac_ek"]), pub)
    else:
        cloud = PaillierCloud(paillier.PaillierPublicKey(cm.s2i(d["paillier_n"])), pub)
    SESSIONS[d["dataset_id"]] = {"skema": d["skema"], "cloud": cloud, "agg": {}, "trans": {}, "div": {}}
    return {"ok": True, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/batch", dependencies=auth)
async def store_batch(request: Request):
    """Langkah 5 (sisi cloud): menyimpan ciphertext dan tag dari Pengirim."""
    body = await request.body()
    t0 = time.perf_counter_ns()
    batch = cm.batch_from_dict(json.loads(body))
    session(batch.dataset_id)["cloud"].store(batch)
    return {"ok": True, "jumlah": len(batch.records), "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/agregasi", dependencies=auth)
async def additive_aggregation(request: Request):
    """
    Langkah 6: Additive Aggregation dan Eval. Hasilnya disimpan untuk diambil TRC.

    Jika "manipulasi" bernilai true (hanya untuk demonstrasi), Cloud Server mensimulasikan
    manipulasi hasil: 10% data terakhir (minimal satu) tidak ikut dijumlahkan, tetapi daftar
    label tetap dilaporkan lengkap. Pada skema usulan, TRC akan menolak hasil ini saat verifikasi MAC.
    """
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    s = session(d["dataset_id"])
    cloud = s["cloud"]
    key = (d["dataset_id"], d["column"])
    if key not in cloud._batches:
        raise HTTPException(404, "Ciphertext untuk kolom ini belum diterima dari Pengirim")
    timings: dict = {}
    manipulasi = bool(d.get("manipulasi"))
    full = cloud._batches[key]
    if manipulasi:
        cloud._batches[key] = replace(full, records=full.records[:-max(1, len(full.records) // 10)])
    try:
        with metrics.ResourceMonitor() as res:
            agg = cloud.additive_aggregation(d["dataset_id"], d["column"], timings=timings)
    finally:
        cloud._batches[key] = full
    if manipulasi:
        agg = replace(agg, record_ids=[r.record_id for r in full.records])
    s["agg"][d["column"]] = agg
    return {"ok": True, "manipulasi": manipulasi, "timings": timings, "resource": res.result,
            "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.get("/agregat", dependencies=auth)
def get_aggregate(dataset_id: str, column: str):
    """Diambil oleh TRC."""
    t0 = time.perf_counter_ns()
    agg = session(dataset_id)["agg"].get(column)
    if agg is None:
        raise HTTPException(404, "Agregat belum dihitung")
    return {"agregat": cm.aggregate_to_dict(agg), "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/translasi", dependencies=auth)
async def receive_translated(request: Request):
    """Langkah 8 (sisi cloud): menerima ciphertext ElGamal pembilang dan penyebut dari TRC."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    session(d["dataset_id"])["trans"][d["translasi"]["column"]] = cm.translated_from_dict(d["translasi"])
    return {"ok": True, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/pembagian", dependencies=auth)
async def multiplicative_aggregation(request: Request):
    """Langkah 9: Multiplicative Aggregation. Hasilnya disimpan untuk diambil Penerima."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    s = session(d["dataset_id"])
    t = s["trans"].get(d["column"])
    if t is None:
        raise HTTPException(404, "Ciphertext ElGamal dari TRC belum diterima")
    timings: dict = {}
    s["div"][d["column"]] = s["cloud"].multiplicative_aggregation(t, timings=timings)
    return {"ok": True, "timings": timings, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.get("/hasil", dependencies=auth)
def get_division(dataset_id: str, column: str):
    """Diambil oleh Penerima."""
    t0 = time.perf_counter_ns()
    r = session(dataset_id)["div"].get(column)
    if r is None:
        raise HTTPException(404, "Pembagian belum dihitung")
    return {"hasil": cm.division_to_dict(r), "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.get("/status", dependencies=auth)
def status(dataset_id: str):
    """Untuk halaman web Cloud Server: jumlah ciphertext dan contoh potongannya."""
    s = session(dataset_id)
    out = {"skema": s["skema"], "kolom": {}}
    for (ds, col), batch in s["cloud"]._batches.items():
        contoh = [{"label": r.record_id, "ciphertext": cm.i2s(r.value_ct)[:24] + "...",
                   "tag": cm.i2s(r.value_tag)[:16] + "..." if r.value_tag else "-"}
                  for r in batch.records[:5]]
        out["kolom"][col] = {"jumlah": len(batch.records), "contoh": contoh,
                             "agregat": col in s["agg"], "pembagian": col in s["div"]}
    return out


@app.delete("/sesi/{dataset_id}", dependencies=auth)
def delete_session(dataset_id: str):
    """Membersihkan memori setelah satu ulangan selesai."""
    SESSIONS.pop(dataset_id, None)
    return {"ok": True}