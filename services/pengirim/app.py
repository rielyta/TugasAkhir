"""
Layanan PENGIRIM (lingkungan lokal) — langkah 3, 4, dan 5.

3. Mengenkripsi data identitas statis dengan AES-256.
4. Kuantisasi probabilistik dan penanda keberadaan data (0/1).
5. Enkripsi FAHE2 (atau Paillier untuk pembanding), membuat tag MAC, lalu
   mengirim ciphertext dan tag ke Cloud Server. Daftar label data yang
   dikirim juga diberikan ke TRC sebagai acuan verifikasi (program P).

Jalankan:  uvicorn services.pengirim.app:app --host 127.0.0.1 --port 8001
"""
import json
import statistics
import time

from fastapi import FastAPI, HTTPException, Request

from benchmark import dataset, metrics
from crypto import paillier
from entities.baseline import PaillierPengirim
from entities.pengirim import Pengirim
from services import common as cm

app = FastAPI(title="Pengirim")
cloud = cm.Client(cm.CLOUD_SERVER_URL, cm.CLOUD_API_KEY)
trc = cm.Client(cm.TRC_URL)

STATE = {"records": None, "sumber": None}
SESSIONS: dict[str, dict] = {}   # dataset_id -> {"pengirim": ..., "hasil": {}}


def session(dataset_id: str) -> dict:
    if dataset_id not in SESSIONS:
        raise HTTPException(404, f"Kunci untuk sesi {dataset_id} belum diambil dari TRC")
    return SESSIONS[dataset_id]


@app.get("/health")
def health():
    return {"status": "ok", "entitas": "pengirim"}


@app.post("/muat-data")
async def load_data(request: Request):
    """Memuat tabel patient eICU (bawaan) atau file CSV lain dengan kolom yang sama."""
    d = json.loads(await request.body() or b"{}")
    path = d.get("path") or str(dataset.DEFAULT_PATH)
    STATE["records"] = dataset.load_patients(path, d.get("limit"))
    STATE["sumber"] = path
    return {"ok": True, **dataset.describe(STATE["records"])}


@app.post("/ambil-kunci")
async def fetch_keys(request: Request):
    """Langkah 2 (sisi Pengirim): mengambil kunci dari TRC lewat jaringan lokal."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    net: dict = {}
    k = trc.call("GET", f"/kunci-pengirim?dataset_id={d['dataset_id']}", net=net,
                 net_name="jaringan_kunci_trc_pengirim")
    if k["skema"] == "usulan":
        p = Pengirim(cm.fahe2_key_from_dict(k["fahe2"]), cm.mac_key_from_dict(k["mac"]))
    else:
        p = PaillierPengirim(paillier.PaillierPublicKey(cm.s2i(k["paillier_n"])))
    SESSIONS[d["dataset_id"]] = {"pengirim": p, "skema": k["skema"], "hasil": {}}
    return {"ok": True, "net": net, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/enkripsi-kirim")
async def encrypt_and_send(request: Request):
    """Langkah 3 sampai 5 untuk satu kolom klinis."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    if STATE["records"] is None:
        STATE["records"] = dataset.load_patients()
    records = STATE["records"]
    s = session(d["dataset_id"])

    timings: dict = {}
    with metrics.ResourceMonitor() as res:
        batch = s["pengirim"].prepare_batch(records, d["column"], d["sigma"], d["dataset_id"], timings=timings)

    net: dict = {}
    size: dict = {}
    cloud.call("POST", "/batch", cm.batch_to_dict(batch), net=net, net_name="jaringan_kirim_batch", size=size)
    if s["skema"] == "usulan":
        trc.call("POST", "/program", {"dataset_id": d["dataset_id"], "column": d["column"],
                                      "record_ids": [r.record_id for r in batch.records]},
                 net=net, net_name="jaringan_program_trc")

    # metrik yang hanya bisa dihitung di sisi Pengirim
    additive_bytes = b"".join(metrics.int_to_bytes(r.value_ct) for r in batch.records)
    identity_plain = [len(json.dumps({c: r.get(c) for c in ("uniquepid", "gender", "ethnicity")}).encode())
                      for r in records]
    info = {
        "ukuran_ct_aditif_byte": statistics.mean(len(metrics.int_to_bytes(r.value_ct)) for r in batch.records),
        "expansion_aes": statistics.mean(len(r.identity_ct) for r in batch.records) / statistics.mean(identity_plain),
        "entropy_aditif": metrics.shannon_entropy(additive_bytes),
        "histogram": metrics.byte_histogram(additive_bytes),
    }
    s["hasil"][d["column"]] = {"jumlah": len(batch.records),
                               "contoh": [{"label": r.record_id,
                                           "aes": cm.b2s(r.identity_ct)[:20] + "...",
                                           "aditif": cm.i2s(r.value_ct)[:20] + "...",
                                           "tag": cm.i2s(r.value_tag)[:16] + "..." if r.value_tag else "-"}
                                          for r in batch.records[:5]]}
    return {"ok": True, "jumlah": len(batch.records), "timings": timings, "net": net, "size": size,
            "resource": res.result, "info": info, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.get("/status")
def status(dataset_id: str | None = None):
    out = {"data": dataset.describe(STATE["records"]) if STATE["records"] else None}
    if dataset_id and dataset_id in SESSIONS:
        out["skema"] = SESSIONS[dataset_id]["skema"]
        out["hasil"] = SESSIONS[dataset_id]["hasil"]
    return out


@app.delete("/sesi/{dataset_id}")
def delete_session(dataset_id: str):
    SESSIONS.pop(dataset_id, None)
    return {"ok": True}