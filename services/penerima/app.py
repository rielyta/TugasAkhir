"""
Layanan PENERIMA (lingkungan lokal) — langkah 1 dan 10.

1.  Membangkitkan pasangan kunci ElGamal dan mengirim HANYA kunci publiknya ke TRC.
10. Mengambil (DIV_a, DIV_b) dari Cloud Server, mendekripsinya, melakukan
    rational reconstruction (MEEA), lalu dekuantisasi.

Jalankan:  uvicorn services.penerima.app:app --host 127.0.0.1 --port 8004
"""
import json
import time

from fastapi import FastAPI, HTTPException, Request

from entities.penerima import Penerima
from services import common as cm

app = FastAPI(title="Penerima")
cloud = cm.Client(cm.CLOUD_SERVER_URL, cm.CLOUD_API_KEY)
trc = cm.Client(cm.TRC_URL)

SESSIONS: dict[str, dict] = {}   # dataset_id -> {"penerima": Penerima, "hasil": {}}


def session(dataset_id: str) -> dict:
    if dataset_id not in SESSIONS:
        raise HTTPException(404, f"Kunci untuk sesi {dataset_id} belum dibangkitkan")
    return SESSIONS[dataset_id]


@app.get("/health")
def health():
    return {"status": "ok", "entitas": "penerima"}


@app.post("/keygen")
async def keygen(request: Request):
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    timings: dict = {}
    SESSIONS[d["dataset_id"]] = {"penerima": Penerima(timings=timings), "hasil": {}}
    return {"ok": True, "timings": timings, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/kirim-kunci")
async def send_public_key(request: Request):
    """Hanya kunci publik (p, q, g, h) yang keluar dari Penerima."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    pub = session(d["dataset_id"])["penerima"].public_key
    net: dict = {}
    resp = trc.call("POST", "/kunci-publik-elgamal",
                    {"dataset_id": d["dataset_id"], "elgamal_pub": cm.elgamal_pub_to_dict(pub)},
                    net=net, net_name="jaringan_kunci_penerima_trc")
    net.update(resp.get("net", {}))
    return {"ok": True, "net": net, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/dekripsi")
async def decrypt(request: Request):
    """Langkah 10."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    s = session(d["dataset_id"])
    net: dict = {}
    size: dict = {}
    data = cloud.call("GET", f"/hasil?dataset_id={d['dataset_id']}&column={d['column']}",
                      net=net, net_name="jaringan_ambil_hasil", size=size)
    result = cm.division_from_dict(data["hasil"])
    timings: dict = {}
    fraction, average = s["penerima"].decrypt_average(result, timings=timings)
    s["hasil"][d["column"]] = {"S/n": f"{fraction.numerator}/{fraction.denominator}", "rata_rata": average}
    return {"ok": True, "rata_rata": average, "pecahan": s["hasil"][d["column"]]["S/n"],
            "timings": timings, "net": net, "size": size, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.get("/status")
def status(dataset_id: str):
    s = session(dataset_id)
    pub = s["penerima"].public_key
    return {"kunci_publik": {"p_bit": pub.p.bit_length(), "g": pub.g, "h": cm.i2s(pub.h)[:24] + "..."},
            "hasil": s["hasil"]}


@app.delete("/sesi/{dataset_id}")
def delete_session(dataset_id: str):
    SESSIONS.pop(dataset_id, None)
    return {"ok": True}