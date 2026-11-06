"""
Layanan TRC (lingkungan lokal) — langkah 2, 7, dan 8.

2. Membangkitkan kunci FAHE2 dan kunci homomorphic MAC (atau kunci Paillier
   untuk skema pembanding), lalu memberikannya kepada Pengirim.
7. Mengambil agregat dari Cloud Server, memverifikasi tag dengan daftar label
   dari Pengirim (program P), lalu melakukan dekripsi menengah.
8. Mengenkripsi ulang S dan n dengan kunci publik ElGamal Penerima, lalu
   mengirimkannya ke Cloud Server.

Jalankan:  uvicorn services.trc.app:app --host 127.0.0.1 --port 8003
"""
import json
import time

from fastapi import FastAPI, HTTPException, Request

from benchmark import metrics
from entities.baseline import PaillierTRC
from entities.trc import TRC, EmptyDataError, VerificationError
from services import common as cm

app = FastAPI(title="TRC")
cloud = cm.Client(cm.CLOUD_SERVER_URL, cm.CLOUD_API_KEY)

SESSIONS: dict[str, dict] = {}   # dataset_id -> {"skema", "trc", "program": {kolom: [label]}, "log": []}


def session(dataset_id: str) -> dict:
    if dataset_id not in SESSIONS:
        raise HTTPException(404, f"Kunci untuk sesi {dataset_id} belum dibangkitkan")
    return SESSIONS[dataset_id]


def log(s: dict, text: str):
    s["log"].append(f"[{time.strftime('%H:%M:%S')}] {text}")


@app.get("/health")
def health():
    return {"status": "ok", "entitas": "trc"}


@app.post("/keygen")
async def keygen(request: Request):
    """Langkah 2: membangkitkan kunci sesuai skema."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    timings: dict = {}
    trc = TRC(timings=timings) if d["skema"] == "usulan" else PaillierTRC(timings=timings)
    s = {"skema": d["skema"], "trc": trc, "program": {}, "log": []}
    SESSIONS[d["dataset_id"]] = s
    log(s, f"Kunci {'FAHE2 dan MAC' if d['skema'] == 'usulan' else 'Paillier'} dibangkitkan")
    return {"ok": True, "timings": timings, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/kunci-publik-elgamal")
async def receive_elgamal_pub(request: Request):
    """Langkah 1 (sisi TRC): menerima kunci publik Penerima, lalu menyiapkan Cloud Server."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    s = session(d["dataset_id"])
    pub = cm.elgamal_pub_from_dict(d["elgamal_pub"])
    s["trc"].receive_elgamal_public_key(pub)
    log(s, "Kunci publik ElGamal diterima dari Penerima")

    setup = {"dataset_id": d["dataset_id"], "skema": s["skema"], "elgamal_pub": d["elgamal_pub"]}
    if s["skema"] == "usulan":
        setup["mac_ek"] = cm.i2s(s["trc"].mac_eval_key)        # ek = modulus P, bukan rahasia
    else:
        setup["paillier_n"] = cm.i2s(s["trc"].paillier_public_key.n)
    net: dict = {}
    cloud.call("POST", "/setup", setup, net=net, net_name="jaringan_setup_cloud")
    log(s, "Cloud Server disiapkan (ek dan kunci publik)")
    return {"ok": True, "net": net, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.get("/kunci-pengirim")
def keys_for_pengirim(dataset_id: str):
    """
    Langkah 2: kunci untuk Pengirim. Endpoint ini HANYA boleh dapat diakses dari
    jaringan lokal (TRC dijalankan dengan --host 127.0.0.1 atau di jaringan internal).
    """
    t0 = time.perf_counter_ns()
    s = session(dataset_id)
    if s["skema"] == "usulan":
        fkey, mkey = s["trc"].keys_for_pengirim()
        out = {"skema": "usulan", "fahe2": cm.fahe2_key_to_dict(fkey), "mac": cm.mac_key_to_dict(mkey)}
    else:
        out = {"skema": "pembanding", "paillier_n": cm.i2s(s["trc"].paillier_public_key.n)}
    log(s, "Kunci dikirim ke Pengirim")
    out["waktu_layanan_ms"] = cm.elapsed_ms(t0)
    return out


@app.post("/program")
async def receive_program(request: Request):
    """Daftar label yang SEHARUSNYA dijumlahkan, dikirim Pengirim: program P = (f+, l_1..l_n)."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    s = session(d["dataset_id"])
    s["program"][d["column"]] = d["record_ids"]
    log(s, f"Daftar {len(d['record_ids'])} label untuk {d['column']} diterima dari Pengirim")
    return {"ok": True, "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.post("/verifikasi-translasi")
async def verify_and_translate(request: Request):
    """Langkah 7 dan 8."""
    d = json.loads(await request.body())
    t0 = time.perf_counter_ns()
    s = session(d["dataset_id"])
    column = d["column"]
    net: dict = {}
    size: dict = {}
    data = cloud.call("GET", f"/agregat?dataset_id={d['dataset_id']}&column={column}",
                      net=net, net_name="jaringan_ambil_agregat", size=size)
    agg = cm.aggregate_from_dict(data["agregat"])
    log(s, f"Agregat {column} diambil dari Cloud Server")

    timings: dict = {}
    with metrics.ResourceMonitor() as res:
        try:
            if s["skema"] == "usulan":
                expected = s["program"].get(column)
                if expected is None:
                    raise HTTPException(409, "Daftar label dari Pengirim belum diterima")
                translated = s["trc"].verify_and_translate(agg, expected, timings=timings)
                log(s, "Tag agregat VALID")
            else:
                translated = s["trc"].translate(agg, timings=timings)
        except VerificationError as e:
            log(s, "Tag agregat TIDAK VALID, proses dihentikan")
            raise HTTPException(409, str(e))
        except EmptyDataError as e:
            log(s, str(e))
            raise HTTPException(422, str(e))

    cloud.call("POST", "/translasi", {"dataset_id": d["dataset_id"],
                                      "translasi": cm.translated_to_dict(translated)},
               net=net, net_name="jaringan_kirim_translasi", size=size)
    log(s, "Ciphertext ElGamal (a1, b1) dan (a2, b2) dikirim ke Cloud Server")
    ukuran = sum(len(metrics.int_to_bytes(v)) for v in translated.c_sum)
    return {"ok": True, "valid": True, "timings": timings, "net": net, "size": size,
            "resource": res.result, "ukuran_ct_elgamal_byte": ukuran,
            "waktu_layanan_ms": cm.elapsed_ms(t0)}


@app.get("/status")
def status(dataset_id: str):
    s = session(dataset_id)
    return {"skema": s["skema"], "kunci_elgamal_diterima": s["trc"]._elgamal_pub is not None,
            "program": {k: len(v) for k, v in s["program"].items()}, "log": s["log"][-20:]}


@app.delete("/sesi/{dataset_id}")
def delete_session(dataset_id: str):
    SESSIONS.pop(dataset_id, None)
    return {"ok": True}