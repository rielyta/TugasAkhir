"""
Bagian yang dipakai bersama oleh keempat layanan (Pengirim, Cloud Server, TRC, Penerima).

1. Konversi pesan antarentitas (dataclass di entities/messages.py) ke JSON dan sebaliknya.
   Bilangan bulat besar (ciphertext ratusan sampai puluhan ribu bit) dikirim sebagai
   teks base64 agar ringkas dan tidak terpotong oleh parser JSON.
2. Klien HTTP untuk memanggil layanan lain. Setiap pemanggilan mencatat lama
   perjalanan pesan (waktu jaringan) dan ukuran pesan yang dikirim.
3. Kunci API sederhana untuk Cloud Server, karena layanan ini terbuka di internet.
"""
import base64
import json
import os
import time

import httpx
from fastapi import Header, HTTPException

try:                                    # membaca file .env di folder proyek, jika ada
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from crypto import elgamal, fahe2, mac
from entities.messages import (Aggregate, DivisionResult, EncryptedBatch,
                               EncryptedRecord, Translated)

# ------------------------------------------------------------------ alamat layanan
# Diisi lewat file .env (lihat .env.example). Nilai bawaan untuk menjalankan
# keempat layanan di satu komputer.
PENGIRIM_URL = os.getenv("PENGIRIM_URL", "http://localhost:8001")
CLOUD_SERVER_URL = os.getenv("CLOUD_SERVER_URL", "http://localhost:8002")
TRC_URL = os.getenv("TRC_URL", "http://localhost:8003")
PENERIMA_URL = os.getenv("PENERIMA_URL", "http://localhost:8004")
CLOUD_API_KEY = os.getenv("CLOUD_API_KEY", "ganti-dengan-kunci-acak")
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "600"))


# ------------------------------------------------------------------ bilangan besar
def i2s(n: int) -> str:
    """int -> base64. Tanda negatif tidak diperlukan karena semua nilai >= 0."""
    return base64.b64encode(n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")).decode()


def s2i(s: str) -> int:
    return int.from_bytes(base64.b64decode(s), "big")


def b2s(b: bytes) -> str:
    return base64.b64encode(b).decode()


def s2b(s: str) -> bytes:
    return base64.b64decode(s)


# ------------------------------------------------------------------ kunci
def elgamal_pub_to_dict(k: elgamal.ElGamalPublicKey) -> dict:
    return {"p": i2s(k.p), "q": i2s(k.q), "g": i2s(k.g), "h": i2s(k.h)}


def elgamal_pub_from_dict(d: dict) -> elgamal.ElGamalPublicKey:
    return elgamal.ElGamalPublicKey(p=s2i(d["p"]), q=s2i(d["q"]), g=s2i(d["g"]), h=s2i(d["h"]))


def fahe2_key_to_dict(k: fahe2.FAHE2Key) -> dict:
    return {"p": i2s(k.p), "X": i2s(k.X), "pos": k.pos, "mmax": k.mmax, "lam": k.lam, "alpha": k.alpha}


def fahe2_key_from_dict(d: dict) -> fahe2.FAHE2Key:
    return fahe2.FAHE2Key(p=s2i(d["p"]), X=s2i(d["X"]), pos=d["pos"], mmax=d["mmax"],
                          lam=d["lam"], alpha=d["alpha"])


def mac_key_to_dict(k: mac.MACKey) -> dict:
    return {"k": i2s(k.k), "modulus": i2s(k.modulus), "prf_key": b2s(k.prf_key)}


def mac_key_from_dict(d: dict) -> mac.MACKey:
    return mac.MACKey(k=s2i(d["k"]), modulus=s2i(d["modulus"]), prf_key=s2b(d["prf_key"]))


# ------------------------------------------------------------------ pesan
def batch_to_dict(b: EncryptedBatch) -> dict:
    return {"dataset_id": b.dataset_id, "column": b.column, "sigma": b.sigma,
            "records": [[r.record_id, b2s(r.identity_ct), i2s(r.value_ct), i2s(r.value_tag),
                         i2s(r.flag_ct), i2s(r.flag_tag)] for r in b.records]}


def batch_from_dict(d: dict) -> EncryptedBatch:
    b = EncryptedBatch(dataset_id=d["dataset_id"], column=d["column"], sigma=d["sigma"])
    b.records = [EncryptedRecord(rid, s2b(idc), s2i(vc), s2i(vt), s2i(fc), s2i(ft))
                 for rid, idc, vc, vt, fc, ft in d["records"]]
    return b


def aggregate_to_dict(a: Aggregate) -> dict:
    return {"dataset_id": a.dataset_id, "column": a.column, "sigma": a.sigma,
            "c_add": i2s(a.c_add), "tag_add": i2s(a.tag_add),
            "c_jml": i2s(a.c_jml), "tag_jml": i2s(a.tag_jml), "record_ids": a.record_ids}


def aggregate_from_dict(d: dict) -> Aggregate:
    return Aggregate(dataset_id=d["dataset_id"], column=d["column"], sigma=d["sigma"],
                     c_add=s2i(d["c_add"]), tag_add=s2i(d["tag_add"]),
                     c_jml=s2i(d["c_jml"]), tag_jml=s2i(d["tag_jml"]), record_ids=d["record_ids"])


def translated_to_dict(t: Translated) -> dict:
    return {"column": t.column, "sigma": t.sigma,
            "c_sum": [i2s(v) for v in t.c_sum], "c_count": [i2s(v) for v in t.c_count]}


def translated_from_dict(d: dict) -> Translated:
    return Translated(column=d["column"], sigma=d["sigma"],
                      c_sum=tuple(s2i(v) for v in d["c_sum"]),
                      c_count=tuple(s2i(v) for v in d["c_count"]))


def division_to_dict(r: DivisionResult) -> dict:
    return {"column": r.column, "sigma": r.sigma, "div": [i2s(v) for v in r.div]}


def division_from_dict(d: dict) -> DivisionResult:
    return DivisionResult(column=d["column"], sigma=d["sigma"], div=tuple(s2i(v) for v in d["div"]))


# ------------------------------------------------------------------ HTTP
class Client:
    """
    Klien HTTP yang mencatat waktu jaringan.

    waktu_jaringan = waktu total permintaan - waktu komputasi di layanan tujuan.
    Layanan tujuan melaporkan waktu komputasinya di field "waktu_layanan_ms".
    """
    def __init__(self, base_url: str, api_key: str | None = None):
        headers = {"X-API-Key": api_key} if api_key else {}
        self._http = httpx.Client(base_url=base_url, headers=headers, timeout=HTTP_TIMEOUT)

    def call(self, method: str, path: str, payload: dict | None = None,
             net: dict | None = None, net_name: str | None = None, size: dict | None = None) -> dict:
        body = json.dumps(payload).encode() if payload is not None else None
        t0 = time.perf_counter_ns()
        resp = self._http.request(method, path, content=body,
                                  headers={"Content-Type": "application/json"} if body else None)
        total_ms = (time.perf_counter_ns() - t0) / 1_000_000
        if resp.status_code >= 400:
            raise RuntimeError(f"{method} {path} gagal ({resp.status_code}): {resp.text[:300]}")
        data = resp.json()
        if net is not None and net_name:
            server_ms = float(data.get("waktu_layanan_ms", 0.0))
            net[net_name] = net.get(net_name, 0.0) + max(total_ms - server_ms, 0.0)
        if size is not None and net_name:
            size[net_name] = size.get(net_name, 0) + (len(body) if body else 0) + len(resp.content)
        return data

    def close(self):
        self._http.close()


def require_api_key(x_api_key: str | None = Header(default=None)):
    """Dipasang pada endpoint Cloud Server agar tidak dapat dipanggil sembarang orang."""
    if x_api_key != CLOUD_API_KEY:
        raise HTTPException(status_code=401, detail="Kunci API salah")


def elapsed_ms(t0_ns: int) -> float:
    return (time.perf_counter_ns() - t0_ns) / 1_000_000