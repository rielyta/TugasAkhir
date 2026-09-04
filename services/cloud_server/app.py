"""
TODO: implementasikan endpoint FastAPI untuk entitas ini setelah crypto/ selesai.
Lihat docs/architecture.md untuk peran dan endpoint yang perlu diekspos.
"""
from fastapi import FastAPI

app = FastAPI()


@app.get("/health")
def health():
    return {"status": "ok"}
