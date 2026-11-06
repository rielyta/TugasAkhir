# Image untuk layanan Cloud Server (dijalankan di VM cloud publik).
FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgmp-dev gcc \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-service.txt .
RUN pip install --no-cache-dir -r requirements-service.txt
COPY crypto ./crypto
COPY entities ./entities
COPY benchmark/__init__.py benchmark/metrics.py benchmark/dataset.py ./benchmark/
COPY services ./services
EXPOSE 8002
CMD ["uvicorn", "services.cloud_server.app:app", "--host", "0.0.0.0", "--port", "8002"]