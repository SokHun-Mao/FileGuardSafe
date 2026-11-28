FROM python:3.11-slim

# unrar-free  → provides "unrar" binary (open-source RAR support)
# libarchive-tools → provides "bsdtar" as fallback
# libmagic1   → file type detection (optional, used by some deps)
RUN apt-get update && apt-get install -y --no-install-recommends \
    unrar-free \
    libarchive-tools \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

CMD ["uvicorn", "webapp.app:app", "--host", "0.0.0.0", "--port", "8000"]
