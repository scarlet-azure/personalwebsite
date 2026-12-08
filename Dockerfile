# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Buat user non-root agar container aman (principle of least privilege)
RUN groupadd --system appgroup && useradd --system --gid appgroup --create-home appuser

# Install dependensi terlebih dahulu agar Docker build cache optimal
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# Salin kode aplikasi (file sensitif dikecualikan via .dockerignore)
COPY app.py seed.py ./
COPY static ./static
COPY templates ./templates

# Siapkan direktori persisten dengan permission ketat
RUN mkdir -p /app/instance /app/static/uploads \
    && chown -R appuser:appgroup /app

USER appuser

EXPOSE 8100

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8100/robots.txt', timeout=3)" || exit 1

CMD ["gunicorn", "--bind", "0.0.0.0:8100", "--workers", "2", "--threads", "2", "--timeout", "60", "--access-logfile", "-", "--error-logfile", "-", "app:app"]
