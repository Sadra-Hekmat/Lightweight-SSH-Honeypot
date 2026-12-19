FROM python:3.11-slim

# libpango*/gdk-pixbuf are needed by weasyprint (PDF); the previous image lacked libpangoft2
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libffi8 shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Non-root (NFR-4). docker-compose overrides the uid to match the host owner of ./logs etc.
RUN useradd -u 1000 -m -s /bin/false honeypot \
    && mkdir -p /app/logs /app/reports /app/keys && chown -R honeypot /app
COPY --chown=honeypot *.py config.yaml ./
USER honeypot
ENV XDG_CACHE_HOME=/tmp PYTHONUNBUFFERED=1

HEALTHCHECK --interval=30s --timeout=5s \
  CMD python -c "import socket; socket.create_connection(('127.0.0.1',2222),2).close()" || exit 1

EXPOSE 2222
CMD ["python", "main.py"]
