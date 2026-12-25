FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY anonproxy ./anonproxy
COPY pyproject.toml README.md ./
RUN pip install --no-cache-dir .

# vault lives here; mount a volume to persist mappings across restarts
ENV ANONPROXY_VAULT_DIR=/data/vaults
# trained models for the `ner` backend: mount a host folder here (read-only is enough)
ENV ANONPROXY_MODELS_DIR=/data/models
RUN useradd -r -u 10001 -m anonproxy && mkdir -p /data/vaults /data/models \
    && chown -R anonproxy:anonproxy /data/vaults /app
VOLUME ["/data/vaults"]

USER anonproxy
EXPOSE 8099
# bind to all interfaces *inside* the container; compose maps it to 127.0.0.1 only
ENV HOST=0.0.0.0
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8099/anonproxy/health', timeout=2)" || exit 1
CMD ["python", "-m", "anonproxy", "serve"]
