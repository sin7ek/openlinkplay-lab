FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends squashfs-tools binutils util-linux xz-utils zstd && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir ubi-reader==0.8.16
LABEL org.opencontainers.image.source="https://github.com/sin7ek/openlinkplay-lab"
LABEL org.opencontainers.image.version="0.3.4"
WORKDIR /app
COPY lab.py ota.py package_scan.py ubi_scan.py deep_scan.py ota_monitor.py ota_sources.py quasar-catalog.json index.html /app/
COPY scripts/ota-capture-watchdog.sh /app/ota-capture-watchdog.sh
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 99:100
CMD ["python", "/app/lab.py", "web"]
