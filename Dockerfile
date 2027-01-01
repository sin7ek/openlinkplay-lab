FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends squashfs-tools binutils util-linux xz-utils zstd && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/lab-requirements.txt
RUN pip install --no-cache-dir -r /tmp/lab-requirements.txt && rm /tmp/lab-requirements.txt
LABEL org.opencontainers.image.source="https://github.com/sin7ek/openlinkplay-lab"
LABEL org.opencontainers.image.version="0.3.8"
WORKDIR /app
COPY lab.py ota.py package_scan.py ubi_scan.py deep_scan.py ota_monitor.py ota_capture.py ota_auto.py ota_reactive.py ota_pywiim.py ota_sources.py quasar-catalog.json index.html /app/
COPY scripts/ota-capture-watchdog.sh /app/ota-capture-watchdog.sh
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 99:100
CMD ["python", "/app/lab.py", "web"]
