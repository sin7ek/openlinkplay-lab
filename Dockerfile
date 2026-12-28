FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends squashfs-tools binutils util-linux && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.source="https://github.com/sin7ek/openlinkplay-lab"
LABEL org.opencontainers.image.version="0.2.0"
WORKDIR /app
COPY lab.py ota.py index.html /app/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 99:100
CMD ["python", "/app/lab.py", "web"]
