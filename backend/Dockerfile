FROM python:3.12-slim

WORKDIR /app

# ICMP monitoring, deep scan enrichment, and passive CDP/LLDP listening.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping nmap tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-runtime.txt .
RUN pip install --no-cache-dir -r requirements-runtime.txt

COPY app ./app
# A distributable image always starts with an empty seed. Source deployments
# can mount their own targets.toml, as the development Compose file does.
RUN printf 'targets = []\n' > targets.toml && mkdir -p /app/data

ENV MONITOR_DB_PATH=/app/data/monitor.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
