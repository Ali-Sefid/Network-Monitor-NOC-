FROM python:3.12-slim

WORKDIR /app

# iputils-ping provides the `ping` binary used by the ICMP collector.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY targets.toml .

ENV MONITOR_DB_PATH=/app/data/monitor.db
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]