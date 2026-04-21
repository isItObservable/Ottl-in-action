FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY generator.py .

# Default environment — override in K8s manifests or docker-compose
ENV OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317
ENV OTEL_SERVICE_NAME=ottl-demo-workload
ENV GENERATION_INTERVAL_MS=2000
ENV LOG_BATCH_SIZE=5
ENV TRACE_BATCH_SIZE=3

CMD ["python", "-u", "generator.py"]
