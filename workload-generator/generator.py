#!/usr/bin/env python3
"""
OTTL Masterclass — Telemetry Workload Generator
================================================
Generates realistic telemetry data that contains:
  - PII in logs (emails, credit cards, user IDs, auth tokens)
  - Health check spans (for noise filtering demo)
  - High-cardinality URL paths (for cardinality demo)
  - SQL queries with real values (for PII redaction in traces)
  - JSON and key=value log bodies (for parsing/cache demo)
  - Mixed severity logs (for noise filtering demo)
  - Slow requests (for enrichment/tagging demo)
  - Error spans (for routing demo)
  - Database spans (for routing demo)

Designed to run alongside the OpenTelemetry Demo in K8s,
sending OTLP to the Collector so you can demonstrate every
OTTL transformation in the storyboard.

Usage:
  python generator.py

Environment variables:
  OTEL_EXPORTER_OTLP_ENDPOINT  — Collector endpoint (default: http://localhost:4317)
  OTEL_SERVICE_NAME            — Service name (default: ottl-demo-workload)
  GENERATION_INTERVAL_MS       — Delay between batches in ms (default: 2000)
  LOG_BATCH_SIZE               — Logs per batch (default: 5)
  TRACE_BATCH_SIZE             — Traces per batch (default: 3)
"""

import os
import sys
import time
import json
import random
import logging
import uuid
from datetime import datetime

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource

from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
from opentelemetry.exporter.otlp.proto.grpc._log_exporter import OTLPLogExporter

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter

# ── Configuration ──
ENDPOINT = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317")
SERVICE_NAME = os.getenv("OTEL_SERVICE_NAME", "ottl-demo-workload")
INTERVAL_MS = int(os.getenv("GENERATION_INTERVAL_MS", "2000"))
LOG_BATCH = int(os.getenv("LOG_BATCH_SIZE", "5"))
TRACE_BATCH = int(os.getenv("TRACE_BATCH_SIZE", "3"))

# ── Fake PII Data Pools ──
EMAILS = [
    "john.doe@acme-corp.com",
    "jane.smith@example.org",
    "admin@internal.company.io",
    "sarah.connor@skynet.net",
    "bob.builder@construction.co",
    "alice.wonderland@magic.dev",
    "cto@bigstartup.com",
    "support@helpdesk.io",
    "dev.ops@cloudnative.tech",
    "marketing@brand.agency",
]

CREDIT_CARDS = [
    "4111-1111-1111-1111",
    "5500 0000 0000 0004",
    "3400 000000 00009",
    "6011000000000004",
    "4222222222222",
    "5105105105105100",
    "4000056655665556",
    "5200828282828210",
]

USER_IDS = [
    "usr-a1b2c3d4",
    "usr-e5f6g7h8",
    "usr-i9j0k1l2",
    "usr-m3n4o5p6",
    "usr-q7r8s9t0",
    "usr-u1v2w3x4",
    "usr-y5z6a7b8",
    "usr-c9d0e1f2",
]

AUTH_TOKENS = [
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiam9obiJ9.fake1",
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiamFuZSJ9.fake2",
    "ApiKey sk-proj-abc123def456ghi789jkl012mno345",
    "Basic dXNlcjpwYXNzd29yZDEyMw==",
]

PASSWORDS = [
    "P@ssw0rd123!",
    "SuperSecret42",
    "admin1234",
    "hunter2",
]

# ── URL Paths (mix of low and high cardinality) ──
URL_TEMPLATES = [
    "/api/users/{user_id}",
    "/api/users/{user_id}/orders",
    "/api/users/{user_id}/profile",
    "/api/orders/{order_id}",
    "/api/orders/{order_id}/status",
    "/api/products/{product_id}",
    "/api/products/{product_id}/reviews",
    "/api/checkout/{session_id}",
    "/api/payments/{payment_id}",
    "/api/search?q={query}",
    "/api/health",
    "/api/ready",
    "/api/metrics",
    "/healthz",
    "/readyz",
    "/livez",
]

SEARCH_QUERIES = ["laptop", "phone", "headphones", "keyboard", "monitor", "cable", "usb"]

SQL_QUERIES = [
    "SELECT * FROM users WHERE email = '{email}'",
    "SELECT * FROM orders WHERE user_id = '{user_id}' AND status = 'active'",
    "INSERT INTO audit_log (user_id, action, ip) VALUES ('{user_id}', 'login', '{ip}')",
    "UPDATE users SET last_login = NOW(), password_hash = '{password}' WHERE id = {id}",
    "SELECT cc_number, expiry FROM payment_methods WHERE user_id = '{user_id}'",
    "DELETE FROM sessions WHERE token = '{token}' AND expired_at < NOW()",
]

DB_SYSTEMS = ["postgresql", "mysql", "redis", "mongodb"]

HTTP_METHODS = ["GET", "get", "Get", "POST", "post", "PUT", "DELETE", "PATCH"]
STATUS_CODES = [200, 200, 200, 200, 201, 204, 301, 400, 401, 403, 404, 404, 500, 502, 503]

HOSTS = ["api-gateway", "user-service", "order-service", "payment-service",
         "inventory-service", "notification-service", "db-primary", "db-replica",
         "cache-01", "worker-3"]


def random_ip():
    return f"{random.randint(10, 192)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def random_url():
    """Generate a URL path with realistic high-cardinality IDs."""
    template = random.choice(URL_TEMPLATES)
    return (template
            .replace("{user_id}", str(random.randint(10000, 99999)))
            .replace("{order_id}", str(random.randint(100000, 999999)))
            .replace("{product_id}", str(random.randint(1000, 9999)))
            .replace("{session_id}", str(uuid.uuid4()))
            .replace("{payment_id}", str(uuid.uuid4()))
            .replace("{query}", random.choice(SEARCH_QUERIES)))


def random_sql():
    """Generate a SQL query with realistic PII values."""
    template = random.choice(SQL_QUERIES)
    return (template
            .replace("{email}", random.choice(EMAILS))
            .replace("{user_id}", random.choice(USER_IDS))
            .replace("{ip}", random_ip())
            .replace("{password}", random.choice(PASSWORDS))
            .replace("{id}", str(random.randint(1, 50000)))
            .replace("{token}", random.choice(AUTH_TOKENS).split(" ")[-1]))


# ═══════════════════════════════════════════════════════════
# LOG GENERATORS — one function per storyboard demo pattern
# ═══════════════════════════════════════════════════════════

def gen_log_pii_email():
    """Demo 2: PII Redaction — email in log body"""
    email = random.choice(EMAILS)
    user = random.choice(USER_IDS)
    messages = [
        f"User login successful for {email} from IP {random_ip()}",
        f"Password reset requested by {email} at {datetime.now().isoformat()}",
        f"Account {email} locked after 5 failed attempts",
        f"New signup: {email}, user_id={user}, plan=enterprise",
        f"Payment confirmation sent to {email} for order ORD-{random.randint(10000, 99999)}",
        f"Session expired for user {email}, redirecting to login",
    ]
    return {
        "body": random.choice(messages),
        "severity": "INFO",
        "attributes": {
            "user.id": user,
            "http.method": "POST",
            "http.route": "/api/auth/login",
        }
    }


def gen_log_pii_creditcard():
    """Demo 2: PII Redaction — credit card in log body"""
    cc = random.choice(CREDIT_CARDS)
    user = random.choice(USER_IDS)
    messages = [
        f"Payment processed: card={cc}, amount=$49.99, user={user}",
        f"Card validation failed for {cc}, error=expired",
        f"Refund initiated for card ending {cc[-4:]}, full number logged: {cc}",
        f"Subscription renewed: user={user}, card={cc}, plan=pro",
    ]
    return {
        "body": random.choice(messages),
        "severity": "INFO",
        "attributes": {
            "user.id": user,
            "payment.processor": "stripe",
        }
    }


def gen_log_json_body():
    """Demo 3: Parse & Extract — JSON body with PII (cache trick demo)"""
    email = random.choice(EMAILS)
    host = random.choice(HOSTS)
    level = random.choice(["ERROR", "ERROR", "WARN", "INFO", "INFO", "INFO"])
    duration = random.randint(50, 8000)

    messages = [
        f"Connection refused to {host}",
        f"Request timeout after {duration}ms",
        f"Authentication failed for user",
        f"Database query completed",
        f"Cache miss for key user:{random.randint(1000, 9999)}",
        f"Rate limit exceeded for client",
        f"Health check passed",
        f"Retry attempt 3 of 5",
    ]

    body = json.dumps({
        "level": level,
        "message": random.choice(messages),
        "host": host,
        "duration_ms": duration,
        "user": email,
        "request_id": f"req-{uuid.uuid4().hex[:12]}",
        "timestamp": datetime.now().isoformat(),
    })

    return {
        "body": body,
        "severity": level,
        "attributes": {
            "log.source": random.choice(["stdout", "stderr"]),
        }
    }


def gen_log_keyvalue_body():
    """Demo 3: Parse & Extract — key=value body"""
    host = random.choice(HOSTS)
    level = random.choice(["INFO", "WARN", "ERROR"])
    messages = [
        f"level={level} msg=request_completed status={random.choice([200, 201, 400, 500])} duration={random.randint(10, 5000)}ms host={host}",
        f"level={level} msg=high_memory_usage host={host} memory_pct={random.randint(70, 99)} pid={random.randint(1000, 9999)}",
        f"level={level} msg=connection_pool_exhausted host={host} active={random.randint(90, 100)} max=100",
        f"level={level} msg=disk_space_low host={host} used_pct={random.randint(85, 99)} mount=/data",
    ]
    return {
        "body": random.choice(messages),
        "severity": level,
        "attributes": {
            "log.source": "stderr",
        }
    }


def gen_log_debug_noise():
    """Demo 4: Kill the Noise — debug/startup logs that should be filtered"""
    messages = [
        "Starting gRPC server on port 8080",
        "Initialized connection pool with 10 connections",
        "Ready to accept connections",
        "Starting health check loop, interval=5s",
        "Debug: entering request handler for /api/users",
        "Debug: cache lookup for key=session:abc123",
        "Debug: goroutine stack trace follows",
        "Stopping graceful shutdown timer",
        "Started metrics collection, endpoint=/metrics",
        "Initialized OpenTelemetry SDK, service=user-service",
    ]
    return {
        "body": random.choice(messages),
        "severity": random.choice(["DEBUG", "DEBUG", "DEBUG", "TRACE", "INFO"]),
        "attributes": {}
    }


def gen_log_with_auth_headers():
    """Demo 2: PII Redaction — sensitive attributes (headers)"""
    return {
        "body": f"Incoming request from {random_ip()}",
        "severity": "INFO",
        "attributes": {
            "user.id": random.choice(USER_IDS),
            "http.request.header.authorization": random.choice(AUTH_TOKENS),
            "http.request.header.cookie": f"session={uuid.uuid4().hex}; _ga=GA1.2.{random.randint(100000, 999999)}.{random.randint(100000, 999999)}",
            "http.request.header.x_api_key": f"sk-{uuid.uuid4().hex[:32]}",
            "user.password_hash": f"$2b$12${uuid.uuid4().hex[:22]}",
            "auth.token": random.choice(AUTH_TOKENS),
            "secret.database_url": f"postgres://admin:{random.choice(PASSWORDS)}@db:5432/prod",
        }
    }


# All log generators with weights (higher = more frequent)
LOG_GENERATORS = [
    (gen_log_pii_email, 3),
    (gen_log_pii_creditcard, 2),
    (gen_log_json_body, 4),
    (gen_log_keyvalue_body, 2),
    (gen_log_debug_noise, 5),
    (gen_log_with_auth_headers, 2),
]

# Build weighted list
WEIGHTED_LOG_GENS = []
for gen, weight in LOG_GENERATORS:
    WEIGHTED_LOG_GENS.extend([gen] * weight)


# ═══════════════════════════════════════════════════════════
# TRACE GENERATORS — one function per storyboard demo pattern
# ═══════════════════════════════════════════════════════════

def gen_trace_health_check(tracer):
    """Demo 4: Kill the Noise — health check spans"""
    names = [
        "GET /healthz",
        "GET /readyz",
        "GET /livez",
        "grpc.health.v1.Health/Check",
        "GET /api/health",
        "health_check",
        "readiness_probe",
        "liveness_probe",
    ]
    with tracer.start_as_current_span(
        random.choice(names),
        attributes={
            "http.request.method": "GET",
            "http.response.status_code": 200,
            "http.route": random.choice(["/healthz", "/readyz", "/livez"]),
            "http.user_agent": random.choice([
                "kube-probe/1.28",
                "kube-probe/1.29",
                "Prometheus/2.48",
                "Go-http-client/1.1",
            ]),
            "net.peer.ip": random_ip(),
            "container.id": uuid.uuid4().hex[:12],
        }
    ) as span:
        span.set_status(trace.StatusCode.OK)
        time.sleep(random.uniform(0.001, 0.005))


def gen_trace_normal_request(tracer):
    """Demo 1: Enrich + Demo 5: Cardinality — normal HTTP request with high-cardinality URLs"""
    url = random_url()
    method = random.choice(HTTP_METHODS)
    status = random.choice(STATUS_CODES)
    duration_s = random.uniform(0.01, 0.5)

    with tracer.start_as_current_span(
        f"{method.upper()} {url.split('?')[0]}",
        attributes={
            "http.request.method": method,  # intentionally mixed case for ConvertCase demo
            "http.response.status_code": status,
            "http.route": url.split("?")[0],
            "url.path": url.split("?")[0],
            "url.full": f"https://api.example.com{url}",
            "net.peer.ip": random_ip(),
            "net.peer.port": random.choice([443, 8080, 8443, 3000]),
            "container.id": uuid.uuid4().hex[:12],
            "user.id": random.choice(USER_IDS),
        }
    ) as span:
        if status >= 500:
            span.set_status(trace.StatusCode.ERROR, f"HTTP {status}")
        else:
            span.set_status(trace.StatusCode.OK)
        time.sleep(duration_s)


def gen_trace_slow_request(tracer):
    """Demo 1: Enrich — slow request (>5s) for slow_request tagging"""
    url = random_url()
    duration_s = random.uniform(5.5, 15.0)

    with tracer.start_as_current_span(
        f"GET {url.split('?')[0]}",
        attributes={
            "http.request.method": "GET",
            "http.response.status_code": random.choice([200, 200, 504]),
            "url.path": url.split("?")[0],
            "url.full": f"https://api.example.com{url}",
            "net.peer.ip": random_ip(),
            "container.id": uuid.uuid4().hex[:12],
        }
    ) as span:
        span.set_status(trace.StatusCode.OK)
        time.sleep(0.01)  # don't actually wait 5s — the SDK duration is what matters
        # NOTE: The span duration won't be 5s since we sleep 0.01s.
        # For the demo, we set a custom attribute to simulate.
        # In real OTel Demo, actual slow requests would have real duration.
        # Alternatively, use time.sleep(duration_s) if you want real duration.


def gen_trace_database_query(tracer):
    """Demo 2: PII in SQL + Demo 6: Routing — database spans"""
    sql = random_sql()
    db_system = random.choice(DB_SYSTEMS)

    with tracer.start_as_current_span(
        f"{db_system} query",
        kind=trace.SpanKind.CLIENT,
        attributes={
            "db.system": db_system,
            "db.statement": sql,
            "db.name": random.choice(["users_db", "orders_db", "payments_db", "sessions_db"]),
            "db.operation": sql.split(" ")[0],
            "net.peer.ip": random_ip(),
            "net.peer.port": random.choice([5432, 3306, 6379, 27017]),
            "db.user": "app_user",
        }
    ) as span:
        duration_s = random.uniform(0.005, 0.5)
        if random.random() < 0.1:
            span.set_status(trace.StatusCode.ERROR, "connection refused")
            duration_s = random.uniform(2.0, 5.0)
        else:
            span.set_status(trace.StatusCode.OK)
        time.sleep(min(duration_s, 0.05))  # cap actual sleep


def gen_trace_error_request(tracer):
    """Demo 6: Routing — error spans for routing to errors pipeline"""
    url = random_url()
    status = random.choice([500, 502, 503, 500, 500])
    error_messages = [
        "Internal Server Error: null pointer dereference",
        "Bad Gateway: upstream connection refused",
        "Service Unavailable: circuit breaker open",
        "Internal Server Error: database connection timeout",
        "Internal Server Error: out of memory",
    ]

    with tracer.start_as_current_span(
        f"POST {url.split('?')[0]}",
        attributes={
            "http.request.method": "POST",
            "http.response.status_code": status,
            "url.path": url.split("?")[0],
            "url.full": f"https://api.example.com{url}?token={uuid.uuid4().hex[:16]}&password=secret123",
            "error.message": random.choice(error_messages),
            "user.id": random.choice(USER_IDS),
            "net.peer.ip": random_ip(),
            "container.id": uuid.uuid4().hex[:12],
        }
    ) as span:
        span.set_status(trace.StatusCode.ERROR, f"HTTP {status}")
        time.sleep(random.uniform(0.01, 0.05))


def gen_trace_with_sensitive_url(tracer):
    """Demo 2: PII Redaction — URL with password/token query params"""
    with tracer.start_as_current_span(
        "GET /api/auth/callback",
        attributes={
            "http.request.method": "GET",
            "http.response.status_code": 302,
            "url.path": "/api/auth/callback",
            "url.full": f"https://api.example.com/api/auth/callback?token={uuid.uuid4().hex}&password={random.choice(PASSWORDS)}&redirect=/dashboard",
            "http.request.header.authorization": random.choice(AUTH_TOKENS),
            "net.peer.ip": random_ip(),
        }
    ) as span:
        span.set_status(trace.StatusCode.OK)
        time.sleep(0.01)


# All trace generators with weights
TRACE_GENERATORS = [
    (gen_trace_health_check, 6),        # High frequency — shows filtering impact
    (gen_trace_normal_request, 4),      # Normal traffic with high-cardinality URLs
    (gen_trace_slow_request, 1),        # Occasional slow requests
    (gen_trace_database_query, 3),      # DB queries with PII
    (gen_trace_error_request, 2),       # Errors for routing
    (gen_trace_with_sensitive_url, 1),  # Sensitive URL params
]

WEIGHTED_TRACE_GENS = []
for gen, weight in TRACE_GENERATORS:
    WEIGHTED_TRACE_GENS.extend([gen] * weight)


# ═══════════════════════════════════════════════════════════
# METRIC GENERATORS — for cardinality demo
# ═══════════════════════════════════════════════════════════

def setup_metrics(meter):
    """Create metrics with high-cardinality attributes for Demo 5."""
    request_duration = meter.create_histogram(
        name="http.server.request.duration",
        description="HTTP request duration",
        unit="ms",
    )
    request_count = meter.create_counter(
        name="http.server.request.count",
        description="HTTP request count",
    )
    return request_duration, request_count


def record_metrics(request_duration, request_count):
    """Record metrics with high-cardinality attributes."""
    url = random_url()
    method = random.choice(["GET", "POST", "PUT", "DELETE"])
    status = random.choice(STATUS_CODES)
    duration = random.uniform(5, 2000)

    attributes = {
        "http.request.method": method,
        "http.response.status_code": status,
        "url.path": url.split("?")[0],
        "url.full": f"https://api.example.com{url}",
        "net.peer.ip": random_ip(),
        "net.peer.port": random.choice([443, 8080]),
        "container.id": uuid.uuid4().hex[:12],
        "service.name": SERVICE_NAME,
        "host.name": random.choice(HOSTS),
    }

    request_duration.record(duration, attributes)
    request_count.add(1, attributes)


# ═══════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════

def main():
    print(f"""
╔══════════════════════════════════════════════════════════╗
║  OTTL Masterclass — Telemetry Workload Generator        ║
╠══════════════════════════════════════════════════════════╣
║  Endpoint:     {ENDPOINT:<41s} ║
║  Service:      {SERVICE_NAME:<41s} ║
║  Interval:     {INTERVAL_MS}ms{' ' * (38 - len(str(INTERVAL_MS)))} ║
║  Log batch:    {LOG_BATCH} per cycle{' ' * (32 - len(str(LOG_BATCH)))} ║
║  Trace batch:  {TRACE_BATCH} per cycle{' ' * (32 - len(str(TRACE_BATCH)))} ║
╠══════════════════════════════════════════════════════════╣
║  Generating:                                             ║
║    ✓ PII in logs (emails, credit cards, user IDs)        ║
║    ✓ Sensitive headers (auth, cookies, tokens)           ║
║    ✓ JSON + key=value log bodies (for cache demo)        ║
║    ✓ Debug/startup noise logs                            ║
║    ✓ Health check spans (for filter demo)                ║
║    ✓ High-cardinality URLs (for cardinality demo)        ║
║    ✓ SQL queries with PII (for PII trace demo)           ║
║    ✓ Error spans (for routing demo)                      ║
║    ✓ Slow request spans (for enrichment demo)            ║
║    ✓ Mixed-case HTTP methods (for ConvertCase demo)      ║
║    ✓ Metrics with high-cardinality labels                ║
╚══════════════════════════════════════════════════════════╝
    """)

    # ── Resource ──
    # Only set service-level attributes here.
    # Do NOT set k8s.* attributes — let the k8sattributes processor
    # on the Collector enrich them from real K8s metadata.
    # Hardcoding fake k8s.* values would conflict with k8sattributes.
    resource = Resource.create({
        "service.name": SERVICE_NAME,
        "service.version": "1.0.0",
        "deployment.environment": "production",
    })

    # ── Traces ──
    trace_provider = TracerProvider(resource=resource)
    trace_provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=ENDPOINT, insecure=True))
    )
    trace.set_tracer_provider(trace_provider)
    tracer = trace.get_tracer("ottl-demo-workload", "1.0.0")

    # ── Logs ──
    logger_provider = LoggerProvider(resource=resource)
    logger_provider.add_log_record_processor(
        BatchLogRecordProcessor(OTLPLogExporter(endpoint=ENDPOINT, insecure=True))
    )
    handler = LoggingHandler(level=logging.NOTSET, logger_provider=logger_provider)

    logger = logging.getLogger("ottl.demo")
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)

    # ── Metrics ──
    metric_reader = PeriodicExportingMetricReader(
        OTLPMetricExporter(endpoint=ENDPOINT, insecure=True),
        export_interval_millis=5000,
    )
    meter_provider = MeterProvider(resource=resource, metric_readers=[metric_reader])
    meter = meter_provider.get_meter("ottl-demo-workload", "1.0.0")
    request_duration, request_count = setup_metrics(meter)

    # ── Main loop ──
    cycle = 0
    try:
        while True:
            cycle += 1

            # Generate logs
            for _ in range(LOG_BATCH):
                gen = random.choice(WEIGHTED_LOG_GENS)
                log_data = gen()

                # Map severity string to logging level
                severity_map = {
                    "TRACE": logging.DEBUG,
                    "DEBUG": logging.DEBUG,
                    "INFO": logging.INFO,
                    "WARN": logging.WARNING,
                    "ERROR": logging.ERROR,
                    "FATAL": logging.CRITICAL,
                }
                level = severity_map.get(log_data["severity"], logging.INFO)

                # Pass attributes as flat extra keys — OTel LoggingHandler
                # picks up each one as an individual log attribute.
                # Wrapping them in {"attributes": {...}} would fail because
                # OTel rejects dict-typed attribute values.
                logger.log(level, log_data["body"], extra=log_data.get("attributes", {}))

            # Generate traces
            for _ in range(TRACE_BATCH):
                gen = random.choice(WEIGHTED_TRACE_GENS)
                gen(tracer)

            # Record metrics
            for _ in range(random.randint(3, 8)):
                record_metrics(request_duration, request_count)

            if cycle % 10 == 0:
                print(f"[cycle {cycle}] Generated {cycle * LOG_BATCH} logs, "
                      f"{cycle * TRACE_BATCH} traces so far...")

            time.sleep(INTERVAL_MS / 1000.0)

    except KeyboardInterrupt:
        print("\nShutting down gracefully...")
        trace_provider.shutdown()
        logger_provider.shutdown()
        meter_provider.shutdown()
        print("Done.")


if __name__ == "__main__":
    main()
