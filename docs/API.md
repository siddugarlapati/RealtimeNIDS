# REST & WebSocket API Reference: AI-IDS

The AI-IDS backend exposes a REST API along with real-time WebSocket event streaming. Interactive OpenAPI documentation is accessible at `/docs`.

---

## 1. Authentication (`/api/v1/auth`)

### `POST /api/v1/auth/token`
Authenticate with username and password to obtain a JWT bearer token.
- **Request Body**:
  ```json
  {
    "username": "admin",
    "password": "admin_secure_pass_ids_2026"
  }
  ```
- **Response**:
  ```json
  {
    "access_token": "eyJhbGciOiJIUzI1NiIsIn...",
    "token_type": "bearer",
    "role": "admin",
    "username": "admin"
  }
  ```

---

## 2. Health & Statistics (`/api/v1`)

### `GET /api/v1/health`
Liveness probe returning operational state of backend and telemetry pipeline.
- **Response**:
  ```json
  {
    "status": "healthy",
    "service": "AI-IDS",
    "pipeline": {
      "is_running": true,
      "telemetry_mode": "sample",
      "events_processed": 1420,
      "anomalies_detected": 215,
      "alerts_generated": 180,
      "queue_size": 0,
      "last_latency_ms": 4.12,
      "active_model": "isolation_forest"
    }
  }
  ```

### `GET /api/v1/ready`
Readiness probe verifying database connectivity and active model readiness.

### `GET /api/v1/stats`
Aggregated operational metrics, severity breakdown, and 10 most recent alerts.

---

## 3. Alerts Management (`/api/v1/alerts`)

### `GET /api/v1/alerts`
Paginated search and filter across security alerts.
- **Query Parameters**:
  - `skip` (int, default: 0)
  - `limit` (int, default: 50)
  - `severity` (string: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`)
  - `status` (string: `NEW`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`)
  - `search` (string: searches IP, title, description)

### `GET /api/v1/alerts/{alert_id}`
Retrieves full forensic details, evidence list, feature attribution, and analyst notes.

### `PATCH /api/v1/alerts/{alert_id}`
Updates triage status and attaches analyst notes (Requires Bearer token).
- **Request Body**:
  ```json
  {
    "status": "RESOLVED",
    "analyst_notes": "Confirmed benign load testing traffic from internal DevOps IP."
  }
  ```

---

## 4. Flow Explorer (`/api/v1/events`)

### `GET /api/v1/events`
Inspect raw network flow telemetry with extracted 10-feature dimensions.
- **Query Parameters**:
  - `skip` (int)
  - `limit` (int)
  - `only_anomalies` (bool)
  - `protocol` (string: `TCP`, `UDP`, `ICMP`)
  - `ip_query` (string)

---

## 5. Model Governance (`/api/v1/models`)

### `GET /api/v1/models/status`
Returns active model type, version, threshold, and available checkpoints.

### `POST /api/v1/models/{model_id}/activate`
Switches active inference model dynamically (Requires Admin Role).
- Path Parameter: `model_id` (`isolation_forest` or `autoencoder`).

---

## 6. Offline Flow Replay (`/api/v1/replay`)

### `POST /api/v1/replay/start`
Replays flow events through live inference and persistence at configurable speed.
- **Request Body**:
  ```json
  {
    "speed": 2.0,
    "max_events": 500
  }
  ```

### `POST /api/v1/replay/stop`
Halts active replay.

### `GET /api/v1/replay/status`
Returns replay progress percentage and event counts.

---

## 7. Model Benchmarking (`/api/v1/evaluations`)

### `GET /api/v1/evaluations`
Lists historical benchmark runs.

### `POST /api/v1/evaluations/run`
Executes synchronous benchmark comparison on held-out test traffic.

---

## 8. WebSocket Telemetry Stream (`/ws/telemetry`)

Connect via WebSocket to subscribe to live telemetry events and detection alerts:
- **URL**: `ws://localhost:8001/ws/telemetry`
- **Outgoing Message Format**:
  ```json
  {
    "type": "TELEMETRY_EVENT",
    "event": {
      "id": 142,
      "source_ip": "192.168.1.50",
      "destination_ip": "104.244.42.1",
      "protocol": "TCP",
      "flow_duration": 0.25,
      "flow_bytes": 6000,
      "is_anomaly": true,
      "anomaly_score": 0.82
    },
    "alert": {
      "id": 23,
      "severity": "HIGH",
      "title": "Statistical Behavioral Anomaly [HIGH]"
    },
    "stats": {
      "events_processed": 1420,
      "anomalies_detected": 215,
      "latency_ms": 3.85
    }
  }
  ```
