# RealTimeNIDS — AI-Powered Network Intrusion Detection System

<div align="center">

[![Python](https://img.shields.io/badge/Python-3.10%20|%203.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.0+-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)](https://pytorch.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15-336791?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![License](https://img.shields.io/badge/License-MIT-F7DF1E?style=for-the-badge)](LICENSE.md)

**A production-grade, hybrid AI anomaly detection system for real-time network intrusion detection.**  
Combines unsupervised machine learning with deterministic signature rules, served through a live-streaming React dashboard.

[Features](#features) · [Architecture](#architecture) · [Quick Start](#quick-start) · [Installation](#installation) · [API Reference](#api-reference) · [Benchmarks](#model-benchmarks) · [Docker](#docker-deployment)

</div>

---

## Overview

RealTimeNIDS ingests network flow telemetry — either live from **Zeek**, via offline **PCAP/CSV replay**, or from a built-in **synthetic generator** — and processes every flow through a hybrid detection pipeline:

1. **10-Feature Normalization** (zero-leakage schema)
2. **ML Anomaly Scoring** via Calibrated Isolation Forest or PyTorch Deep Autoencoder
3. **Signature Correlation** (SYN flood, port scan, volumetric DoS, data exfiltration)
4. **Severity & Explainability Assessment** (INFORMATIONAL → CRITICAL)

Results are persisted to PostgreSQL and streamed live to a React dashboard over WebSockets — no page reload required.

---

## Features

- **Dual AI Models**: Switch at runtime between a Calibrated Isolation Forest and a PyTorch Deep Autoencoder
- **Hybrid Detection**: ML anomaly scoring + deterministic signature rules work in parallel
- **Real-Time Dashboard**: Live WebSocket feed, severity distribution, alert triage, model management
- **Explainable Alerts**: Every alert includes feature deviation evidence, top contributors, and analyst recommendations
- **RBAC Authentication**: JWT-secured API with admin, analyst, and viewer roles
- **Three Telemetry Modes**: Synthetic sample generator, Zeek log tailing, and offline dataset replay
- **Fully Containerized**: One-command Docker Compose deployment including PostgreSQL

---

## Architecture

```
                    ┌─────────────────────────────────────┐
                    │         Network Telemetry            │
                    │  ┌──────────┐  ┌────────┐  ┌──────┐ │
                    │  │  Zeek    │  │ Replay │  │Sample│ │
                    │  │  Tailer  │  │ Engine │  │ Gen. │ │
                    └──┴────┬─────┴──┴───┬────┴──┴──┬───┘─┘
                            │            │           │
                            └────────────┼───────────┘
                                         ▼
                         ┌───────────────────────────────┐
                         │       10-Feature Normalizer    │
                         │   (Zero-Leakage Schema v2.0)   │
                         └─────────────┬─────────────────┘
                                       │
              ┌────────────────────────┼────────────────────────┐
              ▼                        ▼                         ▼
  ┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────────┐
  │  Isolation Forest   │  │  PyTorch Autoencoder │  │  Signature Engine   │
  │  (Quantile Thresh.) │  │  (Reconstruction MSE)│  │  (4 Rule Patterns)  │
  └──────────┬──────────┘  └──────────┬──────────┘  └──────────┬──────────┘
             └───────────────────────►│◄────────────────────────┘
                                      ▼
                       ┌──────────────────────────────┐
                       │   Severity & Explainability   │
                       │        Assessor               │
                       └──────────────┬───────────────┘
                                      ▼
                       ┌──────────────────────────────┐
                       │    FastAPI REST + WebSocket   │
                       │       /api/v1  +  /ws         │
                       └────────────┬─────────────────┘
                                    │
               ┌────────────────────┼─────────────────────┐
               ▼                    ▼                      ▼
        ┌────────────┐    ┌──────────────────┐   ┌────────────────┐
        │ PostgreSQL │    │   Audit / Models  │   │  React + Vite  │
        │  Database  │    │   Evaluations DB  │   │  Dashboard     │
        └────────────┘    └──────────────────┘   └────────────────┘
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Backend** | FastAPI 0.110+, Uvicorn, Python 3.12, Pydantic v2, AsyncIO |
| **Machine Learning** | Scikit-learn (Isolation Forest), PyTorch 2.0 (Autoencoder), NumPy, SciPy, Pandas |
| **Network Telemetry** | Scapy, Zeek JSON conn.log streaming, CIC-IDS2017 replay |
| **Database** | PostgreSQL 15, SQLAlchemy 2.0 Async, Psycopg 3, Alembic |
| **Security** | JWT (HS256), Passlib/Bcrypt, OAuth2, CORS whitelisting |
| **Frontend** | React 19, TypeScript 6, Vite 8, Lucide Icons, Vanilla CSS |
| **DevOps** | Docker, Docker Compose, Pytest, pytest-asyncio |

---

## Quick Start

The fastest way to run everything with zero local dependencies (requires Docker):

```bash
git clone https://github.com/otuemre/RealTimeNIDS.git
cd RealTimeNIDS
docker compose up --build -d
```

- **Dashboard** → http://localhost:8000
- **Swagger API** → http://localhost:8000/docs
- **Login**: `admin` / `admin_secure_pass_ids_2026`

---

## Installation

### Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.10+ (3.12 recommended) | |
| Node.js | 18+ | For frontend build |
| PostgreSQL | 14+ | Or use Docker Compose |
| Zeek | Optional | Required for live Mode B only |

---

### Step 1 — Clone the Repository

```bash
git clone https://github.com/otuemre/RealTimeNIDS.git
cd RealTimeNIDS
```

---

### Step 2 — Set Up Python Environment

**Using `uv` (recommended — fastest):**
```bash
uv venv .venv --python 3.12
source .venv/bin/activate
uv pip install -r requirements.txt
```

**Using standard `venv`:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

### Step 3 — Configure Environment Variables

Copy the example configuration and edit it:

```bash
cp .env.example .env
```

Open `.env` and update at minimum these values:

```ini
# Database — point to your local PostgreSQL instance
DATABASE_URL=postgresql+psycopg://YOUR_USER@localhost:5432/ai_ids

# Security — generate a strong secret key
SECRET_KEY=your_minimum_32_character_secret_key_here

# Admin credentials
ADMIN_USERNAME=admin
ADMIN_PASSWORD=your_secure_admin_password
```

> **SQLite fallback**: If you don't have PostgreSQL, change `DATABASE_URL` to:
> ```ini
> DATABASE_URL=sqlite+aiosqlite:///./ai_ids.db
> ```
> Then add `aiosqlite` to `requirements.txt` and run `pip install aiosqlite`.

**All available environment variables:**

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8000` | Uvicorn bind port |
| `HOST` | `0.0.0.0` | Uvicorn bind host |
| `ENVIRONMENT` | `development` | Runtime environment |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `SECRET_KEY` | — | JWT signing secret (min 32 chars) |
| `ALGORITHM` | `HS256` | JWT algorithm |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `1440` | Token lifetime (24h) |
| `ADMIN_USERNAME` | `admin` | Bootstrap admin username |
| `ADMIN_PASSWORD` | — | Bootstrap admin password |
| `ALLOWED_ORIGINS` | `http://localhost:5173,...` | CORS whitelist (comma-separated) |
| `DATABASE_URL` | PostgreSQL | SQLAlchemy async database URL |
| `TELEMETRY_MODE` | `sample` | `sample` / `zeek` / `replay` |
| `ZEEK_LOG_PATH` | `/usr/local/var/logs/current/conn.log` | Zeek conn.log path (Mode B) |
| `NETWORK_INTERFACE` | `en0` | Network interface for capture |
| `DEFAULT_MODEL` | `isolation_forest` | Active ML model |
| `IFOREST_MODEL_PATH` | `models/isolation_forest.joblib` | Isolation Forest checkpoint |
| `AUTOENCODER_MODEL_PATH` | `models/autoencoder.pt` | Autoencoder checkpoint |
| `CALIBRATION_QUANTILE` | `0.95` | Anomaly threshold calibration quantile |
| `SCORE_THRESHOLD` | `0.65` | Isolation Forest anomaly threshold |
| `RECONSTRUCTION_THRESHOLD` | `0.045` | Autoencoder MSE threshold |

---

### Step 4 — Initialize the Database

```bash
# Create the PostgreSQL database (skip if using SQLite or Docker)
createdb ai_ids

# Create all tables
PYTHONPATH=. .venv/bin/python -c "
import asyncio
from src.db.session import init_db
asyncio.run(init_db())
"
```

---

### Step 5 — Train the ML Models

This trains both models on a synthetic baseline and saves their checkpoints to `models/`:

```bash
PYTHONPATH=. .venv/bin/python -m src.models.trainer
```

Expected output:
```
✓ Isolation Forest trained → models/isolation_forest.joblib
✓ Autoencoder trained      → models/autoencoder.pt
```

> The pre-trained `autoencoder.pt` is included in the repository. The Isolation Forest `.joblib` is excluded from git (too large) and must always be retrained locally.

---

### Step 6 — Build the Frontend

```bash
cd frontend
npm install
npm run build
cd ..
```

This produces the compiled React dashboard in `frontend/dist/`, which FastAPI serves automatically.

---

### Step 7 — Run the Application

```bash
PYTHONPATH=. .venv/bin/uvicorn src.api.main:app --host 0.0.0.0 --port 8001
```

| URL | Description |
|---|---|
| http://localhost:8001 | Live React Dashboard |
| http://localhost:8001/docs | Swagger Interactive API |
| http://localhost:8001/redoc | ReDoc API Reference |

**Default credentials:**
- Username: `admin`
- Password: (value of `ADMIN_PASSWORD` in your `.env`)

---

## Running Tests

```bash
PYTHONPATH=. .venv/bin/pytest -v tests/
```

```
tests/test_data_pipeline.py ......  PASSED
tests/test_models.py .............  PASSED
tests/test_detection_engine.py ...  PASSED
tests/test_api.py ................  PASSED
tests/test_integration.py ........  PASSED
==================== 17 passed in 1.71s ====================
```

---

## Telemetry Modes

### Mode A — Sample Generator (Default)

No external dependencies. Generates one synthetic network flow per second with an 18% anomaly injection rate.

```ini
TELEMETRY_MODE=sample
```

### Mode B — Live Zeek Monitoring

Streams and tails a live Zeek `conn.log` with rotation detection. Requires Zeek installed and appropriate capture privileges.

```ini
TELEMETRY_MODE=zeek
ZEEK_LOG_PATH=/usr/local/var/logs/current/conn.log
```

**Install Zeek on macOS:**
```bash
brew install zeek
sudo zeek -i en0
```

### Mode C — Dataset Replay

Replay a CIC-IDS2017 CSV dataset through the full detection pipeline at configurable speed. Trigger via API:

```bash
curl -X POST http://localhost:8001/api/v1/replay/start \
  -H "Content-Type: application/json" \
  -d '{"dataset_path": "path/to/dataset.csv", "speed": 5.0, "max_events": 1000}'
```

---

## API Reference

All endpoints are under `/api/v1`. Full interactive documentation at `/docs`.

### Authentication

```http
POST /api/v1/auth/token
Content-Type: application/json

{ "username": "admin", "password": "your_password" }
```

Returns a Bearer token. Include it in subsequent requests:
```http
Authorization: Bearer <token>
```

### Key Endpoints

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/health` | — | Pipeline health & metrics |
| `POST` | `/api/v1/auth/token` | — | Login, get JWT |
| `GET` | `/api/v1/alerts` | ✓ | List alerts (paginated, filterable by severity/status) |
| `GET` | `/api/v1/alerts/{id}` | ✓ | Alert detail with explainability |
| `PATCH` | `/api/v1/alerts/{id}` | ✓ | Update alert status / analyst notes |
| `GET` | `/api/v1/events` | ✓ | List network events (filter by IP, protocol, anomaly) |
| `GET` | `/api/v1/models/status` | ✓ | Active model info and available models |
| `POST` | `/api/v1/models/{id}/activate` | Admin | Switch active ML model |
| `POST` | `/api/v1/replay/start` | ✓ | Start dataset replay |
| `POST` | `/api/v1/replay/stop` | ✓ | Stop replay |
| `GET` | `/api/v1/replay/status` | ✓ | Replay progress |
| `POST` | `/api/v1/evaluations/run` | Admin | Run model benchmark |
| `GET` | `/api/v1/evaluations` | ✓ | Past evaluation results |
| `WS` | `/ws/telemetry` | — | Live event stream |

### WebSocket Protocol

Connect to `ws://localhost:8001/ws/telemetry`. Each message is a JSON payload:

```json
{
  "type": "TELEMETRY_EVENT",
  "event": {
    "id": 1234,
    "source_ip": "10.0.0.5",
    "destination_ip": "192.168.1.1",
    "protocol": "TCP",
    "flow_bytes": 4096,
    "is_anomaly": true,
    "anomaly_score": 0.87,
    "timestamp": 1735000000.0
  },
  "alert": {
    "id": 42,
    "severity": "HIGH",
    "title": "SYN Flood Attack Detected",
    "threat_type": "signature",
    "source_ip": "10.0.0.5",
    "destination_ip": "192.168.1.1",
    "anomaly_score": 0.87
  },
  "stats": {
    "events_processed": 5200,
    "anomalies_detected": 312,
    "alerts_generated": 148,
    "latency_ms": 1.4
  }
}
```

Send `"ping"` to receive `"pong"` for keepalive.

---

## Model Benchmarks

Evaluated on a held-out CIC-IDS2017 split (2,200 flows: 1,000 benign, 1,200 attacks):

| Metric | Isolation Forest | Deep Autoencoder |
|:---|:---:|:---:|
| **Precision** | 93.78% | **95.14%** |
| **Recall (Detection Rate)** | 75.33% | **84.92%** |
| **F1 Score** | 0.8355 | **0.8974** |
| **False Positive Rate** | 6.00% | **5.20%** |
| **Inference Latency** | 3.13 µs/flow | **0.29 µs/flow** |
| **True Negatives** | 940 | **948** |
| **False Positives** | 60 | **52** |
| **False Negatives** | 296 | **181** |
| **True Positives** | 904 | **1019** |

The Autoencoder achieves better precision, recall, and F1 score while running **10× faster** at inference time.

---

## Signature Detection Rules

Four deterministic rules run in parallel with ML scoring:

| Rule | Severity | Trigger Conditions |
|---|---|---|
| **SYN Flood** | HIGH | TCP SYN-only packets (`conn_state: S0/REJ`), forward packet rate > 50/s, zero return traffic |
| **Horizontal Port Scan** | MEDIUM | Flow duration < 0.1s, total bytes < 150, no return traffic, packet rate > 20/s |
| **Volumetric DoS Flood** | CRITICAL | Packet rate > 500/s, average packet size < 120 bytes |
| **Data Exfiltration** | HIGH | Forward bytes > 500 KB, down/up ratio < 0.02, byte rate > 100 KB/s |

An alert is generated when **any** rule fires, regardless of the ML anomaly score.

---

## Project Structure

```
RealTimeNIDS/
├── src/
│   ├── config.py                    # Pydantic Settings — all environment variables
│   ├── api/
│   │   ├── main.py                  # FastAPI app factory, lifespan, router mounting, SPA serving
│   │   ├── auth.py                  # JWT token issuance, bcrypt hashing, RBAC dependencies
│   │   ├── schemas.py               # Pydantic request/response models
│   │   └── routers/
│   │       ├── health.py            # GET /health — pipeline metrics
│   │       ├── auth.py              # POST /auth/token
│   │       ├── alerts.py            # Alerts CRUD + analyst triage
│   │       ├── events.py            # Network event queries
│   │       ├── models.py            # Model status + activation (admin)
│   │       ├── replay.py            # Dataset replay control
│   │       ├── evaluations.py       # Benchmark evaluation runner
│   │       └── websocket.py         # WebSocket hub + ConnectionManager
│   ├── collector/
│   │   ├── pipeline.py              # Async producer/consumer + WebSocket dispatch
│   │   ├── generator.py             # Synthetic flow generator (Mode A)
│   │   ├── zeek_tailer.py           # Zeek log tailer with rotation detection (Mode B)
│   │   └── replay.py                # Offline dataset replay engine (Mode C)
│   ├── data/
│   │   ├── features.py              # 10-feature FlowFeatures schema (Schema v2.0.0)
│   │   ├── normalizer.py            # Zeek JSON → FlowFeatures normalization
│   │   ├── validation.py            # Type and range validators
│   │   └── dataset_loader.py        # CIC-IDS2017 CSV parser + synthetic benchmark generator
│   ├── db/
│   │   ├── models.py                # SQLAlchemy ORM: NetworkEvent, SecurityAlert, User, AuditLog, etc.
│   │   ├── session.py               # Async connection pool + init_db
│   │   └── repository.py            # Async query methods
│   ├── detection/
│   │   ├── engine.py                # HybridDetectionEngine: normalize → ML → signature → severity
│   │   ├── signature.py             # Deterministic signature rules (4 patterns)
│   │   └── severity.py              # Composite scoring + explainability synthesis
│   └── models/
│       ├── isolation_forest.py      # Calibrated Isolation Forest with quantile thresholding
│       ├── autoencoder.py           # PyTorch Deep Autoencoder (reconstruction MSE scoring)
│       ├── evaluator.py             # Side-by-side comparative model evaluation
│       └── trainer.py               # CLI training runner → produces .joblib and .pt files
├── frontend/
│   ├── src/
│   │   ├── App.tsx                  # Root: tab routing, WebSocket client, stats polling
│   │   ├── api.ts                   # Typed REST + authentication client
│   │   ├── types.ts                 # TypeScript interfaces for all API shapes
│   │   └── components/
│   │       ├── Navbar.tsx           # Navigation, live connection indicator, alert badge
│   │       ├── Overview.tsx         # Dashboard metrics, severity chart, live event feed
│   │       ├── AlertsView.tsx       # Alert table, filters, detail modal with explainability
│   │       ├── EventExplorer.tsx    # Raw flow events with IP/protocol/anomaly filters
│   │       ├── ModelManagement.tsx  # Active model card, runtime model switching
│   │       └── EvaluationReports.tsx# Benchmark trigger + comparative metrics table
│   ├── index.html
│   ├── package.json
│   └── vite.config.ts
├── docker/
│   └── Dockerfile                   # 2-stage: Node build (frontend) → Python 3.12 runtime
├── docker-compose.yml               # PostgreSQL 15 + backend service
├── models/
│   ├── autoencoder.pt               # Pre-trained PyTorch Autoencoder checkpoint
│   └── isolation_forest.joblib      # Trained Isolation Forest (excluded from git — retrain locally)
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API.md
│   ├── DATA_PIPELINE.md
│   ├── MODEL_TRAINING.md
│   ├── INSTALLATION.md
│   ├── SECURITY.md
│   ├── TESTING.md
│   └── TROUBLESHOOTING.md
├── tests/                           # pytest suite (17 tests)
├── notebooks/
│   └── 01_training.ipynb            # Interactive model training notebook
├── requirements.txt
├── pytest.ini
├── .env.example                     # Configuration template — copy to .env
└── .gitignore
```

---

## Docker Deployment

One command starts the complete stack (PostgreSQL + backend + dashboard):

```bash
docker compose up --build -d
```

| Service | URL |
|---|---|
| Dashboard | http://localhost:8000 |
| Swagger API | http://localhost:8000/docs |

**Check logs:**
```bash
docker compose logs -f backend   # Backend logs
docker compose logs -f db        # PostgreSQL logs
```

**Stop everything:**
```bash
docker compose down
```

**Stop and wipe database:**
```bash
docker compose down -v
```

The Docker build is two-stage:
1. **Stage 1** (`node:20-alpine`): `npm install && npm run build` — compiles the React frontend to `frontend/dist`
2. **Stage 2** (`python:3.12-slim`): installs Python dependencies and starts Uvicorn, serving both API and compiled frontend

---

## Security Notes

- **Never commit your `.env` file.** It is listed in `.gitignore`.
- Always generate a new `SECRET_KEY` for production: `python3 -c "import secrets; print(secrets.token_hex(32))"`
- Change all default passwords before any deployment.
- Use HTTPS in production — the WebSocket client automatically upgrades to `wss://` when served over HTTPS.
- The `isolation_forest.joblib` and any CSV datasets are excluded from git to prevent accidental data leakage.

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Commit your changes: `git commit -m "feat: add your feature"`
4. Push the branch: `git push origin feature/your-feature`
5. Open a Pull Request

---

## License

This project is licensed under the **MIT License** — see [LICENSE.md](LICENSE.md) for details.

---

## Author

**Siddu Garlapati**  
📧 [siddugarlapati.09@gmail.com](mailto:siddugarlapati.09@gmail.com)  
🔗 [GitHub](https://github.com/otuemre/RealTimeNIDS)
