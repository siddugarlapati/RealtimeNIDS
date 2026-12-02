# Implementation Plan & Feature Inventory: AI-IDS Transformation

## 1. Feature Inventory & Current Repository Audit

An audit of the cloned `RealTimeNIDS` repository reveals several foundational building blocks alongside critical gaps, breaking bugs, and missing components required for a production-grade system.

### 1.1 Feature Inventory Table

| Feature / Component | Initial Status | Technical Finding & Root Cause | Target Plan |
| :--- | :--- | :--- | :--- |
| **Zeek JSON Log Parser** (`zeek_parser.py`) | Partially Implemented | Loads JSON lines into DataFrame with basic math, but lacks streaming/incremental parsing, log rotation handling, schema error recovery, and robust type coercion. | Refactor into `ZeekLogCollector` with streaming cursor, rotation detection, and non-blocking event emissions. |
| **Zeek Log Tailer** (`zeek_monitor.py`) | Implemented but Broken | Contains hardcoded Windows WSL path `\\wsl$\Ubuntu\home\bytiax\...`, uses tab-delimited parsing expecting raw TSV instead of JSON, stores all seen lines in unbounded memory `set()`, crashes on missing features. | Replace with configurable, bounded-queue log streamer supporting both JSON and TSV Zeek outputs with graceful backoff. |
| **Model Serialization & Loading** | Broken / Missing | `DetectionEngine` hardcodes `models/isolation_forest.joblib` and `README.md` references `model/isolation_model.pkl`, but neither file exists in the repository. | Provide a reproducible model training and calibration pipeline that generates and validates trained models upon setup. |
| **Raw Packet Capture** (`packet_capture.py` / `traffic_analyzer.py`) | Implemented but Broken | Packet sniffing uses Scapy which requires root privileges; feature keys emitted (`window_size`, `byte_rate`) do not match keys expected by `detection_engine.py` (`fwd_bytes`, `bwd_bytes`, etc.), crashing with `KeyError`. | Retain Scapy module for optional PCAP/packet capture testing, but harmonize feature extraction schemas across Zeek and Scapy pipelines. |
| **Isolation Forest Engine** (`detection_engine.py`) | Partially Implemented | Implements basic `score_samples` check with hardcoded threshold `-0.5256`. Lacks score calibration, version metadata, feature scaling, model validation, and attribution. | Enhance with continuous calibrated scoring ($0.0-1.0$), quantile-based threshold calibration, and top-contributing feature explainability. |
| **Deep Autoencoder Anomaly Detector** | Missing | No neural network model implemented. | Implement PyTorch-based Deep Autoencoder trained on benign flow baselines, with reconstruction error thresholding and device-agnostic execution (CPU/MPS). |
| **Dataset Pipelines (CIC-IDS2017)** | Partially Implemented | Only exploratory code in `notebooks/01_training.ipynb` referencing non-existent `../dataset/02-14-2018.csv`. Lacks automated CLI tools for dataset validation, benign filtering, and evaluation splits. | Implement `src/data/dataset_loader.py` supporting standard CIC-IDS2017 and sample flow datasets with temporal holdout splits. |
| **Feature Engineering & Normalization** | Missing | No standalone, testable normalization module; math was scattered and duplicated across `zeek_monitor.py`, `zeek_parser.py`, and `01_training.ipynb`. | Create `src/data/normalizer.py`, `src/data/features.py`, and `src/data/validation.py` with strict schema validation and unit tests. |
| **Signature Detection** | Partially Implemented | Hardcoded `syn_flood` and `port_scan` lambdas in `detection_engine.py`, but keys like `tcp_flags` were poorly typed or missing in inputs. | Standardize signature engine with rule definitions and correlation with anomaly scores. |
| **Event Persistence (Database)** | Missing | No database schema or persistence layer. Only logs to file in `alert_system.py`. | Implement SQLAlchemy 2.0 models + PostgreSQL persistence (with SQLite fallback for self-contained testing), migrations, and connection pooling. |
| **FastAPI Backend REST & WebSocket** | Missing | No REST API or WebSocket service exists. | Build FastAPI backend with `/api/v1/health`, `/stats`, `/alerts`, `/events`, `/models`, `/replay`, and `/evaluations`, plus `/ws/events` for real-time streaming. |
| **Web Dashboard** | Missing | No frontend application exists. | Build modern, high-aesthetic React + TypeScript + Vite dashboard with Lucide icons, glassmorphic styling, and live WebSocket feed. |
| **Automated Testing Suite** | Missing | Zero tests exist in the repository. | Build comprehensive unit tests, integration tests, pipeline tests, and ML benchmark evaluation tests. |
| **Docker & DevSecOps** | Implemented but Broken | `docker/Dockerfile` had invalid `COPY .. .` instruction, referenced non-existent files, lacked PostgreSQL service, and had no compose configuration. | Rebuild standard multi-stage Dockerfile and `docker-compose.yml` for Backend, Frontend, and PostgreSQL. |
| **Security & RBAC** | Missing | No authentication, no audit logs, no API secret management. | Add JWT auth, API key protection for admin routes, input validation, and audit logging. |

---

## 2. Implementation Roadmap & Milestones

### Phase 1: Environment & Foundational Data Pipeline
- Normalize `requirements.txt` and install all production dependencies.
- Implement `src/data/validation.py`: Validate raw telemetry records, types, ranges, and missing values.
- Implement `src/data/features.py` & `src/data/normalizer.py`: Standardize the 10 core flow features, robust scaling, and schema versioning.
- Create unit tests verifying normalization math, handling of infinities, zero divisions, and schema validation.

### Phase 2: Dual AI Anomaly Engine (Isolation Forest & PyTorch Autoencoder)
- Implement `src/models/isolation_forest.py`: Train, calibrate, and serialize Isolation Forest with feature schema metadata and reproducible seed.
- Implement `src/models/autoencoder.py`: PyTorch Deep Autoencoder with MSE reconstruction error, validation quantile thresholding, and state dictionary persistence.
- Implement `src/models/evaluator.py`: Cross-model evaluation workflow comparing Precision, Recall, F1, FPR, FNR, and latency on identical held-out test scenarios.
- Implement `src/models/trainer.py`: CLI and programmatic training runner using benign traffic splits.
- Train and save initial production baseline models so the system is immediately functional.

### Phase 3: Telemetry Collection & Replay Engine
- Implement `src/collector/zeek_tailer.py`: Non-blocking Zeek JSON/TSV connection log streamer with rotation recovery.
- Implement `src/collector/replay.py`: Controllable flow replay engine for PCAP/CSV/fixture events.
- Implement `src/collector/generator.py`: Realistic sample telemetry generator for development and demonstration without Zeek.

### Phase 4: Database Layer & Persistence
- Design schema in `src/db/models.py`: `NetworkEvent`, `SecurityAlert`, `ModelMetadata`, `ModelEvaluation`, `AuditLog`, `User`.
- Implement `src/db/session.py`: Async and sync connection management, pooling, auto-creation of tables.
- Implement repository services for events, alerts, and metrics.

### Phase 5: Event Processing & Severity Assessment
- Implement `src/detection/engine.py`: Unified pipeline orchestrating normalization, model inference, signature rules, explainability attribution, and severity scoring.
- Implement `src/detection/severity.py`: Configurable severity matrix (Informational, Low, Medium, High, Critical).
- Implement async worker queue with backpressure.

### Phase 6: FastAPI Backend & Real-Time Communication
- Implement REST API endpoints:
  - `GET /api/v1/health`, `GET /api/v1/ready`
  - `GET /api/v1/stats` (event counts, anomaly rate, latency)
  - `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}`, `PATCH /api/v1/alerts/{id}`
  - `GET /api/v1/events` (paginated flow explorer)
  - `GET /api/v1/models`, `POST /api/v1/models/{id}/activate`
  - `POST /api/v1/replay/start`, `POST /api/v1/replay/stop`
  - `GET /api/v1/evaluations`, `POST /api/v1/evaluations/run`
  - `POST /api/v1/auth/token` (JWT authentication)
- Implement WebSocket endpoint `/ws/telemetry` for live updates.

### Phase 7: Modern Real-Time Dashboard (React + TypeScript + Vite)
- Initialize modern frontend in `frontend/` with Vite, React, TypeScript, TailwindCSS, and Lucide icons.
- Implement 5 core views:
  1. **Security Overview**: Live metrics, alerts summary, throughput, detection latency gauge.
  2. **Alert Management**: Filterable, searchable, triageable alert queue with analyst review workflows.
  3. **Event Explorer**: Searchable paginated flow records with detailed feature inspector.
  4. **Model Management**: Active model inspection, threshold calibration controls, feature schemas.
  5. **Evaluations & Reports**: Benchmark metrics comparison (IForest vs. Autoencoder), confusion matrices.
- Build production frontend assets and configure FastAPI static mounting.

### Phase 8: Testing, Hardening & Documentation
- Comprehensive test suite (`pytest`):
  - Unit tests for feature extraction, model inference, severity logic, and log parsing.
  - Integration tests for collector-to-database, alert persistence, and API routes.
  - End-to-end replay test verifying alerts flow through to WebSocket/REST endpoints.
- Production Docker compose configuration.
- Comprehensive technical documentation across `docs/` and updated `README.md`.
