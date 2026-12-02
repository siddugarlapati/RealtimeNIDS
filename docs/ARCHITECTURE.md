# Architecture & System Design: Production AI Anomaly-Based Intrusion Detection System (AI-IDS)

## 1. Executive Overview

The **RealTimeNIDS AI Anomaly-Based Intrusion Detection System** is an enterprise-grade network security platform designed for high-throughput, low-latency detection of zero-day exploits, volumetric anomalies, scan activity, and evasion techniques. Combining unsupervised machine learning (**calibrated Isolation Forest** and **PyTorch Deep Autoencoders**) with deterministic signature correlation, the system bridges the gap between offline model metrics and live operational reliability.

---

## 2. Target System Architecture

```mermaid
flowchart TD
    subgraph DataCollection [1. Network Telemetry Ingestion]
        ZLive["Live Zeek Monitoring\n(JSON conn.log tailer)"]
        ZReplay["Offline / Replay Engine\n(CIC-IDS2017 / PCAP / Fixtures)"]
        Sim["Sample Telemetry Generator\n(Synthetic & Lab Traffic)"]
    end

    subgraph Preprocessing [2. Data Normalization & Feature Pipeline]
        Validator["Schema Validation\n(Missing values, Inf, Range checks)"]
        Normalizer["Feature Engineering\n(10 Flow Metrics + Units Normalization)"]
        Scaler["Robust Feature Scaler\n(Outlier clipping & Standardization)"]
    end

    subgraph AIEngine [3. Hybrid Detection Engine]
        IForest["Calibrated Isolation Forest\n(Continuous Anomaly Score)"]
        Autoenc["PyTorch Deep Autoencoder\n(Reconstruction Error MSE)"]
        SigEngine["Signature Correlation\n(SYN Flood, Port Scan, Rapid Probe)"]
        SeverityAssess["Explainable Severity Assessor\n(Informational, Low, Med, High, Critical)"]
    end

    subgraph CoreBackend [4. FastAPI Backend & Event Processing]
        Queue["Async Event Queue & Backpressure"]
        APISvc["FastAPI REST & WebSocket Server\n(/api/v1/alerts, /events, /models, etc.)"]
        Auth["JWT & Role-Based Access Control"]
        Audit["Audit Logger & Health Supervisor"]
    end

    subgraph Storage [5. Persistence Layer]
        PG[(PostgreSQL Database\nEvents, Alerts, Models, Audit)]
        Migrations["Alembic Versioned Migrations"]
    end

    subgraph UI [6. Modern Real-Time Dashboard]
        DashSec["Security Overview & Latency"]
        DashAlerts["Alert Management & Analyst Review"]
        DashExplorer["Flow Event Explorer"]
        DashModels["Model Management & Drift"]
        DashEval["CIC-IDS2017 Model Evaluation & Reports"]
    end

    ZLive --> Validator
    ZReplay --> Validator
    Sim --> Validator
    Validator --> Normalizer --> Scaler
    Scaler --> IForest
    Scaler --> Autoenc
    Normalizer --> SigEngine
    IForest --> SeverityAssess
    Autoenc --> SeverityAssess
    SigEngine --> SeverityAssess
    SeverityAssess --> Queue
    Queue --> APISvc
    APISvc --> PG
    Migrations --> PG
    APISvc -- "WebSockets / REST" --> UI
```

---

## 3. Core Architectural Components

### 3.1 Network Telemetry Ingestion
- **Zeek JSON Connection Monitoring**: Efficiently parses structured `conn.log` streams in real time using non-blocking file tailing (`follow` mode with rotation detection).
- **Offline Dataset Replay Engine**: Ingests CIC-IDS2017 flows and PCAP captures at controllable playback speeds (1x to 100x or burst mode).
- **Synthetic Sample Telemetry Generator**: Generates realistic benign and anomalous connection records for development environments without requiring Zeek or root privileges.
- **Health Supervisor**: Monitors log tailer heartbeats, stale file descriptors, and log rotation events.

### 3.2 Data Normalization & Feature Engineering
- **Unified Internal Schema**:
  1. `flow_duration` (seconds, positive float)
  2. `fwd_bytes` (total bytes from originator)
  3. `bwd_bytes` (total bytes from responder)
  4. `flow_bytes` (`fwd_bytes + bwd_bytes`)
  5. `flow_byte_rate` (`flow_bytes / flow_duration`)
  6. `flow_packet_rate` (`(fwd_pkts + bwd_pkts) / flow_duration`)
  7. `pkt_size_avg` (`flow_bytes / (fwd_pkts + bwd_pkts)`)
  8. `down_up_ratio` (`bwd_bytes / max(fwd_bytes, 1.0)`)
  9. `fwd_pkt_rate` (`fwd_pkts / flow_duration`)
  10. `bwd_pkt_rate` (`bwd_pkts / flow_duration`)
- **Leakage Prevention**: Excludes IP addresses, MAC addresses, connection IDs, and ground-truth labels from the model feature matrix.
- **Robustness**: Replaces infinite values, handles zero-duration connections with minimum epsilon floor ($10^{-6}$s), and clamps extreme outlier distributions.

### 3.3 AI Anomaly Detection & Model Governance
- **Calibrated Isolation Forest**:
  - Trained purely on benign baseline flows.
  - Generates raw anomaly scores and normalized scores ($0.0$ to $1.0$).
  - Decision threshold dynamically calibrated using validation quantile (e.g., 95th/99th percentile) rather than arbitrary constants.
- **PyTorch Deep Autoencoder**:
  - Fully connected symmetric autoencoder with bottleneck compression (e.g., $10 \to 8 \to 4 \to 8 \to 10$).
  - Evaluates reconstruction Mean Squared Error (MSE).
  - Flags flows whose reconstruction error exceeds the calibrated threshold.
- **Explainability & Attribution**:
  - Computes feature contribution scores indicating which network metrics deviate furthest from benign baselines.
  - Explains alerts with clear actionable context for security analysts.

### 3.4 Event Correlation & Severity Assessment
- **Deterministic Signature Engine**: Evaluates rule-based signals (SYN Flood, Horizontal Port Scanning, Slowloris patterns).
- **Severity Matrix**:
  - **Critical**: Anomaly score $> 3\sigma$ above threshold combined with signature match or aggressive packet rate.
  - **High**: Strong anomaly score alone ($> 2\sigma$ above threshold) or confirmed signature detection.
  - **Medium**: Moderate anomaly score exceeding threshold with atypical down/up ratio.
  - **Low / Informational**: Minor baseline drift or anomalous flow without attack signatures.

### 3.5 Storage & Persistence Architecture
- **PostgreSQL**:
  - Table `network_events`: Stores raw flow metadata, connection identifiers, and feature vectors.
  - Table `security_alerts`: Stores detected threats, anomaly scores, severity, explanations, and analyst status (`NEW`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`).
  - Table `model_metadata`: Tracks active models, training dates, hyperparameters, calibration thresholds, and feature schemas.
  - Table `model_evaluations`: Stores confusion matrices, Precision, Recall, F1, and FPR metrics across dataset benchmarks.
  - Table `audit_logs`: Records all administrative interventions, model switches, and alert status modifications.
- **Connection Management**: SQLAlchemy 2.0 async engine with connection pooling and automated Alembic schema migrations.

### 3.6 Real-Time Frontend & Operations Dashboard
- Built with **React 18**, **TypeScript**, **Vite**, and **TailwindCSS / Lucide Icons**.
- Real-time event streaming via **WebSocket connection** (`/ws/events`).
- Sub-second reactive UI showing active telemetry rate, live alerts counter, severity breakdowns, flow distributions, model performance benchmarks, and analyst triage workflow.

---

## 4. Operating Modes

| Feature / Mode | Mode A: Offline Evaluation & Replay | Mode B: Live Monitoring |
| :--- | :--- | :--- |
| **Data Ingestion** | CIC-IDS2017 CSV / PCAP / Mock log files | Live Zeek `conn.log` / live packet tap |
| **Model Evaluation** | Precision, Recall, F1, Confusion Matrix | Real-time inference latency & score drift |
| **Replay Controls** | Start, Pause, Stop, Rate throttle (1x-100x) | Continuous daemon / systemd / background task |
| **Storage** | Persists benchmark batches and replay alerts | Durable transactional PostgreSQL logging |
| **Dashboard** | Replay timeline & comparative benchmark graphs | Live alert feed, audio/visual notifications, WebSocket push |
