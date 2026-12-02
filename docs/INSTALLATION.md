# Installation Guide: AI-IDS

This guide covers setting up the **RealTimeNIDS AI Anomaly-Based Intrusion Detection System** for local development, production, and containerized deployment.

---

## 1. System Prerequisites

| Component | Minimum Version | Recommended | Notes |
| :--- | :--- | :--- | :--- |
| **Python** | 3.10+ | 3.12 | Core backend, PyTorch, Scikit-Learn |
| **Node.js** | 18+ | 20 LTS | Vite + React + TypeScript Dashboard |
| **npm** | 9+ | 10+ | Frontend package manager |
| **PostgreSQL** | 14+ | 15+ | Transactional telemetry persistence |
| **Zeek** (Optional for Mode B) | 5.0+ | 6.0+ | Live structured flow generation |
| **Docker & Compose** | 24+ | Latest | Containerized execution |

---

## 2. Quick Setup (Local Environment)

### Step 1: Clone Repository & Create Feature Branch
```bash
git clone https://github.com/otuemre/RealTimeNIDS.git
cd RealTimeNIDS
git checkout feature/complete-ai-ids
```

### Step 2: Configure Python Virtual Environment
```bash
# Using uv (recommended)
uv venv .venv --python 3.12
source .venv/bin/activate
uv pip install -r requirements.txt

# Or using standard python venv:
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Step 3: Configure Environment Variables
Copy `.env.example` to `.env` and adjust your PostgreSQL credentials:
```bash
cp .env.example .env
```
Key settings in `.env`:
```ini
PORT=8001
HOST=0.0.0.0
DATABASE_URL=postgresql+psycopg://garlapati@localhost:5432/ai_ids
TELEMETRY_MODE=sample
DEFAULT_MODEL=isolation_forest
ADMIN_USERNAME=admin
ADMIN_PASSWORD=admin_secure_pass_ids_2026
```

### Step 4: Setup PostgreSQL Database
```bash
# Create PostgreSQL database
createdb ai_ids

# Initialize tables automatically via script
PYTHONPATH=. .venv/bin/python -c "
import asyncio
from src.db.session import init_db
asyncio.run(init_db())
"
```

### Step 5: Train Initial Baseline Models
Train both Calibrated Isolation Forest and PyTorch Deep Autoencoder models:
```bash
PYTHONPATH=. .venv/bin/python -m src.models.trainer
```
Checkpoints will be saved to `models/isolation_forest.joblib` and `models/autoencoder.pt`.

### Step 6: Build Frontend Dashboard
```bash
cd frontend
npm install
npm run build
cd ..
```

### Step 7: Launch System
```bash
# Run backend (which serves API and built dashboard directly on port 8001)
PYTHONPATH=. .venv/bin/uvicorn src.api.main:app --host 0.0.0.0 --port 8001
```
Open your browser at **`http://localhost:8001`**.

---

## 3. Docker Deployment

Deploy the entire stack with a single command using Docker Compose:

```bash
docker compose up --build -d
```

Verify services:
```bash
docker compose ps
docker compose logs -f backend
```

Access points:
- Web Dashboard: `http://localhost:8000`
- REST API Documentation: `http://localhost:8000/docs`
- PostgreSQL: `localhost:5432`

---

## 4. Live Zeek Telemetry Setup (Mode B)

To monitor a real network interface:
1. Install Zeek:
   ```bash
   sudo apt update && sudo apt install -y zeek
   ```
2. Start Zeek monitoring on your authorized interface (e.g., `eth0` or `en0`):
   ```bash
   sudo zeek -i eth0 -C -e "redef LogAscii::use_json=T;"
   ```
3. Set in `.env`:
   ```ini
   TELEMETRY_MODE=zeek
   ZEEK_LOG_PATH=/path/to/conn.log
   ```
4. Restart backend or use `python src/realtime_nids/zeek_monitor.py /path/to/conn.log`.
