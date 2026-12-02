# Troubleshooting Guide: AI-IDS

## 1. Common Issues & Solutions

### Issue 1: `[Errno 48] Address already in use`
- **Symptom**: `uvicorn` fails to bind to port 8000.
- **Cause**: Another service (such as AirPlay Receiver on macOS or another web server) is already listening on port 8000.
- **Solution**: Set `PORT=8001` or `PORT=8080` in `.env`:
  ```ini
  PORT=8001
  ```
  Launch uvicorn specifying `--port 8001`:
  ```bash
  PYTHONPATH=. .venv/bin/uvicorn src.api.main:app --host 0.0.0.0 --port 8001
  ```

---

### Issue 2: `FileNotFoundError: models/isolation_forest.joblib`
- **Symptom**: Model loading fails during startup.
- **Cause**: Initial models have not yet been trained and calibrated on the machine.
- **Solution**: Run the training pipeline to generate baseline checkpoints:
  ```bash
  PYTHONPATH=. .venv/bin/python -m src.models.trainer
  ```

---

### Issue 3: `psycopg.OperationalError: connection to server on socket failed`
- **Symptom**: Backend crashes trying to reach PostgreSQL.
- **Cause**: Local PostgreSQL service is stopped or database does not exist.
- **Solution**:
  1. Verify PostgreSQL service status:
     ```bash
     pg_isready
     ```
  2. Create database:
     ```bash
     createdb ai_ids
     ```
  3. Ensure `DATABASE_URL` in `.env` matches your local username and socket.
  4. (Alternative) Run containerized PostgreSQL:
     ```bash
     docker compose up -d db
     ```

---

### Issue 4: Zeek log file not generating or updating (Mode B)
- **Symptom**: Pipeline receives 0 events in `zeek` mode.
- **Cause**: Zeek is not running or writing to a different directory.
- **Solution**:
  1. Ensure Zeek is started with JSON output:
     ```bash
     sudo zeek -i <interface> -C -e "redef LogAscii::use_json=T;"
     ```
  2. Check path in `.env`:
     ```ini
     ZEEK_LOG_PATH=/actual/path/to/conn.log
     ```
  3. Switch to `TELEMETRY_MODE=sample` for testing if Zeek is not installed.

---

### Issue 5: WebSocket Disconnections in Browser
- **Symptom**: Dashboard status badge toggles between "LIVE FEED" and "DISCONNECTED".
- **Cause**: Reverse proxy or browser blocking WebSocket upgrades, or port mismatch.
- **Solution**: The dashboard automatically attempts reconnection every 3 seconds. Verify backend terminal logs for client connection confirmations.
