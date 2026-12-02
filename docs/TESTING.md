# Testing & Quality Assurance Guide: AI-IDS

AI-IDS features a testing suite spanning unit tests, pipeline integration tests, API validation, and machine learning benchmark evaluations.

---

## 1. Test Suite Architecture

```
tests/
├── conftest.py                 # Pytest fixtures, test database setup, auth tokens
├── test_data_pipeline.py       # Unit tests: normalization, validation, sanitize math
├── test_models.py              # Unit tests: Isolation Forest, Autoencoder, serialization
├── test_detection_engine.py    # Unit tests: signature rules, severity assessment
├── test_api.py                 # Integration tests: REST API routes & auth RBAC
└── test_integration.py        # End-to-end test: ingestion -> inference -> PostgreSQL
```

---

## 2. Executing Tests

### Run All Tests
```bash
PYTHONPATH=. .venv/bin/pytest -v tests/
```

### Run Unit Tests Only
```bash
PYTHONPATH=. .venv/bin/pytest -v tests/test_data_pipeline.py tests/test_models.py tests/test_detection_engine.py
```

### Run API & Integration Tests
```bash
PYTHONPATH=. .venv/bin/pytest -v tests/test_api.py tests/test_integration.py
```

### Test Coverage Report
```bash
PYTHONPATH=. .venv/bin/pytest --cov=src tests/
```

---

## 3. Test Coverage Highlights

- **Data Pipeline**:
  - `test_sanitize_float`: Verifies float coercion from nulls, strings, infinities, and NaNs.
  - `test_validate_raw_flow`: Asserts rejection of negative durations and invalid objects.
  - `test_zeek_json_normalization`: Confirms accurate mapping of Zeek JSON to canonical 10-feature schema.
  - `test_zero_duration_fallback`: Ensures division-by-zero protection with epsilon duration floor.
- **AI Models**:
  - `test_isolation_forest_fit_and_predict`: Fits on benign flows, calibrates threshold, validates predictions, asserts persistence.
  - `test_autoencoder_fit_and_predict`: Trains PyTorch neural network, asserts reconstruction error, verifies checkpointing.
  - `test_model_evaluator`: Measures Precision, Recall, F1, and Latency on held-out test split.
- **Hybrid Detection**:
  - `test_signature_rules`: Validates detection of SYN floods and port scan probes.
  - `test_severity_assessment`: Asserts multi-signal correlation and explainable attribution output.
- **End-to-End Integration**:
  - `test_end_to_end_pipeline_processing`: Ingests test attack flow, verifies async processing, asserts PostgreSQL durable record and alert retrieval.
