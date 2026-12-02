# AI Anomaly Detection Models & Training Guide

## 1. Overview

AI-IDS incorporates two unsupervised anomaly detection architectures trained strictly on benign baseline network traffic:
1. **Calibrated Isolation Forest** (Tree-based partitioning)
2. **PyTorch Deep Autoencoder** (Neural reconstruction error)

Both models output continuous anomaly scores normalized to $[0.0, 1.0]$ and support dynamic threshold calibration using validation set quantiles.

---

## 2. Model Architectures

### 2.1 Calibrated Isolation Forest (`src/models/isolation_forest.py`)
- **Base Algorithm**: `sklearn.ensemble.IsolationForest(n_estimators=100, random_state=42)`
- **Preprocessing**: `RobustScaler` (centers features using median and interquartile range to resist outlier contamination).
- **Threshold Calibration**:
  Benign calibration flows are scored via `score_samples`. The decision threshold is calibrated to the 95th percentile quantile ($q=0.95$) of negative scores:
  $$\text{Threshold} = Q_{0.95}(-\text{score\_samples}(X_{\text{calib}}))$$
- **Explainability**: Measures per-feature deviation from benign reference distribution medians normalized by IQR:
  $$\text{Deviation}_i = \frac{|x_i - \text{Median}_i|}{\text{IQR}_i}$$

### 2.2 PyTorch Deep Autoencoder (`src/models/autoencoder.py`)
- **Architecture**:
  - Input Layer: 10 dimensions
  - Encoder: `Linear(10, 8)` $\to$ `BatchNorm1d` $\to$ `LeakyReLU(0.1)` $\to$ `Linear(8, 4)` $\to$ `LeakyReLU(0.1)` (4-dimensional bottleneck)
  - Decoder: `Linear(4, 8)` $\to$ `BatchNorm1d` $\to$ `LeakyReLU(0.1)` $\to$ `Linear(8, 10)`
- **Loss Function**: Mean Squared Error (MSE) reconstruction loss:
  $$\text{MSE}(x, \hat{x}) = \frac{1}{10} \sum_{i=1}^{10} (x_i - \hat{x}_i)^2$$
- **Threshold Calibration**: Calibrated to 95th percentile reconstruction MSE on benign validation traffic.
- **Explainability**: Attribution pinpointed to features with highest squared reconstruction error $(x_i - \hat{x}_i)^2$.

---

## 3. Training & Evaluation Commands

### Train Models on Synthetic CIC-IDS Benchmark
```bash
PYTHONPATH=. .venv/bin/python -m src.models.trainer
```

### Train on Custom CIC-IDS2017 CSV Dataset
```bash
PYTHONPATH=. .venv/bin/python -m src.models.trainer \
  --dataset /path/to/TrafficLabelling/Wednesday-workingHours.pcap_ISCX.csv \
  --output-dir models/ \
  --quantile 0.95
```

### Measured Benchmark Results (CIC-IDS Benchmark)

| Metric | Isolation Forest | Deep Autoencoder | Winner |
| :--- | :--- | :--- | :--- |
| **Precision** | 93.78% | **95.14%** | Deep Autoencoder |
| **Recall (Detection Rate)** | 75.33% | **84.92%** | Deep Autoencoder |
| **F1 Score** | 0.8355 | **0.8974** | Deep Autoencoder |
| **False Positive Rate (FPR)** | 6.00% | **5.20%** | Deep Autoencoder |
| **Inference Latency** | 3.13 µs/flow | **0.29 µs/flow** | Deep Autoencoder |
