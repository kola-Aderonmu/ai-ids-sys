# 🛡️ AI-Powered Intrusion Detection System (IDS)

A production-grade network intrusion detection system using **Random Forest** and **Neural Network** ensemble ML to detect anomalous network traffic in real time — including zero-day attacks that bypass traditional signature-based detection.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    AI-Powered IDS Stack                     │
│                                                             │
│  ┌──────────┐    ┌───────────────┐    ┌──────────────────┐ │
│  │  Scapy   │───►│  Flow Engine  │───►│  ML Classifier   │ │
│  │ Sniffer  │    │  (5-tuple)    │    │  RF + NN Ensemble│ │
│  └──────────┘    └───────────────┘    └────────┬─────────┘ │
│                                                │            │
│  ┌─────────────────────────────────────────────▼──────────┐ │
│  │               Alert Manager                            │ │
│  │   logs + queue + history ring buffer                   │ │
│  └───────────────────────────┬─────────────────────────── ┘ │
│                              │                              │
│  ┌───────────────────────────▼────────────────────────────┐ │
│  │     FastAPI REST Server  +  SSE Stream                 │ │
│  └───────────────────────────┬────────────────────────────┘ │
│                              │                              │
│  ┌───────────────────────────▼────────────────────────────┐ │
│  │         React Dashboard (live charts & alerts)          │ │
│  └─────────────────────────────────────────────────────── ┘ │
└─────────────────────────────────────────────────────────────┘
```

---

## Detected Attack Types

| ID | Type | Description |
|----|------|-------------|
| 0  | Normal | Legitimate traffic |
| 1  | DoS/DDoS | SYN floods, volumetric attacks |
| 2  | Port Scan | Reconnaissance / nmap scans |
| 3  | Brute Force | SSH/RDP/FTP credential attacks |
| 4  | Data Exfiltration | Large outbound transfers, DNS tunneling |
| 5  | Zero-Day Anomaly | Unknown patterns via anomaly detection |

---

## Quick Start

### 1. Install Dependencies

```bash
python -m venv .venv
source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

> **Note:** For Neural Network support, uncomment `tensorflow` in `requirements.txt`

### 2. Train the Model

```bash
python ids_engine.py
```

Output:
```
[+] Generating synthetic traffic dataset (5000 samples)...
[+] Training Random Forest...
  Accuracy : 0.9730
  Precision: 0.9745
  Recall   : 0.9730
  F1 Score : 0.9731
[+] Model saved to models/rf_ids.pkl
```

### 3a. Run Simulation Mode

```bash
python packet_monitor.py --simulate
```

### 3b. Run Live Capture (requires root)

```bash
# Linux/macOS
sudo python packet_monitor.py --iface eth0

# Windows (run as Administrator)
python packet_monitor.py --iface "Ethernet"
```

### 4. Start the API Server

```bash
python dashboard_api.py --port 8000
```

### 5. Open the Dashboard

Open `dashboard.html` in your browser (or point it at `http://localhost:8000`).

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Health check |
| GET | `/stats` | Detection statistics |
| GET | `/alerts?limit=50` | Recent alerts |
| GET | `/timeline` | Time-series traffic data |
| GET | `/model/importances` | Feature importance scores |
| POST | `/classify` | Classify a single traffic sample |
| GET | `/stream` | SSE live alert stream |

### Classify Example

```bash
curl -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"features": [1460, 64, 0, 54321, 80, 2, 0, 100, 1500.0, 120000.0, 1400.0, 50.0, 100, 5.0, 2.0, 1, 1, 0.95, 0.02, 1.2]}'
```

Response:
```json
{
  "label_id": 1,
  "label": "DoS",
  "is_malicious": true,
  "confidence": 97.4,
  "class_probabilities": {
    "Normal": 1.2,
    "DoS": 97.4,
    "Port Scan": 0.8,
    ...
  }
}
```

---

## Feature Engineering

The system extracts **20 features** from each network flow:

```
Packet-level:        pkt_size, ttl, protocol, src_port, dst_port,
                     tcp_flags, fragment_flag

Flow-level:          flow_duration, pkts_per_sec, bytes_per_sec,
                     avg_pkt_size, std_pkt_size, pkt_count,
                     inter_arrival_mean, inter_arrival_std

Behavioral:          unique_dst_ips, unique_dst_ports, syn_ratio,
                     error_ratio, payload_entropy
```

---

## ML Model Details

### Random Forest
- 200 estimators, max_depth=20
- Class-balanced sampling
- StandardScaler normalization
- ~97% accuracy on synthetic benchmark

### Neural Network (optional, requires TensorFlow)
- 3-layer dense: 128 → 64 → 32 → softmax(6)
- BatchNorm + Dropout regularization
- Early stopping + LR scheduling

### Ensemble
- Soft voting: 60% RF + 40% NN
- Improves robustness on edge cases

---

## Extending the System

### Add a new attack type
1. Add a method to `TrafficFeatureGenerator` in `ids_engine.py`
2. Add the new label to `ATTACK_TYPES`
3. Retrain: `python ids_engine.py`

### Use real data (NSL-KDD / CICIDS)
```python
import pandas as pd
from ids_engine import EnsembleIDS, FEATURE_NAMES

df = pd.read_csv("KDDTrain+.csv")
X = df[FEATURE_NAMES].values
y = df["label"].values
model = EnsembleIDS()
model.train(X, y)
```

### Deploy with Docker
```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
CMD ["python", "dashboard_api.py", "--host", "0.0.0.0", "--port", "8000"]
```

---

## File Structure

```
ai_ids/
├── ids_engine.py        # ML models + feature generator
├── packet_monitor.py    # Scapy packet capture + flow engine
├── dashboard_api.py     # FastAPI REST server
├── dashboard.html       # Frontend dashboard (open in browser)
├── requirements.txt     # Python dependencies
├── ids_alerts.log       # Alert log file (auto-created)
└── models/
    ├── rf_ids.pkl        # Trained Random Forest (auto-created)
    └── metrics.json      # Training metrics (auto-created)
```

---

## Security Considerations

- Run in a **dedicated VM or container** — never on production hardware without isolation
- Use **read-only** capture interfaces where possible
- Log files may contain sensitive IP data — apply appropriate retention policies
- The model is trained on synthetic data — retrain on real captured traffic for production use

---

## License

MIT License — free to use, modify, and distribute.
