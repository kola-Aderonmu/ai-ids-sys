"""
AI-Powered Intrusion Detection System - ML Engine
Trains and evaluates Random Forest + Neural Network classifiers
on network traffic features to detect anomalies.
"""

import numpy as np
import pandas as pd
import pickle
import os
import json
import time
from datetime import datetime

# ML Libraries
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix,
    accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
)
import warnings
warnings.filterwarnings("ignore")

# Optional TensorFlow Neural Network
try:
    import tensorflow as tf
    from tensorflow import keras
    from tensorflow.keras import layers
    TF_AVAILABLE = True
except ImportError:
    TF_AVAILABLE = False
    print("[INFO] TensorFlow not found. Only Random Forest will be used.")


# ─────────────────────────────────────────────
#  FEATURE DEFINITIONS
# ─────────────────────────────────────────────

FEATURE_NAMES = [
    # Packet-level
    "pkt_size",           # Payload size in bytes
    "ttl",                # Time-To-Live value
    "protocol",           # 0=TCP, 1=UDP, 2=ICMP, 3=other
    "src_port",           # Source port (normalized)
    "dst_port",           # Destination port (normalized)
    "tcp_flags",          # SYN/ACK/FIN flags encoded as int
    "fragment_flag",      # Is packet fragmented?

    # Flow-level (computed over a sliding window)
    "flow_duration",      # Duration of the flow in ms
    "pkts_per_sec",       # Packets per second
    "bytes_per_sec",      # Bytes per second
    "avg_pkt_size",       # Average packet size in flow
    "std_pkt_size",       # Std deviation of packet sizes
    "pkt_count",          # Total packet count in flow
    "inter_arrival_mean", # Mean inter-arrival time (ms)
    "inter_arrival_std",  # Std of inter-arrival times

    # Behavioral
    "unique_dst_ips",     # Number of unique destination IPs
    "unique_dst_ports",   # Number of unique destination ports
    "syn_ratio",          # Ratio of SYN packets in flow
    "error_ratio",        # RST/FIN anomaly ratio
    "payload_entropy",    # Shannon entropy of payload bytes
]

ATTACK_TYPES = {
    0: "Normal",
    1: "DoS",
    2: "Port Scan",
    3: "Brute Force",
    4: "Data Exfil",
    5: "Zero-Day Anomaly"
}


# ─────────────────────────────────────────────
#  TRAFFIC FEATURE GENERATOR (Synthetic Data)
# ─────────────────────────────────────────────

class TrafficFeatureGenerator:
    """
    Generates synthetic but realistic network traffic feature vectors.
    Mimics the NSL-KDD / CICIDS dataset distributions.
    """

    def __init__(self, seed=42):
        self.rng = np.random.default_rng(seed)

    def _entropy(self, size):
        """Simulate payload entropy."""
        if size == 0:
            return 0.0
        base = self.rng.uniform(3.5, 7.5)
        return float(np.clip(base + self.rng.normal(0, 0.5), 0, 8))

    def normal_traffic(self, n=1000):
        rows = []
        for _ in range(n):
            pkt_size = int(self.rng.integers(40, 1460))
            rows.append([
                pkt_size,
                self.rng.integers(60, 128),        # ttl
                self.rng.choice([0, 1, 2], p=[.6,.35,.05]),  # protocol
                self.rng.integers(1024, 65535),    # src_port
                self.rng.choice([80, 443, 22, 53, 8080,
                                  8443, 3306, 5432,
                                  self.rng.integers(1024, 65535)]),
                self.rng.integers(0, 64),          # tcp_flags
                0,                                 # not fragmented
                self.rng.integers(100, 30000),     # flow_duration ms
                self.rng.uniform(1, 50),           # pkts/sec
                self.rng.uniform(500, 50000),      # bytes/sec
                self.rng.uniform(200, 1200),       # avg_pkt_size
                self.rng.uniform(0, 300),          # std_pkt_size
                self.rng.integers(2, 200),         # pkt_count
                self.rng.uniform(5, 500),          # inter_arrival_mean
                self.rng.uniform(0, 200),          # inter_arrival_std
                self.rng.integers(1, 5),           # unique_dst_ips
                self.rng.integers(1, 10),          # unique_dst_ports
                self.rng.uniform(0.01, 0.1),       # syn_ratio
                self.rng.uniform(0.0, 0.02),       # error_ratio
                self._entropy(pkt_size),           # payload_entropy
            ])
        return np.array(rows, dtype=float), np.zeros(n, dtype=int)

    def dos_attack(self, n=300):
        rows = []
        for _ in range(n):
            rows.append([
                self.rng.integers(40, 80),
                self.rng.integers(40, 64),
                0,                                  # TCP
                self.rng.integers(1024, 65535),
                self.rng.choice([80, 443]),
                2,                                  # SYN flag
                self.rng.choice([0, 1]),
                self.rng.integers(1, 500),
                self.rng.uniform(1000, 100000),     # flood
                self.rng.uniform(40000, 8000000),
                self.rng.uniform(40, 80),
                self.rng.uniform(0, 10),
                self.rng.integers(1000, 100000),
                self.rng.uniform(0.001, 0.01),
                self.rng.uniform(0, 0.005),
                self.rng.integers(1, 3),
                self.rng.integers(1, 3),
                self.rng.uniform(0.9, 1.0),         # almost all SYN
                self.rng.uniform(0.0, 0.05),
                self.rng.uniform(0.5, 2.0),
            ])
        return np.array(rows, dtype=float), np.ones(n, dtype=int)

    def port_scan(self, n=200):
        rows = []
        for _ in range(n):
            rows.append([
                self.rng.integers(40, 60),
                self.rng.integers(60, 128),
                0,
                self.rng.integers(1024, 65535),
                self.rng.integers(1, 65535),
                2,                                   # SYN
                0,
                self.rng.integers(1000, 60000),
                self.rng.uniform(10, 500),
                self.rng.uniform(400, 30000),
                self.rng.uniform(40, 60),
                self.rng.uniform(0, 5),
                self.rng.integers(50, 5000),
                self.rng.uniform(0.5, 50),
                self.rng.uniform(0, 20),
                self.rng.integers(1, 5),
                self.rng.integers(50, 1000),         # many unique ports ← key
                self.rng.uniform(0.7, 1.0),
                self.rng.uniform(0.3, 0.9),          # high error (RST replies)
                self.rng.uniform(0.2, 1.0),
            ])
        return np.array(rows, dtype=float), np.full(n, 2, dtype=int)

    def brute_force(self, n=200):
        rows = []
        for _ in range(n):
            rows.append([
                self.rng.integers(200, 600),
                self.rng.integers(60, 128),
                0,
                self.rng.integers(1024, 65535),
                self.rng.choice([22, 3389, 21, 23]),  # SSH/RDP/FTP/Telnet
                self.rng.integers(16, 32),
                0,
                self.rng.integers(5000, 300000),
                self.rng.uniform(2, 20),
                self.rng.uniform(400, 12000),
                self.rng.uniform(200, 600),
                self.rng.uniform(10, 50),
                self.rng.integers(20, 500),
                self.rng.uniform(100, 2000),
                self.rng.uniform(10, 100),
                self.rng.integers(1, 2),
                self.rng.integers(1, 2),
                self.rng.uniform(0.0, 0.05),
                self.rng.uniform(0.2, 0.8),           # many errors
                self.rng.uniform(3.0, 5.0),           # structured payloads
            ])
        return np.array(rows, dtype=float), np.full(n, 3, dtype=int)

    def data_exfiltration(self, n=150):
        rows = []
        for _ in range(n):
            rows.append([
                self.rng.integers(800, 1460),
                self.rng.integers(60, 128),
                self.rng.choice([0, 1]),
                self.rng.integers(1024, 65535),
                self.rng.choice([443, 80, 53, 4444, 8443]),
                self.rng.integers(16, 32),
                self.rng.choice([0, 1]),
                self.rng.integers(60000, 3600000),    # long duration
                self.rng.uniform(0.1, 5),
                self.rng.uniform(100000, 1000000),    # large data out
                self.rng.uniform(800, 1460),
                self.rng.uniform(0, 100),
                self.rng.integers(50, 5000),
                self.rng.uniform(200, 5000),
                self.rng.uniform(50, 500),
                self.rng.integers(1, 3),
                self.rng.integers(1, 3),
                self.rng.uniform(0.0, 0.05),
                self.rng.uniform(0.0, 0.05),
                self.rng.uniform(6.0, 8.0),          # high entropy (encrypted/compressed)
            ])
        return np.array(rows, dtype=float), np.full(n, 4, dtype=int)

    def zero_day(self, n=100):
        """Simulates unknown attack patterns — subtle anomalies."""
        rows = []
        for _ in range(n):
            rows.append([
                self.rng.integers(100, 900),
                self.rng.integers(1, 30),             # unusual TTL
                self.rng.choice([0, 1, 2, 3]),
                self.rng.integers(1, 1024),           # low src port
                self.rng.integers(1, 65535),
                self.rng.integers(60, 127),           # unusual flag combos
                self.rng.choice([0, 1]),
                self.rng.integers(50, 10000),
                self.rng.uniform(0.5, 200),
                self.rng.uniform(1000, 500000),
                self.rng.uniform(100, 900),
                self.rng.uniform(100, 400),
                self.rng.integers(5, 1000),
                self.rng.uniform(5, 1000),
                self.rng.uniform(50, 600),
                self.rng.integers(10, 100),
                self.rng.integers(10, 200),
                self.rng.uniform(0.1, 0.8),
                self.rng.uniform(0.1, 0.7),
                self.rng.uniform(4.0, 7.5),
            ])
        return np.array(rows, dtype=float), np.full(n, 5, dtype=int)

    def generate_dataset(self, total=2000):
        """Generate a balanced synthetic dataset."""
        splits = [
            self.normal_traffic(int(total * 0.50)),
            self.dos_attack(int(total * 0.15)),
            self.port_scan(int(total * 0.12)),
            self.brute_force(int(total * 0.10)),
            self.data_exfiltration(int(total * 0.08)),
            self.zero_day(int(total * 0.05)),
        ]
        X = np.vstack([s[0] for s in splits])
        y = np.concatenate([s[1] for s in splits])
        return X, y


# ─────────────────────────────────────────────
#  RANDOM FOREST IDS MODEL
# ─────────────────────────────────────────────

class RandomForestIDS:
    def __init__(self, n_estimators=200, max_depth=20):
        self.clf = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        )
        self.scaler = StandardScaler()
        self.trained = False

    def train(self, X, y):
        X_scaled = self.scaler.fit_transform(X)
        self.clf.fit(X_scaled, y)
        self.trained = True

    def predict(self, X):
        return self.clf.predict(self.scaler.transform(X))

    def predict_proba(self, X):
        return self.clf.predict_proba(self.scaler.transform(X))

    def feature_importances(self):
        return dict(zip(FEATURE_NAMES, self.clf.feature_importances_))

    def save(self, path="models/rf_ids.pkl"):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump({"clf": self.clf, "scaler": self.scaler}, f)

    def load(self, path="models/rf_ids.pkl"):
        with open(path, "rb") as f:
            d = pickle.load(f)
        self.clf = d["clf"]
        self.scaler = d["scaler"]
        self.trained = True


# ─────────────────────────────────────────────
#  NEURAL NETWORK IDS MODEL
# ─────────────────────────────────────────────

class NeuralNetIDS:
    def __init__(self, input_dim=20, num_classes=6):
        self.input_dim = input_dim
        self.num_classes = num_classes
        self.scaler = StandardScaler()
        self.model = None
        self.trained = False

    def build(self):
        if not TF_AVAILABLE:
            raise RuntimeError("TensorFlow is required for NeuralNetIDS.")
        inp = keras.Input(shape=(self.input_dim,), name="features")
        x = layers.Dense(128, activation="relu")(inp)
        x = layers.BatchNormalization()(x)
        x = layers.Dropout(0.3)(x)
        x = layers.Dense(64, activation="relu")(x)
        x = layers.BatchNormalization()(x)
        x = layers.Dropout(0.2)(x)
        x = layers.Dense(32, activation="relu")(x)
        out = layers.Dense(self.num_classes, activation="softmax", name="output")(x)
        self.model = keras.Model(inp, out)
        self.model.compile(
            optimizer=keras.optimizers.Adam(1e-3),
            loss="sparse_categorical_crossentropy",
            metrics=["accuracy"]
        )
        return self.model

    def train(self, X, y, epochs=50, batch_size=64):
        X_scaled = self.scaler.fit_transform(X)
        if self.model is None:
            self.build()
        self.model.fit(
            X_scaled, y,
            epochs=epochs,
            batch_size=batch_size,
            validation_split=0.15,
            callbacks=[
                keras.callbacks.EarlyStopping(patience=8, restore_best_weights=True),
                keras.callbacks.ReduceLROnPlateau(patience=4, factor=0.5)
            ],
            verbose=1
        )
        self.trained = True

    def predict(self, X):
        probs = self.model.predict(self.scaler.transform(X), verbose=0)
        return np.argmax(probs, axis=1)

    def predict_proba(self, X):
        return self.model.predict(self.scaler.transform(X), verbose=0)

    def save(self, path="models/nn_ids"):
        os.makedirs(path, exist_ok=True)
        self.model.save(os.path.join(path, "model.keras"))
        with open(os.path.join(path, "scaler.pkl"), "wb") as f:
            pickle.dump(self.scaler, f)

    def load(self, path="models/nn_ids"):
        self.model = keras.models.load_model(os.path.join(path, "model.keras"))
        with open(os.path.join(path, "scaler.pkl"), "rb") as f:
            self.scaler = pickle.load(f)
        self.trained = True


# ─────────────────────────────────────────────
#  ENSEMBLE IDS CLASSIFIER
# ─────────────────────────────────────────────

class EnsembleIDS:
    """
    Combines RF + NN via soft voting for improved accuracy.
    Falls back to RF-only if TensorFlow is unavailable.
    """

    def __init__(self):
        self.rf = RandomForestIDS()
        self.nn = NeuralNetIDS() if TF_AVAILABLE else None
        self.use_ensemble = TF_AVAILABLE

    def train(self, X, y):
        print("[+] Training Random Forest...")
        self.rf.train(X, y)
        if self.use_ensemble:
            print("[+] Training Neural Network...")
            self.nn.train(X, y, epochs=60)

    def predict(self, X):
        rf_proba = self.rf.predict_proba(X)
        if self.use_ensemble:
            nn_proba = self.nn.predict_proba(X)
            combined = 0.6 * rf_proba + 0.4 * nn_proba
            return np.argmax(combined, axis=1)
        return self.rf.predict(X)

    def predict_single(self, features: list) -> dict:
        """Classify a single traffic record. Returns label + confidence."""
        X = np.array(features).reshape(1, -1)
        label_id = int(self.predict(X)[0])
        rf_proba = self.rf.predict_proba(X)[0]
        confidence = float(rf_proba[label_id])
        return {
            "label_id": label_id,
            "label": ATTACK_TYPES[label_id],
            "is_malicious": label_id > 0,
            "confidence": round(confidence * 100, 2),
            "class_probabilities": {
                ATTACK_TYPES[i]: round(float(p) * 100, 2)
                for i, p in enumerate(rf_proba)
            }
        }


# ─────────────────────────────────────────────
#  TRAINING & EVALUATION PIPELINE
# ─────────────────────────────────────────────

def train_and_evaluate(save=True):
    print("=" * 55)
    print("  AI-Powered IDS — Training Pipeline")
    print("=" * 55)

    gen = TrafficFeatureGenerator()
    print("[+] Generating synthetic traffic dataset (5000 samples)...")
    X, y = gen.generate_dataset(total=5000)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )
    print(f"    Train: {len(X_train)} | Test: {len(X_test)}")

    model = EnsembleIDS()
    model.train(X_train, y_train)

    print("\n[+] Evaluating on test set...")
    y_pred = model.predict(X_test)

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
    rec = recall_score(y_test, y_pred, average="weighted", zero_division=0)
    f1 = f1_score(y_test, y_pred, average="weighted", zero_division=0)

    print(f"\n  Accuracy : {acc:.4f}")
    print(f"  Precision: {prec:.4f}")
    print(f"  Recall   : {rec:.4f}")
    print(f"  F1 Score : {f1:.4f}")
    print("\n" + classification_report(
        y_test, y_pred,
        target_names=list(ATTACK_TYPES.values()),
        zero_division=0
    ))

    if save:
        model.rf.save()
        print("[+] Random Forest model saved to models/rf_ids.pkl")

    metrics = {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "feature_importances": model.rf.feature_importances(),
        "trained_at": datetime.now().isoformat()
    }
    with open("models/metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)
    print("[+] Metrics saved to models/metrics.json")

    return model, metrics


if __name__ == "__main__":
    train_and_evaluate()
