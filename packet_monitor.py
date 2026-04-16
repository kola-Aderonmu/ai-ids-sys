"""
AI-Powered IDS — Packet Monitor
Uses Scapy to capture live network packets, extracts features
from flows, and feeds them to the ML classifier in real time.
"""

import os
import sys
import time
import math
import threading
import json
import queue
import logging
from datetime import datetime
from collections import defaultdict, deque

import numpy as np

# ─── Scapy import (requires root/admin on most systems) ───
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[WARN] Scapy not installed. Running in SIMULATION mode.")

from ids_engine import (
    EnsembleIDS, RandomForestIDS, TrafficFeatureGenerator,
    FEATURE_NAMES, ATTACK_TYPES
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("ids_alerts.log")
    ]
)
logger = logging.getLogger("IDS-Monitor")


# ─────────────────────────────────────────────
#  FLOW TABLE  (5-tuple key → aggregated stats)
# ─────────────────────────────────────────────

FLOW_TIMEOUT_SEC = 30
FLOW_WINDOW      = 50   # packets per flow window before classifying


class FlowRecord:
    def __init__(self):
        self.start_time   = time.time()
        self.last_seen    = time.time()
        self.pkt_sizes    = []
        self.inter_arrivals = []
        self.prev_ts      = None
        self.protocols    = []
        self.src_ports    = set()
        self.dst_ports    = set()
        self.dst_ips      = set()
        self.tcp_flags    = []
        self.syn_count    = 0
        self.err_count    = 0
        self.fragment     = 0
        self.ttls         = []
        self.payloads     = []

    def update(self, pkt_size, proto, src_port, dst_port, dst_ip,
               flags, fragment, ttl, payload_bytes, ts):
        now = ts
        if self.prev_ts is not None:
            self.inter_arrivals.append((now - self.prev_ts) * 1000)
        self.prev_ts = now
        self.last_seen = now

        self.pkt_sizes.append(pkt_size)
        self.protocols.append(proto)
        self.src_ports.add(src_port)
        self.dst_ports.add(dst_port)
        self.dst_ips.add(dst_ip)
        self.ttls.append(ttl)
        if flags:
            self.tcp_flags.append(flags)
            if flags & 0x02:  # SYN
                self.syn_count += 1
            if flags & 0x04 or flags & 0x01:  # RST or FIN
                self.err_count += 1
        if fragment:
            self.fragment = 1
        self.payloads.extend(payload_bytes[:64])  # sample first 64 bytes

    def ready(self):
        return len(self.pkt_sizes) >= FLOW_WINDOW

    def timed_out(self):
        return (time.time() - self.last_seen) > FLOW_TIMEOUT_SEC


def _shannon_entropy(byte_list):
    if not byte_list:
        return 0.0
    freq = defaultdict(int)
    for b in byte_list:
        freq[b] += 1
    n = len(byte_list)
    return -sum((c / n) * math.log2(c / n) for c in freq.values() if c > 0)


def flow_to_features(flow: FlowRecord) -> list:
    sizes  = np.array(flow.pkt_sizes) if flow.pkt_sizes else np.array([0])
    iat    = np.array(flow.inter_arrivals) if flow.inter_arrivals else np.array([0])
    dur    = max((flow.last_seen - flow.start_time) * 1000, 1)
    n_pkts = len(flow.pkt_sizes)
    flags  = flow.tcp_flags[-1] if flow.tcp_flags else 0
    ttl    = float(np.mean(flow.ttls)) if flow.ttls else 64.0
    proto  = flow.protocols[-1] if flow.protocols else 3
    sp     = max(flow.src_ports) if flow.src_ports else 0
    dp     = max(flow.dst_ports) if flow.dst_ports else 0
    syn_r  = flow.syn_count / max(n_pkts, 1)
    err_r  = flow.err_count / max(n_pkts, 1)
    entr   = _shannon_entropy(flow.payloads)

    return [
        float(sizes[-1]),
        ttl,
        float(proto),
        float(sp),
        float(dp),
        float(flags),
        float(flow.fragment),
        float(dur),
        float(n_pkts / (dur / 1000)),
        float(np.sum(sizes) / (dur / 1000)),
        float(np.mean(sizes)),
        float(np.std(sizes)),
        float(n_pkts),
        float(np.mean(iat)),
        float(np.std(iat)),
        float(len(flow.dst_ips)),
        float(len(flow.dst_ports)),
        float(syn_r),
        float(err_r),
        float(entr),
    ]


# ─────────────────────────────────────────────
#  ALERT MANAGER
# ─────────────────────────────────────────────

class AlertManager:
    def __init__(self, alert_queue: queue.Queue = None):
        self.alert_queue = alert_queue or queue.Queue()
        self.history = deque(maxlen=1000)

    def raise_alert(self, flow_key, result: dict):
        alert = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "src_ip":  flow_key[0],
            "src_port": flow_key[1],
            "dst_ip":  flow_key[2],
            "dst_port": flow_key[3],
            "protocol": flow_key[4],
            "label":   result["label"],
            "label_id": result["label_id"],
            "is_malicious": result["is_malicious"],
            "confidence": result["confidence"],
            "class_probabilities": result.get("class_probabilities", {}),
        }
        self.history.append(alert)
        self.alert_queue.put(alert)

        severity = "🔴 CRITICAL" if result["confidence"] > 85 else "🟡 WARNING"
        if result["is_malicious"]:
            logger.warning(
                f"{severity} | {result['label']} ({result['confidence']}%) | "
                f"{flow_key[0]}:{flow_key[1]} → {flow_key[2]}:{flow_key[3]}"
            )
        else:
            logger.debug(f"✅ Normal | {flow_key[0]}:{flow_key[1]} → {flow_key[2]}:{flow_key[3]}")

    def get_recent(self, n=50):
        return list(self.history)[-n:]

    def stats(self):
        total    = len(self.history)
        malicious = sum(1 for a in self.history if a["is_malicious"])
        by_type  = defaultdict(int)
        for a in self.history:
            by_type[a["label"]] += 1
        return {
            "total_flows":   total,
            "malicious":     malicious,
            "normal":        total - malicious,
            "detection_rate": round((malicious / total * 100) if total else 0, 2),
            "by_attack_type": dict(by_type)
        }


# ─────────────────────────────────────────────
#  LIVE PACKET MONITOR
# ─────────────────────────────────────────────

class LivePacketMonitor:
    """
    Captures live packets via Scapy, assembles flows,
    and classifies them with the ML IDS model.

    Requires root / admin privileges.
    Falls back to simulation if Scapy is unavailable.
    """

    def __init__(self, model: EnsembleIDS, iface: str = None,
                 alert_manager: AlertManager = None):
        self.model    = model
        self.iface    = iface
        self.alerts   = alert_manager or AlertManager()
        self.flows    = {}
        self.running  = False
        self._lock    = threading.Lock()
        self._cleanup_thread = None

    # ── Packet callback ──────────────────────

    def _process_packet(self, pkt):
        if not IP in pkt:
            return

        ip   = pkt[IP]
        ts   = float(pkt.time)
        proto_num = 3
        sp = dp = flags = 0
        fragment = int((ip.flags & 0x1) or (ip.frag > 0))
        payload  = []

        if TCP in pkt:
            proto_num = 0
            sp, dp, flags = pkt[TCP].sport, pkt[TCP].dport, int(pkt[TCP].flags)
        elif UDP in pkt:
            proto_num = 1
            sp, dp = pkt[UDP].sport, pkt[UDP].dport
        elif ICMP in pkt:
            proto_num = 2

        if Raw in pkt:
            payload = list(bytes(pkt[Raw].load))

        pkt_size = len(pkt)
        flow_key = (ip.src, sp, ip.dst, dp, proto_num)

        with self._lock:
            if flow_key not in self.flows:
                self.flows[flow_key] = FlowRecord()
            flow = self.flows[flow_key]
            flow.update(pkt_size, proto_num, sp, dp,
                        ip.dst, flags, fragment, ip.ttl, payload, ts)

            if flow.ready():
                features = flow_to_features(flow)
                result   = self.model.predict_single(features)
                self.alerts.raise_alert(flow_key, result)
                del self.flows[flow_key]

    # ── Flow cleanup thread ──────────────────

    def _cleanup_loop(self):
        while self.running:
            time.sleep(5)
            with self._lock:
                timed_out = [k for k, v in self.flows.items() if v.timed_out()]
                for k in timed_out:
                    flow = self.flows.pop(k)
                    if len(flow.pkt_sizes) >= 5:
                        features = flow_to_features(flow)
                        result   = self.model.predict_single(features)
                        self.alerts.raise_alert(k, result)

    # ── Start / Stop ─────────────────────────

    def start(self, count=0, timeout=None):
        if not SCAPY_AVAILABLE:
            logger.warning("Scapy unavailable — starting simulation mode.")
            self._simulate()
            return

        logger.info(f"[+] Starting live capture on {self.iface or 'default interface'}...")
        self.running = True
        self._cleanup_thread = threading.Thread(
            target=self._cleanup_loop, daemon=True
        )
        self._cleanup_thread.start()
        try:
            sniff(
                iface=self.iface,
                prn=self._process_packet,
                store=False,
                count=count,
                timeout=timeout,
                filter="ip"
            )
        except PermissionError:
            logger.error("Root/admin privileges required for packet capture!")
        finally:
            self.running = False

    def stop(self):
        self.running = False

    # ── Simulation mode ──────────────────────

    def _simulate(self, n=500, delay=0.05):
        """Replay synthetic traffic through the classifier."""
        logger.info("[~] Simulation mode — replaying synthetic traffic...")
        gen = TrafficFeatureGenerator()
        X, y = gen.generate_dataset(total=n)
        self.running = True

        for i, (features, true_label) in enumerate(zip(X, y)):
            if not self.running:
                break
            result = self.model.predict_single(features.tolist())
            flow_key = (
                f"192.168.{(i//254)%254+1}.{(i%254)+1}",
                int(features[3]) % 65535 + 1,
                f"10.0.{(i//254)%254+1}.{(i%254)+1}",
                int(features[4]) % 65535 + 1,
                int(features[2])
            )
            self.alerts.raise_alert(flow_key, result)
            time.sleep(delay)

        self.running = False
        logger.info(f"[✓] Simulation complete. Stats: {self.alerts.stats()}")


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="AI-Powered IDS Packet Monitor")
    parser.add_argument("--iface",    default=None, help="Network interface to sniff on")
    parser.add_argument("--simulate", action="store_true", help="Use simulation mode")
    parser.add_argument("--model",    default="models/rf_ids.pkl", help="Path to trained model")
    args = parser.parse_args()

    # Load or train model
    ids = EnsembleIDS()
    if os.path.exists(args.model):
        ids.rf.load(args.model)
        logger.info(f"[+] Loaded model from {args.model}")
    else:
        logger.info("[+] No saved model found — training now...")
        from ids_engine import train_and_evaluate
        ids, _ = train_and_evaluate()

    alert_mgr = AlertManager()
    monitor   = LivePacketMonitor(ids, iface=args.iface, alert_manager=alert_mgr)

    if args.simulate or not SCAPY_AVAILABLE:
        monitor._simulate(n=300, delay=0.02)
    else:
        monitor.start()
