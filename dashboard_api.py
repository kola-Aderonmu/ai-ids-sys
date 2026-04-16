"""
AI-Powered IDS — Dashboard API Server
FastAPI backend that:
  - Runs the ML monitor in a background thread
  - Exposes REST endpoints for the dashboard
  - Streams alerts via Server-Sent Events (SSE)
"""

import os
import sys
import time
import json
import queue
import threading
import logging
from datetime import datetime, timedelta
from collections import defaultdict, deque

import numpy as np

# ── Web framework ──
try:
    from fastapi import FastAPI, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import StreamingResponse, JSONResponse
    import uvicorn
    FASTAPI_AVAILABLE = True
except ImportError:
    try:
        from flask import Flask, Response, jsonify, request
        from flask_cors import CORS
        FASTAPI_AVAILABLE = False
    except ImportError:
        print("[ERROR] Install fastapi+uvicorn OR flask+flask-cors")
        sys.exit(1)

from ids_engine import (
    EnsembleIDS, TrafficFeatureGenerator,
    ATTACK_TYPES, FEATURE_NAMES, train_and_evaluate
)
from packet_monitor import LivePacketMonitor, AlertManager


# ─────────────────────────────────────────────
#  GLOBAL STATE
# ─────────────────────────────────────────────

logger = logging.getLogger("IDS-API")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")

alert_queue  = queue.Queue()
alert_mgr    = AlertManager(alert_queue)
ids_model    = None
monitor      = None

# Ring buffer for time-series chart data (last 60 minutes, 1-min buckets)
HISTORY_BINS = 60
traffic_bins  = deque(
    [{"ts": "", "normal": 0, "malicious": 0} for _ in range(HISTORY_BINS)],
    maxlen=HISTORY_BINS
)
_bin_lock = threading.Lock()
_current_bin_start = None
_current_bin = {"normal": 0, "malicious": 0}


def _record_alert(alert):
    global _current_bin_start, _current_bin
    now = datetime.utcnow()
    with _bin_lock:
        if _current_bin_start is None:
            _current_bin_start = now
        if (now - _current_bin_start).seconds >= 60:
            traffic_bins.append({
                "ts": _current_bin_start.strftime("%H:%M"),
                "normal": _current_bin["normal"],
                "malicious": _current_bin["malicious"]
            })
            _current_bin = {"normal": 0, "malicious": 0}
            _current_bin_start = now
        if alert["is_malicious"]:
            _current_bin["malicious"] += 1
        else:
            _current_bin["normal"] += 1


def _alert_consumer():
    """Background thread: drains queue and updates history."""
    while True:
        try:
            alert = alert_queue.get(timeout=1)
            _record_alert(alert)
        except queue.Empty:
            pass


# ─────────────────────────────────────────────
#  STARTUP
# ─────────────────────────────────────────────

def load_model():
    global ids_model
    ids_model = EnsembleIDS()
    if os.path.exists("models/rf_ids.pkl"):
        ids_model.rf.load()
        logger.info("[+] Loaded existing RF model.")
    else:
        logger.info("[+] Training model from scratch...")
        ids_model, _ = train_and_evaluate()


def start_monitor(simulate=True):
    global monitor
    monitor = LivePacketMonitor(ids_model, alert_manager=alert_mgr)
    t = threading.Thread(
        target=monitor._simulate if simulate else monitor.start,
        kwargs={"n": 100000, "delay": 0.1} if simulate else {},
        daemon=True
    )
    t.start()
    logger.info(f"[+] Monitor started ({'simulation' if simulate else 'live'} mode).")


# ─────────────────────────────────────────────
#  FASTAPI ROUTES
# ─────────────────────────────────────────────

if FASTAPI_AVAILABLE:
    app = FastAPI(
        title="AI-Powered IDS API",
        description="Real-time network intrusion detection powered by ML",
        version="1.0.0"
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.on_event("startup")
    async def startup():
        load_model()
        threading.Thread(target=_alert_consumer, daemon=True).start()
        start_monitor(simulate=True)

    @app.get("/health")
    async def health():
        return {"status": "ok", "timestamp": datetime.utcnow().isoformat()}

    @app.get("/stats")
    async def stats():
        return alert_mgr.stats()

    @app.get("/alerts")
    async def get_alerts(limit: int = 50):
        return {"alerts": alert_mgr.get_recent(limit)}

    @app.get("/timeline")
    async def timeline():
        with _bin_lock:
            return {"bins": list(traffic_bins)}

    @app.get("/features")
    async def features():
        return {"features": FEATURE_NAMES}

    @app.get("/model/importances")
    async def importances():
        if ids_model and ids_model.rf.trained:
            return {"importances": ids_model.rf.feature_importances()}
        return {"importances": {}}

    @app.post("/classify")
    async def classify(request: Request):
        body = await request.json()
        features = body.get("features", [])
        if len(features) != 20:
            return JSONResponse(status_code=400,
                content={"error": f"Expected 20 features, got {len(features)}"})
        result = ids_model.predict_single(features)
        return result

    @app.get("/stream")
    async def stream():
        """Server-Sent Events stream of live alerts."""
        def event_generator():
            seen_ids = set()
            while True:
                alerts = alert_mgr.get_recent(100)
                for a in alerts:
                    uid = f"{a['timestamp']}-{a['src_ip']}-{a['dst_ip']}"
                    if uid not in seen_ids:
                        seen_ids.add(uid)
                        yield f"data: {json.dumps(a)}\n\n"
                time.sleep(0.5)
        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream"
        )

# ─────────────────────────────────────────────
#  FLASK FALLBACK
# ─────────────────────────────────────────────

else:
    app = Flask(__name__)
    CORS(app)

    @app.before_first_request
    def startup():
        load_model()
        threading.Thread(target=_alert_consumer, daemon=True).start()
        start_monitor(simulate=True)

    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "timestamp": datetime.utcnow().isoformat()})

    @app.route("/stats")
    def stats():
        return jsonify(alert_mgr.stats())

    @app.route("/alerts")
    def get_alerts():
        limit = int(request.args.get("limit", 50))
        return jsonify({"alerts": alert_mgr.get_recent(limit)})

    @app.route("/timeline")
    def timeline():
        return jsonify({"bins": list(traffic_bins)})

    @app.route("/classify", methods=["POST"])
    def classify():
        body = request.get_json()
        features = body.get("features", [])
        if len(features) != 20:
            return jsonify({"error": f"Expected 20 features, got {len(features)}"}), 400
        return jsonify(ids_model.predict_single(features))

    @app.route("/stream")
    def stream():
        def event_generator():
            seen_ids = set()
            while True:
                for a in alert_mgr.get_recent(100):
                    uid = f"{a['timestamp']}-{a['src_ip']}-{a['dst_ip']}"
                    if uid not in seen_ids:
                        seen_ids.add(uid)
                        yield f"data: {json.dumps(a)}\n\n"
                time.sleep(0.5)
        return Response(event_generator(),
                        content_type="text/event-stream")


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--host",     default="0.0.0.0")
    parser.add_argument("--port",     type=int, default=8000)
    parser.add_argument("--live",     action="store_true", help="Use live capture")
    args = parser.parse_args()

    if FASTAPI_AVAILABLE:
        uvicorn.run("dashboard_api:app", host=args.host, port=args.port, reload=False)
    else:
        load_model()
        threading.Thread(target=_alert_consumer, daemon=True).start()
        start_monitor(simulate=not args.live)
        app.run(host=args.host, port=args.port, debug=False, threaded=True)
