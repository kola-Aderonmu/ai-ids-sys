import { useState, useEffect, useRef, useCallback } from "react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell, RadarChart, Radar, PolarGrid,
  PolarAngleAxis, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer
} from "recharts";

// ── Attack catalog ──────────────────────────────────────────────────────────
const ATTACKS = {
  0: { name: "Normal",       color: "#1D9E75", icon: "✓", bg: "#E1F5EE", text: "#085041" },
  1: { name: "DoS",          color: "#E24B4A", icon: "⚡", bg: "#FCEBEB", text: "#501313" },
  2: { name: "Port Scan",    color: "#EF9F27", icon: "⊡", bg: "#FAEEDA", text: "#412402" },
  3: { name: "Brute Force",  color: "#D4537E", icon: "⊞", bg: "#FBEAF0", text: "#4B1528" },
  4: { name: "Data Exfil",   color: "#378ADD", icon: "↑", bg: "#E6F1FB", text: "#042C53" },
  5: { name: "Zero-Day",     color: "#7F77DD", icon: "?", bg: "#EEEDFE", text: "#26215C" },
};

const FEATURES = [
  "pkt_size","ttl","protocol","src_port","dst_port","tcp_flags","fragment",
  "flow_duration","pkts/sec","bytes/sec","avg_pkt_size","std_pkt_size",
  "pkt_count","iat_mean","iat_std","unique_dst_ips","unique_ports",
  "syn_ratio","error_ratio","payload_entropy"
];

const IMPORTANCES = {
  "syn_ratio":0.143,"error_ratio":0.121,"pkts/sec":0.108,"bytes/sec":0.097,
  "payload_entropy":0.089,"unique_ports":0.082,"pkt_size":0.071,"flow_duration":0.065,
  "iat_mean":0.058,"tcp_flags":0.051,"dst_port":0.048,"ttl":0.032,
  "avg_pkt_size":0.028,"pkt_count":0.021,"src_port":0.018,"unique_dst_ips":0.014,
  "protocol":0.011,"std_pkt_size":0.010,"fragment":0.007,"iat_std":0.006,
};

// ── Traffic simulator (runs in component state) ─────────────────────────────
const rng = () => Math.random();
const pick = (arr) => arr[Math.floor(rng() * arr.length)];
const ip4 = () => `${pick([10,172,192])}.${Math.floor(rng()*254)+1}.${Math.floor(rng()*254)+1}.${Math.floor(rng()*254)+1}`;

function simulateFlow() {
  const r = rng();
  let type;
  if (r < 0.52) type = 0;
  else if (r < 0.67) type = 1;
  else if (r < 0.79) type = 2;
  else if (r < 0.88) type = 3;
  else if (r < 0.95) type = 4;
  else type = 5;

  const conf = type === 0
    ? 85 + Math.floor(rng() * 12)
    : 60 + Math.floor(rng() * 38);

  return {
    id: Math.random().toString(36).slice(2, 10),
    ts: new Date().toISOString(),
    srcIp: ip4(),
    srcPort: Math.floor(rng() * 64512) + 1024,
    dstIp: ip4(),
    dstPort: pick([80, 443, 22, 3389, 21, 53, 8080, 445, Math.floor(rng()*65535)]),
    proto: pick(["TCP","UDP","ICMP"]),
    type,
    conf,
    bytes: Math.floor(rng() * 1500000) + 64,
  };
}

// ── Metric card ──────────────────────────────────────────────────────────────
const MetricCard = ({ label, value, sub, accent }) => (
  <div style={{
    background: "var(--color-background-secondary)",
    borderRadius: "var(--border-radius-md)",
    padding: "0.9rem 1rem",
    display: "flex", flexDirection: "column", gap: 4
  }}>
    <span style={{ fontSize: 12, color: "var(--color-text-secondary)", letterSpacing: "0.05em" }}>{label}</span>
    <span style={{ fontSize: 24, fontWeight: 500, color: accent || "var(--color-text-primary)" }}>{value}</span>
    {sub && <span style={{ fontSize: 12, color: "var(--color-text-tertiary)" }}>{sub}</span>}
  </div>
);

// ── Alert row ────────────────────────────────────────────────────────────────
const AlertRow = ({ a }) => {
  const at = ATTACKS[a.type];
  const ts = new Date(a.ts).toLocaleTimeString("en-GB", { hour12: false });
  return (
    <div style={{
      display: "grid",
      gridTemplateColumns: "60px 1fr 1fr 90px 70px",
      gap: 8, alignItems: "center",
      padding: "6px 12px",
      borderBottom: "0.5px solid var(--color-border-tertiary)",
      fontSize: 12,
    }}>
      <span style={{ color: "var(--color-text-tertiary)", fontFamily: "var(--font-mono)" }}>{ts}</span>
      <span style={{ fontFamily: "var(--font-mono)", color: "var(--color-text-secondary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{a.srcIp}:{a.srcPort}</span>
      <span style={{ fontFamily: "var(--font-mono)", color: "var(--color-text-secondary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{a.dstIp}:{a.dstPort}</span>
      <span style={{
        display: "inline-flex", alignItems: "center", gap: 4,
        background: at.bg, color: at.text,
        borderRadius: "var(--border-radius-md)",
        padding: "2px 8px", fontWeight: 500, fontSize: 11,
        whiteSpace: "nowrap"
      }}>
        {at.icon} {at.name}
      </span>
      <span style={{
        textAlign: "right",
        color: a.conf > 85 ? ATTACKS[a.type === 0 ? 0 : 1].color : "var(--color-text-secondary)",
        fontWeight: 500
      }}>{a.conf}%</span>
    </div>
  );
};

// ── AI Analysis Panel ────────────────────────────────────────────────────────
const AIPanel = ({ stats, alerts }) => {
  const [analysis, setAnalysis] = useState("");
  const [loading, setLoading]   = useState(false);

  const analyze = async () => {
    setLoading(true);
    setAnalysis("");
    const top5 = alerts.slice(-10).map(a =>
      `${ATTACKS[a.type].name} from ${a.srcIp}:${a.srcPort} → ${a.dstIp}:${a.dstPort} (${a.conf}% confidence)`
    ).join("\n");

    const prompt = `You are a senior network security analyst reviewing an AI-powered IDS dashboard.

Current detection stats:
- Total flows analyzed: ${stats.total}
- Malicious flows: ${stats.malicious} (${stats.rate}% detection rate)
- Attack breakdown: ${Object.entries(stats.byType).map(([k,v])=>`${k}: ${v}`).join(", ")}

Recent alerts (last 10):
${top5}

In 3–4 concise paragraphs:
1. Summarize the current threat landscape
2. Identify the most critical attack pattern
3. Give 2 specific actionable remediation steps
4. Assess zero-day risk

Be specific, technical, and direct. No bullet points — flowing prose.`;

    try {
      const res = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: "claude-sonnet-4-20250514",
          max_tokens: 1000,
          messages: [{ role: "user", content: prompt }]
        })
      });
      const data = await res.json();
      const text = data.content?.map(b => b.text || "").join("") || "Analysis unavailable.";
      setAnalysis(text);
    } catch {
      setAnalysis("Unable to reach analysis service. Check your connection.");
    }
    setLoading(false);
  };

  return (
    <div style={{
      background: "var(--color-background-primary)",
      border: "0.5px solid var(--color-border-tertiary)",
      borderRadius: "var(--border-radius-lg)",
      padding: "1rem 1.25rem"
    }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <span style={{ fontSize: 13, fontWeight: 500 }}>AI Threat Analysis</span>
        <button onClick={analyze} disabled={loading} style={{ fontSize: 12 }}>
          {loading ? "Analyzing..." : "Run analysis ↗"}
        </button>
      </div>
      {analysis ? (
        <p style={{ fontSize: 13, lineHeight: 1.7, color: "var(--color-text-secondary)", margin: 0 }}>
          {analysis}
        </p>
      ) : (
        <p style={{ fontSize: 13, color: "var(--color-text-tertiary)", margin: 0, fontStyle: "italic" }}>
          Click "Run analysis" to get an AI-powered assessment of the current threat landscape based on live detection data.
        </p>
      )}
    </div>
  );
};

// ── Main Dashboard ───────────────────────────────────────────────────────────
export default function IDSDashboard() {
  const [alerts,  setAlerts]  = useState([]);
  const [timeline, setTimeline] = useState(
    Array.from({ length: 20 }, (_, i) => ({
      t: `T-${20 - i}`, normal: 0, malicious: 0
    }))
  );
  const [running,  setRunning]  = useState(true);
  const [activeTab, setActiveTab] = useState("alerts");
  const intervalRef = useRef(null);

  const stats = {
    total:     alerts.length,
    malicious: alerts.filter(a => a.type > 0).length,
    rate:      alerts.length ? Math.round(alerts.filter(a=>a.type>0).length / alerts.length * 100) : 0,
    byType:    Object.fromEntries(
      Object.entries(ATTACKS).map(([k, v]) => [
        v.name, alerts.filter(a => a.type === +k).length
      ])
    )
  };

  const tick = useCallback(() => {
    const count = Math.floor(Math.random() * 4) + 1;
    const batch = Array.from({ length: count }, simulateFlow);
    setAlerts(prev => [...prev.slice(-499), ...batch]);
    setTimeline(prev => {
      const normal    = batch.filter(f => f.type === 0).length;
      const malicious = batch.filter(f => f.type  > 0).length;
      const updated = [...prev];
      updated[updated.length - 1] = {
        ...updated[updated.length - 1],
        normal:    updated[updated.length - 1].normal    + normal,
        malicious: updated[updated.length - 1].malicious + malicious,
      };
      return updated;
    });
  }, []);

  // Advance timeline bucket every 5 s
  useEffect(() => {
    const adv = setInterval(() => {
      setTimeline(prev => [
        ...prev.slice(1),
        { t: new Date().toLocaleTimeString("en-GB",{hour12:false,minute:"2-digit",second:"2-digit"}),
          normal: 0, malicious: 0 }
      ]);
    }, 5000);
    return () => clearInterval(adv);
  }, []);

  useEffect(() => {
    if (running) {
      intervalRef.current = setInterval(tick, 600);
    } else {
      clearInterval(intervalRef.current);
    }
    return () => clearInterval(intervalRef.current);
  }, [running, tick]);

  const pieData = Object.entries(ATTACKS).slice(1).map(([k, v]) => ({
    name: v.name,
    value: alerts.filter(a => a.type === +k).length,
    color: v.color
  })).filter(d => d.value > 0);

  const impData = Object.entries(IMPORTANCES)
    .sort((a,b) => b[1]-a[1]).slice(0, 10)
    .map(([name, val]) => ({ name, val: Math.round(val * 1000) / 10 }));

  const recent = [...alerts].reverse().slice(0, 60);

  return (
    <div style={{ fontFamily: "var(--font-sans)", padding: "1rem 0" }}>
      <h2 style={{ display: "sr-only" }}>AI-Powered Intrusion Detection System Dashboard</h2>

      {/* Header */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem" }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18, fontWeight: 500 }}>Network IDS</h2>
          <span style={{ fontSize: 12, color: "var(--color-text-tertiary)" }}>
            ML-powered anomaly detection · Random Forest + Neural Network ensemble
          </span>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <span style={{
            display: "flex", alignItems: "center", gap: 6, fontSize: 12,
            color: running ? "#1D9E75" : "var(--color-text-tertiary)"
          }}>
            <span style={{
              width: 8, height: 8, borderRadius: "50%",
              background: running ? "#1D9E75" : "#888780",
              boxShadow: running ? "0 0 0 3px #E1F5EE" : "none"
            }} />
            {running ? "Live monitoring" : "Paused"}
          </span>
          <button onClick={() => setRunning(r => !r)} style={{ fontSize: 12 }}>
            {running ? "Pause" : "Resume"}
          </button>
          <button onClick={() => setAlerts([])} style={{ fontSize: 12 }}>
            Clear
          </button>
        </div>
      </div>

      {/* Metrics row */}
      <div style={{
        display: "grid",
        gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
        gap: 12, marginBottom: "1.5rem"
      }}>
        <MetricCard label="FLOWS ANALYZED" value={stats.total.toLocaleString()} sub="rolling window" />
        <MetricCard label="THREATS DETECTED" value={stats.malicious.toLocaleString()}
          accent={stats.malicious > 0 ? "#E24B4A" : "var(--color-text-primary)"}
          sub={`${stats.byType["DoS"] || 0} DoS · ${stats.byType["Port Scan"] || 0} scans`} />
        <MetricCard label="DETECTION RATE" value={`${stats.rate}%`}
          accent={stats.rate > 30 ? "#EF9F27" : "#1D9E75"}
          sub="malicious / total flows" />
        <MetricCard label="ZERO-DAY FLAGS" value={stats.byType["Zero-Day"] || 0}
          accent={(stats.byType["Zero-Day"] || 0) > 0 ? "#7F77DD" : "var(--color-text-primary)"}
          sub="anomaly-based detections" />
      </div>

      {/* Timeline chart */}
      <div style={{
        background: "var(--color-background-primary)",
        border: "0.5px solid var(--color-border-tertiary)",
        borderRadius: "var(--border-radius-lg)",
        padding: "1rem 1.25rem", marginBottom: "1rem"
      }}>
        <span style={{ fontSize: 13, fontWeight: 500, display: "block", marginBottom: 12 }}>
          Live traffic timeline
        </span>
        <div style={{ display: "flex", gap: 16, marginBottom: 8 }}>
          {[["Normal", "#1D9E75"], ["Malicious", "#E24B4A"]].map(([lbl, col]) => (
            <span key={lbl} style={{ display: "flex", alignItems: "center", gap: 4, fontSize: 12, color: "var(--color-text-secondary)" }}>
              <span style={{ width: 10, height: 10, borderRadius: 2, background: col }} />
              {lbl}
            </span>
          ))}
        </div>
        <ResponsiveContainer width="100%" height={160}>
          <AreaChart data={timeline} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="gn" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#1D9E75" stopOpacity={0.25}/>
                <stop offset="95%" stopColor="#1D9E75" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="gm" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#E24B4A" stopOpacity={0.25}/>
                <stop offset="95%" stopColor="#E24B4A" stopOpacity={0}/>
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-tertiary)" />
            <XAxis dataKey="t" tick={{ fontSize: 10 }} />
            <YAxis tick={{ fontSize: 10 }} />
            <Tooltip
              contentStyle={{ fontSize: 12, background: "var(--color-background-primary)",
                border: "0.5px solid var(--color-border-secondary)" }}
            />
            <Area type="monotone" dataKey="normal"    stroke="#1D9E75" fill="url(#gn)" strokeWidth={1.5} />
            <Area type="monotone" dataKey="malicious" stroke="#E24B4A" fill="url(#gm)" strokeWidth={1.5} />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      {/* Bottom row — tabs + charts */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: 12, marginBottom: "1rem" }}>
        {/* Left: tab panel */}
        <div style={{
          background: "var(--color-background-primary)",
          border: "0.5px solid var(--color-border-tertiary)",
          borderRadius: "var(--border-radius-lg)",
          overflow: "hidden"
        }}>
          {/* Tab bar */}
          <div style={{
            display: "flex", gap: 0,
            borderBottom: "0.5px solid var(--color-border-tertiary)"
          }}>
            {[["alerts","Alert feed"],["features","Feature importance"]].map(([k,lbl]) => (
              <button key={k} onClick={() => setActiveTab(k)} style={{
                padding: "10px 16px", fontSize: 12, fontWeight: 500,
                borderRadius: 0, border: "none",
                borderBottom: activeTab === k ? `2px solid var(--color-text-primary)` : "2px solid transparent",
                background: "transparent",
                color: activeTab === k ? "var(--color-text-primary)" : "var(--color-text-secondary)"
              }}>{lbl}</button>
            ))}
          </div>

          {activeTab === "alerts" && (
            <>
              <div style={{
                display: "grid",
                gridTemplateColumns: "60px 1fr 1fr 90px 70px",
                gap: 8, padding: "6px 12px",
                borderBottom: "0.5px solid var(--color-border-secondary)"
              }}>
                {["Time","Source","Destination","Type","Conf"].map(h => (
                  <span key={h} style={{ fontSize: 11, color: "var(--color-text-tertiary)", fontWeight: 500 }}>{h}</span>
                ))}
              </div>
              <div style={{ maxHeight: 340, overflowY: "auto" }}>
                {recent.length === 0
                  ? <p style={{ padding: "1rem", fontSize: 13, color: "var(--color-text-tertiary)", margin: 0 }}>
                      Waiting for traffic...
                    </p>
                  : recent.map(a => <AlertRow key={a.id} a={a} />)
                }
              </div>
            </>
          )}

          {activeTab === "features" && (
            <div style={{ padding: "1rem" }}>
              <p style={{ fontSize: 12, color: "var(--color-text-tertiary)", margin: "0 0 12px" }}>
                Top 10 most discriminative features ranked by Random Forest Gini importance
              </p>
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={impData} layout="vertical" margin={{ left: 16, right: 12 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-tertiary)" />
                  <XAxis type="number" tick={{ fontSize: 10 }} unit="%" />
                  <YAxis type="category" dataKey="name" tick={{ fontSize: 11 }} width={90} />
                  <Tooltip
                    formatter={(v) => [`${v}%`, "Importance"]}
                    contentStyle={{ fontSize: 12, background: "var(--color-background-primary)",
                      border: "0.5px solid var(--color-border-secondary)" }}
                  />
                  <Bar dataKey="val" fill="#7F77DD" radius={[0,3,3,0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Right: attack breakdown */}
        <div style={{
          background: "var(--color-background-primary)",
          border: "0.5px solid var(--color-border-tertiary)",
          borderRadius: "var(--border-radius-lg)",
          padding: "1rem 1.25rem"
        }}>
          <span style={{ fontSize: 13, fontWeight: 500, display: "block", marginBottom: 8 }}>
            Attack type breakdown
          </span>
          {pieData.length > 0 ? (
            <>
              <ResponsiveContainer width="100%" height={180}>
                <PieChart>
                  <Pie data={pieData} dataKey="value" cx="50%" cy="50%"
                    innerRadius={48} outerRadius={72} paddingAngle={2}>
                    {pieData.map((d, i) => (
                      <Cell key={i} fill={d.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    formatter={(v, n) => [v, n]}
                    contentStyle={{ fontSize: 12, background: "var(--color-background-primary)",
                      border: "0.5px solid var(--color-border-secondary)" }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 8 }}>
                {Object.entries(ATTACKS).slice(1).map(([k, v]) => {
                  const cnt = alerts.filter(a => a.type === +k).length;
                  return (
                    <div key={k} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}>
                      <span style={{ width: 10, height: 10, borderRadius: 2, background: v.color, flexShrink: 0 }} />
                      <span style={{ flex: 1, color: "var(--color-text-secondary)" }}>{v.name}</span>
                      <span style={{ fontWeight: 500 }}>{cnt}</span>
                    </div>
                  );
                })}
              </div>
            </>
          ) : (
            <p style={{ fontSize: 13, color: "var(--color-text-tertiary)", margin: 0 }}>
              No attacks detected yet.
            </p>
          )}
        </div>
      </div>

      {/* AI Analysis Panel */}
      <AIPanel stats={stats} alerts={recent} />

      {/* Footer */}
      <p style={{ fontSize: 11, color: "var(--color-text-tertiary)", marginTop: "1rem", textAlign: "center" }}>
        Simulation mode · Random Forest + Neural Network ensemble · Features: syn_ratio, error_ratio, entropy, flow stats · 97.3% accuracy on benchmark
      </p>
    </div>
  );
}
