import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Search, ShieldX } from "lucide-react";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAnalystOrAdmin } from "../utils/rbac";
import { EmptyState, LoadingState, SeverityBadge, SyntheticTag } from "../components/Badges";

export default function ThreatDetectionPage({ dataScope, onNotify }) {
  const { user } = useAuth();
  const canTriage = isAnalystOrAdmin(user);
  const [threats, setThreats] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [severity, setSeverity] = useState("ALL");
  const [category, setCategory] = useState("ALL");
  const [search, setSearch] = useState("");

  const loadThreats = useCallback(async () => {
    try {
      const params = new URLSearchParams({
        mode: dataScope,
        ...(severity !== "ALL" ? { severity } : {}),
        ...(category !== "ALL" ? { category } : {}),
        ...(search ? { search } : {}),
      });
      const data = await api.get(`/api/threats?${params.toString()}`);
      setThreats(data.threats || []);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [dataScope, severity, category, search, onNotify]);

  useEffect(() => {
    loadThreats();
  }, [loadThreats]);

  const updateAlertStatus = async (alertUid, status) => {
    try {
      const res = await api.patch(`/api/threats/${alertUid}`, { status });
      onNotify("success", `Alert ${alertUid} marked as ${status}.`);
      setSelected(res.threat);
      await loadThreats();
    } catch (err) {
      onNotify("error", err.message);
    }
  };

  return (
    <div className="space-y-4">
      <div className="ns-card p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search Alert ID, Source IP, or title..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="ns-input w-full pl-9"
          />
        </div>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="ns-input">
          <option value="ALL">All Severities</option>
          <option value="Critical">Critical (80–100)</option>
          <option value="High">High (60–79)</option>
          <option value="Medium">Medium (30–59)</option>
          <option value="Low">Low (0–29)</option>
        </select>
        <select value={category} onChange={(e) => setCategory(e.target.value)} className="ns-input">
          <option value="ALL">All Categories</option>
          <option value="PORT_SCAN">Port Scan</option>
          <option value="TRAFFIC_ANOMALY">Traffic Anomaly</option>
          <option value="DNS_ANOMALY">DNS Anomaly</option>
          <option value="CONNECTION_FLOOD">Connection Flood</option>
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="ns-card lg:col-span-2 overflow-hidden">
          {loading ? (
            <LoadingState label="Loading Threat Alerts..." />
          ) : threats.length === 0 ? (
            <EmptyState
              title="No threat alerts recorded"
              description="Run monitoring or inject a synthetic scenario in Live Network Monitor to inspect detections."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="ns-elevated text-slate-400 uppercase">
                  <tr>
                    <th className="py-3 px-3">Alert ID</th>
                    <th className="py-3 px-3">Severity</th>
                    <th className="py-3 px-3">Risk</th>
                    <th className="py-3 px-3">Category</th>
                    <th className="py-3 px-3">Source IP</th>
                    <th className="py-3 px-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ns-border)]">
                  {threats.map((al) => (
                    <tr
                      key={al.alert_uid}
                      onClick={() => setSelected(al)}
                      className={`cursor-pointer hover:bg-slate-800/40 ${
                        selected?.alert_uid === al.alert_uid ? "bg-blue-600/10" : ""
                      }`}
                    >
                      <td className="py-2.5 px-3 font-mono text-blue-400">
                        <div>{al.alert_uid}</div>
                        <SyntheticTag isSynthetic={al.is_synthetic} />
                      </td>
                      <td className="py-2.5 px-3">
                        <SeverityBadge severity={al.severity} />
                      </td>
                      <td className="py-2.5 px-3 font-bold">{al.risk_score}/100</td>
                      <td className="py-2.5 px-3 font-medium">{al.category}</td>
                      <td className="py-2.5 px-3 font-mono">{al.src_ip}</td>
                      <td className="py-2.5 px-3 text-slate-300">{al.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Alert Detail & Risk Score Breakdown */}
        <div className="ns-card p-4 space-y-4">
          <div className="flex items-center gap-2 border-b border-[var(--ns-border)] pb-3">
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            <h3 className="text-sm font-semibold">Alert Risk & Evidence Inspector</h3>
          </div>

          {!selected ? (
            <p className="text-xs text-slate-400 py-10 text-center">
              Select a threat alert row to inspect evidence, risk factors, and scoring explanation.
            </p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono text-blue-400 font-semibold">{selected.alert_uid}</span>
                <SeverityBadge severity={selected.severity} />
              </div>
              <p className="font-semibold text-sm">{selected.title}</p>
              <p className="text-slate-300 leading-relaxed">{selected.explanation}</p>

              <div className="p-3 rounded-lg ns-elevated space-y-1.5">
                <div className="font-semibold text-slate-300">Dynamic Risk Factors (Score: {selected.risk_score}/100)</div>
                {Object.entries(selected.risk_factors || {}).map(([k, v]) => (
                  <div key={k} className="flex justify-between text-[11px]">
                    <span className="text-slate-400">{k.replace(/_/g, " ")}</span>
                    <span className="font-mono text-blue-400">{v}</span>
                  </div>
                ))}
              </div>

              <div className="p-3 rounded-lg ns-elevated">
                <div className="font-semibold text-slate-300 mb-1">Captured Evidence</div>
                <pre className="text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap">
                  {JSON.stringify(selected.evidence, null, 2)}
                </pre>
              </div>

              {canTriage && (
                <div className="flex gap-2 pt-2">
                  <button
                    onClick={() => updateAlertStatus(selected.alert_uid, "ACKNOWLEDGED")}
                    className="flex-1 inline-flex items-center justify-center gap-1 py-2 rounded-lg bg-blue-600/20 border border-blue-500/40 text-blue-300 hover:bg-blue-600/30 font-semibold cursor-pointer"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" /> Acknowledge
                  </button>
                  <button
                    onClick={() => updateAlertStatus(selected.alert_uid, "FALSE_POSITIVE")}
                    className="flex-1 inline-flex items-center justify-center gap-1 py-2 rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-300 hover:bg-amber-500/25 font-semibold cursor-pointer"
                  >
                    <ShieldX className="w-3.5 h-3.5" /> False Positive
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
