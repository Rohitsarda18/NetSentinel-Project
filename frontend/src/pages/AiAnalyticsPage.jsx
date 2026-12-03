import React, { useCallback, useEffect, useState } from "react";
import { Brain, Info, Play, RefreshCw } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAdmin, isAnalystOrAdmin } from "../utils/rbac";
import { KpiCard, LoadingState } from "../components/Badges";

export default function AiAnalyticsPage({ dataScope, onNotify }) {
  const { user } = useAuth();
  const userIsAdmin = isAdmin(user);
  const canAnalyze = isAnalystOrAdmin(user);
  const [stats, setStats] = useState(null);
  const [predictions, setPredictions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const loadAi = useCallback(async () => {
    try {
      const data = await api.get(`/api/ai/statistics?mode=${dataScope}`);
      setStats(data);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [dataScope, onNotify]);

  useEffect(() => {
    loadAi();
  }, [loadAi]);

  const handleAnalyze = async () => {
    setBusy(true);
    try {
      const res = await api.post("/api/ai/analyze", { action: "predict" });
      setPredictions(res.predictions || []);
      onNotify("success", `Scored ${res.analyzed_groups} host behavioral windows (${res.anomalous_groups} anomalous).`);
      await loadAi();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRetrain = async () => {
    setBusy(true);
    try {
      const res = await api.post("/api/ai/analyze", { action: "retrain" });
      onNotify("success", res.message);
      await loadAi();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setBusy(false);
    }
  };

  if (loading && !stats) return <LoadingState label="Loading Isolation Forest Analytics..." />;

  const model = stats?.model || {};
  const metrics = model.metrics || {};

  return (
    <div className="space-y-5">
      {/* Unsupervised ML Epistemic Disclaimer */}
      <div className="ns-card p-3.5 border-blue-500/40 bg-blue-500/5 flex items-start gap-3 text-xs">
        <Info className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-blue-300">ML Interpretation Notice: </span>
          <span className="text-slate-300">{model.disclaimer}</span>
          {metrics.is_synthetic_training_data && (
            <span className="ml-2 px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 font-medium">
              Model initialized/evaluated on labeled synthetic baseline data ({model.training_source})
            </span>
          )}
        </div>
      </div>

      {/* KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard title="Total Analyzed Samples" value={stats?.total_analyzed_samples ?? 0} subtitle="Events scored by ML" icon={Brain} accent="blue" />
        <KpiCard title="Normal Samples" value={stats?.normal_samples ?? 0} subtitle="Within learned baseline" icon={Brain} accent="green" />
        <KpiCard title="Anomalous Samples" value={stats?.anomalous_samples ?? 0} subtitle="Statistical outliers" icon={Brain} accent="amber" />
        <KpiCard title="Anomaly Percentage" value={`${stats?.anomaly_percentage ?? 0}%`} subtitle={`FP reports: ${model.false_positive_reports ?? 0}`} icon={Brain} accent="red" />
      </div>

      {/* Controls & Evaluation Metrics */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="ns-card p-4 lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 className="text-sm font-semibold">Anomaly Detection Trends (Normal vs Anomalous)</h3>
            <div className="flex gap-2">
              {canAnalyze && (
                <button
                  onClick={handleAnalyze}
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" /> Run Batch Analysis
                </button>
              )}
              {userIsAdmin && (
                <button
                  onClick={handleRetrain}
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg ns-elevated hover:border-blue-500/50 text-xs font-semibold cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" /> Retrain Model
                </button>
              )}
            </div>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={stats?.detection_trends || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Area type="monotone" dataKey="normal" stroke="#10b981" fill="#10b98122" strokeWidth={2} />
                <Area type="monotone" dataKey="anomalous" stroke="#f59e0b" fill="#f59e0b33" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="ns-card p-4 space-y-3 text-xs">
          <h3 className="text-sm font-semibold">Model Evaluation Metrics</h3>
          <div className="space-y-2">
            {[
              ["Model Architecture", model.model_type],
              ["Accuracy (Synthetic Holdout)", metrics.accuracy ?? "-"],
              ["Precision", metrics.precision ?? "-"],
              ["Recall", metrics.recall ?? "-"],
              ["F1 Score", metrics.f1_score ?? "-"],
              ["Contamination Rate", metrics.contamination ?? "-"],
              ["Training Samples", metrics.training_samples ?? "-"],
              ["False-Positive Reports", model.false_positive_reports ?? 0],
            ].map(([label, val]) => (
              <div key={label} className="flex justify-between p-2 rounded ns-elevated">
                <span className="text-slate-400">{label}</span>
                <span className="font-mono font-semibold text-blue-400">{String(val)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Batch Prediction Results */}
      {predictions.length > 0 && (
        <div className="ns-card p-4">
          <h3 className="text-sm font-semibold mb-3">Latest Isolation Forest Host Window Predictions</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="ns-elevated text-slate-400 uppercase">
                <tr>
                  <th className="py-2 px-3">Source IP</th>
                  <th className="py-2 px-3">Classification</th>
                  <th className="py-2 px-3">Anomaly Score</th>
                  <th className="py-2 px-3">Pkt Freq</th>
                  <th className="py-2 px-3">Unique Dst Ports</th>
                  <th className="py-2 px-3">DNS Freq</th>
                  <th className="py-2 px-3">Avg Pkt Size</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ns-border)]">
                {predictions.map((p) => (
                  <tr key={p.src_ip}>
                    <td className="py-2 px-3 font-mono">{p.src_ip}</td>
                    <td className="py-2 px-3">
                      <span
                        className={`px-2 py-0.5 rounded font-semibold ${
                          p.is_anomalous ? "bg-amber-500/15 text-amber-400" : "bg-emerald-500/15 text-emerald-400"
                        }`}
                      >
                        {p.label}
                      </span>
                    </td>
                    <td className="py-2 px-3 font-mono">{(p.anomaly_score * 100).toFixed(1)}%</td>
                    <td className="py-2 px-3">{p.features?.packet_frequency}</td>
                    <td className="py-2 px-3">{p.features?.unique_dst_ports}</td>
                    <td className="py-2 px-3">{p.features?.dns_request_frequency}</td>
                    <td className="py-2 px-3">{p.features?.avg_packet_size} B</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
