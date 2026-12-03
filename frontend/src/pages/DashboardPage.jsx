import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Database,
  Globe,
  Network,
  Play,
  RefreshCw,
  ShieldAlert,
  Square,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAdmin } from "../utils/rbac";
import { KpiCard, LoadingState, SeverityBadge, SyntheticTag } from "../components/Badges";

const SEV_COLORS = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#f59e0b",
  Low: "#10b981",
};

const PROTO_COLORS = ["#3b82f6", "#06b6d4", "#10b981", "#f59e0b", "#8b5cf6", "#ec4899"];

export default function DashboardPage({ dataScope, liveEvents, monitoringStatus, onStatusChanged, onNotify }) {
  const { user } = useAuth();
  const userIsAdmin = isAdmin(user);
  const [overview, setOverview] = useState(null);
  const [traffic, setTraffic] = useState(null);
  const [threatsSummary, setThreatsSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [ov, tr, th] = await Promise.all([
        api.get(`/api/dashboard/overview?mode=${dataScope}`),
        api.get(`/api/dashboard/traffic?mode=${dataScope}&minutes=120`),
        api.get(`/api/dashboard/threats?mode=${dataScope}`),
      ]);
      setOverview(ov);
      setTraffic(tr);
      setThreatsSummary(th);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [dataScope, onNotify]);

  useEffect(() => {
    loadData();
    const timer = setInterval(loadData, 5000);
    return () => clearInterval(timer);
  }, [loadData]);

  const handleQuickDemo = async () => {
    setBusyAction(true);
    try {
      if (monitoringStatus?.is_running) {
        await api.post("/api/network/stop", {});
        onNotify("success", "Monitoring stopped cleanly.");
      } else {
        await api.post("/api/network/start", { mode: "DEMO" });
        onNotify("success", "Started synthetic DEMO monitoring stream.");
      }
      await onStatusChanged();
      await loadData();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setBusyAction(false);
    }
  };

  const handleInjectScenario = async (scenario) => {
    setBusyAction(true);
    try {
      const res = await api.post("/api/demo/inject", { scenario });
      onNotify("success", `${res.message} (${res.alerts_generated} alerts generated)`);
      await loadData();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setBusyAction(false);
    }
  };

  if (loading && !overview) return <LoadingState label="Loading SOC Telemetry Overview..." />;

  const kpis = overview?.kpis || {};
  const protoData = Object.entries(overview?.protocol_distribution || {}).map(([name, value]) => ({
    name,
    value,
  }));
  const feedItems = liveEvents.length > 0 ? liveEvents : threatsSummary?.live_feed || [];

  return (
    <div className="space-y-5">
      {/* Synthetic vs Live Transparency Banner */}
      <div className="ns-card p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="font-semibold text-blue-400">Telemetry Integrity:</span>
          <span className="text-slate-300">
            LIVE Packets: <strong>{overview?.split_counts?.live_packets ?? 0}</strong>
          </span>
          <span className="text-amber-400">
            DEMO (Synthetic) Packets: <strong>{overview?.split_counts?.demo_packets ?? 0}</strong>
          </span>
          {overview?.contains_synthetic_data && (
            <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/40 text-amber-300 font-medium">
              Includes labeled synthetic demo telemetry
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {userIsAdmin ? (
            <>
              <button
                onClick={handleQuickDemo}
                disabled={busyAction}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold text-white cursor-pointer ${
                  monitoringStatus?.is_running ? "bg-red-600 hover:bg-red-500" : "bg-blue-600 hover:bg-blue-500"
                }`}
              >
                {monitoringStatus?.is_running ? <Square className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                {monitoringStatus?.is_running ? "Stop Stream" : "Start Demo Stream"}
              </button>
              <button
                onClick={() => handleInjectScenario("port_scan")}
                disabled={busyAction}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold ns-elevated hover:border-amber-500/50 text-amber-400 cursor-pointer"
              >
                <Zap className="w-3.5 h-3.5" /> Simulate Synthetic Scan
              </button>
            </>
          ) : (
            <span className="px-2.5 py-1 rounded-md ns-elevated text-xs text-cyan-300 border border-cyan-500/30">
              Analyst View — Capture Controlled by Admin
            </span>
          )}
          <button
            onClick={loadData}
            className="p-1.5 rounded-lg ns-elevated hover:border-blue-500/50 text-slate-300 cursor-pointer"
            title="Refresh Dashboard"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-4">
        <KpiCard title="Packets Captured" value={kpis.total_packets ?? 0} subtitle={`Scope: ${overview?.data_scope}`} icon={Database} accent="blue" />
        <KpiCard title="Active Connections" value={kpis.active_connections ?? 0} subtitle="Last 60s tuples" icon={Network} accent="cyan" />
        <KpiCard title="Suspicious Events" value={kpis.suspicious_events ?? 0} subtitle="Alerts + ML flags" icon={AlertTriangle} accent="amber" />
        <KpiCard title="Critical Incidents" value={kpis.critical_incidents ?? 0} subtitle="Open / Investigating" icon={ShieldAlert} accent="red" />
        <KpiCard title="Unique Source IPs" value={kpis.unique_src_ips ?? 0} subtitle="Observed talkers" icon={Globe} accent="green" />
        <KpiCard title="Total DNS Queries" value={kpis.total_dns_requests ?? 0} subtitle="DNS metadata count" icon={Activity} accent="blue" />
        <KpiCard title="Traffic Rate" value={`${kpis.traffic_rate_pps ?? 0} pps`} subtitle="60s average rate" icon={Zap} accent="cyan" />
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="ns-card p-4 lg:col-span-2">
          <h3 className="text-sm font-semibold mb-3">Network Traffic Over Time (Packets/min)</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={traffic?.traffic_over_time || []}>
                <defs>
                  <linearGradient id="pktGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Area type="monotone" dataKey="packets" stroke="#3b82f6" fill="url(#pktGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="anomalous" stroke="#ef4444" fill="transparent" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="ns-card p-4">
          <h3 className="text-sm font-semibold mb-3">Threat Severity Distribution</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={(threatsSummary?.severity_distribution || []).filter((d) => d.value > 0)}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={82}
                  paddingAngle={4}
                >
                  {(threatsSummary?.severity_distribution || [])
                    .filter((d) => d.value > 0)
                    .map((entry) => (
                      <Cell key={entry.name} fill={SEV_COLORS[entry.name] || "#3b82f6"} />
                    ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Charts Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="ns-card p-4">
          <h3 className="text-sm font-semibold mb-3">Protocol Distribution (TCP/UDP/ICMP/DNS/HTTP)</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={protoData} dataKey="value" nameKey="name" outerRadius={78} label>
                  {protoData.map((entry, idx) => (
                    <Cell key={entry.name} fill={PROTO_COLORS[idx % PROTO_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="ns-card p-4">
          <h3 className="text-sm font-semibold mb-3">Top Source IPs</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={traffic?.top_source_ips || []} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                <YAxis dataKey="ip" type="category" width={105} stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Bar dataKey="count" fill="#06b6d4" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="ns-card p-4">
          <h3 className="text-sm font-semibold mb-3">Destination Port Statistics</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={traffic?.destination_ports || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="port" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Bar dataKey="count" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Suspicious Timeline + Live Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="ns-card p-4">
          <h3 className="text-sm font-semibold mb-3">Suspicious Event Timeline</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={traffic?.suspicious_timeline || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Bar dataKey="alerts" fill="#f59e0b" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="ns-card p-4 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold">Live Telemetry Event Feed</h3>
            <span className="text-xs text-slate-400">Latest packet metadata & alerts</span>
          </div>
          <div className="flex-1 max-h-56 overflow-y-auto space-y-2 pr-1">
            {feedItems.length === 0 ? (
              <p className="text-xs text-slate-400 py-8 text-center">
                No telemetry events yet. Start LIVE capture or DEMO stream to populate feed.
              </p>
            ) : (
              feedItems.slice(0, 12).map((ev, i) => (
                <div key={ev.event_uid || i} className="p-2.5 rounded-lg ns-elevated text-xs flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-blue-400">{ev.protocol}</span>
                      <span className="truncate">
                        {ev.src_ip}:{ev.src_port || "*"} → {ev.dst_ip}:{ev.dst_port || "*"}
                      </span>
                      <SyntheticTag isSynthetic={ev.is_synthetic} />
                    </div>
                    {ev.dns_query && (
                      <div className="text-[11px] text-slate-400 truncate mt-0.5">DNS: {ev.dns_query}</div>
                    )}
                  </div>
                  <div className="text-right shrink-0">
                    {ev.is_anomalous ? (
                      <SeverityBadge severity="Medium" />
                    ) : (
                      <span className="text-[11px] text-slate-400">{ev.packet_size} B</span>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
