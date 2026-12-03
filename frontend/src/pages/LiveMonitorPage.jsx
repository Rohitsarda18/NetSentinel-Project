import React, { useCallback, useEffect, useState } from "react";
import { Filter, Lock, Play, Radio, RefreshCw, Square, Zap } from "lucide-react";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAdmin } from "../utils/rbac";
import { EmptyState, LoadingState, ModeStatusBadge, SyntheticTag } from "../components/Badges";

export default function LiveMonitorPage({ dataScope, liveEvents, monitoringStatus, onStatusChanged, onNotify }) {
  const { user } = useAuth();
  const userIsAdmin = isAdmin(user);
  const [interfaces, setInterfaces] = useState([]);
  const [selectedIface, setSelectedIface] = useState("");
  const [captureMode, setCaptureMode] = useState("DEMO");
  const [bpfFilter, setBpfFilter] = useState("");
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const [filters, setFilters] = useState({
    src_ip: "",
    dst_ip: "",
    protocol: "ALL",
    port: "",
    minutes: "60",
  });

  const loadInterfaces = useCallback(async () => {
    try {
      const data = await api.get("/api/network/interfaces");
      setInterfaces(data.interfaces || []);
      if (!selectedIface && data.interfaces?.length) {
        const preferred = data.interfaces.find((i) => i.is_authorized && i.is_up) || data.interfaces[0];
        setSelectedIface(preferred.name);
      }
    } catch (err) {
      onNotify("error", err.message);
    }
  }, [selectedIface, onNotify]);

  const loadEvents = useCallback(async () => {
    try {
      const params = new URLSearchParams({
        mode: dataScope,
        limit: "100",
        ...(filters.src_ip ? { src_ip: filters.src_ip } : {}),
        ...(filters.dst_ip ? { dst_ip: filters.dst_ip } : {}),
        ...(filters.protocol !== "ALL" ? { protocol: filters.protocol } : {}),
        ...(filters.port ? { port: filters.port } : {}),
        ...(filters.minutes ? { minutes: filters.minutes } : {}),
      });
      const data = await api.get(`/api/network/events?${params.toString()}`);
      setEvents(data.events || []);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [dataScope, filters, onNotify]);

  useEffect(() => {
    loadInterfaces();
    loadEvents();
    const t = setInterval(loadEvents, 4000);
    return () => clearInterval(t);
  }, [loadInterfaces, loadEvents]);

  const handleStart = async () => {
    setBusy(true);
    try {
      const res = await api.post("/api/network/start", {
        interface: selectedIface,
        mode: captureMode,
        bpf_filter: captureMode === "LIVE" ? bpfFilter : "",
      });
      onNotify("success", res.message);
      await onStatusChanged();
      await loadEvents();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    try {
      const res = await api.post("/api/network/stop", {});
      onNotify("success", res.message);
      await onStatusChanged();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleInject = async (scenario) => {
    setBusy(true);
    try {
      const res = await api.post("/api/demo/inject", { scenario });
      onNotify("success", res.message);
      await loadEvents();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setBusy(false);
    }
  };

  // Merge live websocket packets on top of queried events when no restrictive filter blocks them
  const combinedEvents = React.useMemo(() => {
    const map = new Map();
    for (const ev of [...liveEvents, ...events]) {
      if (dataScope === "live" && ev.is_synthetic) continue;
      if (dataScope === "demo" && !ev.is_synthetic) continue;
      if (filters.src_ip && !ev.src_ip?.includes(filters.src_ip)) continue;
      if (filters.dst_ip && !ev.dst_ip?.includes(filters.dst_ip)) continue;
      if (filters.protocol !== "ALL" && ev.protocol !== filters.protocol) continue;
      if (filters.port && String(ev.dst_port) !== filters.port && String(ev.src_port) !== filters.port) continue;
      map.set(ev.event_uid, ev);
    }
    return Array.from(map.values()).slice(0, 100);
  }, [liveEvents, events, dataScope, filters]);

  return (
    <div className="space-y-5">
      {/* Capture Controls */}
      <div className="ns-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Radio className="w-5 h-5 text-blue-400" />
            <div>
              <h2 className="text-base font-semibold">Packet Metadata Capture Controller</h2>
              <p className="text-xs text-slate-400">
                Header metadata only (IPs, ports, protocol, size, DNS QNAME, HTTP Host). Zero credentials or payloads stored.
              </p>
            </div>
          </div>
          <ModeStatusBadge mode={monitoringStatus?.mode} isRunning={monitoringStatus?.is_running} />
        </div>

        {monitoringStatus?.last_error && (
          <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-xs text-red-300">
            {monitoringStatus.last_error}
          </div>
        )}

        {userIsAdmin ? (
          <>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Authorized Network Interface</label>
                <select
                  value={selectedIface}
                  onChange={(e) => setSelectedIface(e.target.value)}
                  className="ns-input w-full"
                  disabled={monitoringStatus?.is_running}
                >
                  {interfaces.map((iface) => (
                    <option key={iface.name} value={iface.name} disabled={!iface.is_authorized}>
                      {iface.name} ({iface.ipv4 || "no IPv4"}) {iface.is_up ? "[UP]" : "[DOWN]"}{" "}
                      {!iface.is_authorized ? "- Unauthorized" : ""}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Capture Mode</label>
                <select
                  value={captureMode}
                  onChange={(e) => setCaptureMode(e.target.value)}
                  className="ns-input w-full"
                  disabled={monitoringStatus?.is_running}
                >
                  <option value="LIVE">LIVE (Scapy Packet Capture)</option>
                  <option value="DEMO">DEMO (Synthetic Stream)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">BPF Filter (LIVE only)</label>
                <input
                  type="text"
                  value={bpfFilter}
                  onChange={(e) => setBpfFilter(e.target.value)}
                  placeholder="e.g. tcp or udp port 53"
                  className="ns-input w-full"
                  disabled={monitoringStatus?.is_running || captureMode !== "LIVE"}
                />
              </div>

              <div className="flex items-end gap-2">
                {!monitoringStatus?.is_running ? (
                  <button
                    onClick={handleStart}
                    disabled={busy}
                    className="flex-1 inline-flex items-center justify-center gap-2 py-2 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold cursor-pointer"
                  >
                    <Play className="w-4 h-4" /> Start Capture
                  </button>
                ) : (
                  <button
                    onClick={handleStop}
                    disabled={busy}
                    className="flex-1 inline-flex items-center justify-center gap-2 py-2 px-4 rounded-lg bg-red-600 hover:bg-red-500 text-white text-sm font-semibold cursor-pointer"
                  >
                    <Square className="w-4 h-4" /> Stop Capture
                  </button>
                )}
              </div>
            </div>

            {/* Synthetic Scenario Lab Triggers */}
            <div className="pt-2 border-t border-[var(--ns-border)] flex flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-400 font-medium">Synthetic Lab Scenarios (tagged DEMO):</span>
              {[
                { id: "normal", label: "Normal Baseline" },
                { id: "port_scan", label: "Port Scan Burst" },
                { id: "dns_anomaly", label: "DNS Query Anomaly" },
                { id: "connection_flood", label: "Connection Flood" },
              ].map((sc) => (
                <button
                  key={sc.id}
                  onClick={() => handleInject(sc.id)}
                  disabled={busy}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md ns-elevated hover:border-amber-500/50 text-amber-400 cursor-pointer"
                >
                  <Zap className="w-3 h-3" /> {sc.label}
                </button>
              ))}
            </div>
          </>
        ) : (
          <div className="p-3 rounded-lg ns-elevated border border-cyan-500/30 text-xs text-slate-300 flex items-center gap-2">
            <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              <strong>Analyst Monitoring Access:</strong> You have read-only packet metadata inspection access. Starting or stopping packet capture and modifying capture interfaces require Administrator privileges.
            </span>
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="ns-card p-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <Filter className="w-3.5 h-3.5" /> Packet Metadata Filters
          </div>
          <button onClick={loadEvents} className="text-xs text-blue-400 inline-flex items-center gap-1 hover:underline cursor-pointer">
            <RefreshCw className="w-3 h-3" /> Refresh
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <input
            type="text"
            placeholder="Source IP..."
            value={filters.src_ip}
            onChange={(e) => setFilters((f) => ({ ...f, src_ip: e.target.value }))}
            className="ns-input"
          />
          <input
            type="text"
            placeholder="Destination IP..."
            value={filters.dst_ip}
            onChange={(e) => setFilters((f) => ({ ...f, dst_ip: e.target.value }))}
            className="ns-input"
          />
          <select
            value={filters.protocol}
            onChange={(e) => setFilters((f) => ({ ...f, protocol: e.target.value }))}
            className="ns-input"
          >
            <option value="ALL">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="DNS">DNS</option>
            <option value="HTTP">HTTP</option>
            <option value="HTTPS">HTTPS</option>
          </select>
          <input
            type="number"
            placeholder="Port..."
            value={filters.port}
            onChange={(e) => setFilters((f) => ({ ...f, port: e.target.value }))}
            className="ns-input"
          />
          <select
            value={filters.minutes}
            onChange={(e) => setFilters((f) => ({ ...f, minutes: e.target.value }))}
            className="ns-input"
          >
            <option value="15">Last 15 minutes</option>
            <option value="60">Last 1 hour</option>
            <option value="360">Last 6 hours</option>
            <option value="1440">Last 24 hours</option>
          </select>
        </div>
      </div>

      {/* Real-time Packet Table */}
      <div className="ns-card overflow-hidden">
        {loading ? (
          <LoadingState label="Fetching captured packet metadata..." />
        ) : combinedEvents.length === 0 ? (
          <EmptyState
            title="No matching packet events"
            description="Start LIVE Scapy capture or DEMO stream above, or relax your filters."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="ns-elevated text-slate-400 uppercase tracking-wider">
                <tr>
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-3">Mode</th>
                  <th className="py-3 px-3">Protocol</th>
                  <th className="py-3 px-3">Source</th>
                  <th className="py-3 px-3">Destination</th>
                  <th className="py-3 px-3">Size</th>
                  <th className="py-3 px-3">Metadata (Flags / DNS / HTTP)</th>
                  <th className="py-3 px-3">ML Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ns-border)]">
                {combinedEvents.map((ev) => (
                  <tr key={ev.event_uid} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                      {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : "-"}
                    </td>
                    <td className="py-2.5 px-3">
                      <SyntheticTag isSynthetic={ev.is_synthetic} />
                    </td>
                    <td className="py-2.5 px-3 font-semibold text-blue-400">{ev.protocol}</td>
                    <td className="py-2.5 px-3 font-mono">
                      {ev.src_ip}
                      {ev.src_port ? `:${ev.src_port}` : ""}
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      {ev.dst_ip}
                      {ev.dst_port ? `:${ev.dst_port}` : ""}
                    </td>
                    <td className="py-2.5 px-3">{ev.packet_size} B</td>
                    <td className="py-2.5 px-3 text-slate-300 max-w-xs truncate">
                      {ev.dns_query
                        ? `DNS ${ev.dns_qtype || "A"}: ${ev.dns_query}`
                        : ev.http_host
                        ? `${ev.http_method || "HTTP"} ${ev.http_host}`
                        : ev.tcp_flags
                        ? `Flags: ${ev.tcp_flags}`
                        : ev.interface_name || "-"}
                    </td>
                    <td className="py-2.5 px-3">
                      {ev.is_anomalous ? (
                        <span className="text-amber-400 font-semibold">
                          ANOMALOUS ({((ev.ml_score || 0) * 100).toFixed(0)}%)
                        </span>
                      ) : (
                        <span className="text-emerald-400">NORMAL</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
