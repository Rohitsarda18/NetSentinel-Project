import React, { useCallback, useEffect, useState } from "react";
import { Globe, Lock, Play, Radar, Server } from "lucide-react";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAdmin, isAnalystOrAdmin } from "../utils/rbac";
import { EmptyState, LoadingState } from "../components/Badges";

export default function NetworkIntelPage({ onNotify }) {
  const { user } = useAuth();
  const userIsAdmin = isAdmin(user);
  const canDiscover = isAnalystOrAdmin(user);
  const [intel, setIntel] = useState(null);
  const [loading, setLoading] = useState(true);
  const [target, setTarget] = useState("127.0.0.1");
  const [profile, setProfile] = useState("quick");
  const [scanning, setScanning] = useState(false);

  const loadIntel = useCallback(async () => {
    try {
      const data = await api.get("/api/network/intelligence");
      setIntel(data);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    loadIntel();
  }, [loadIntel]);

  const handleNmapScan = async (e) => {
    e.preventDefault();
    setScanning(true);
    try {
      const res = await api.post("/api/network/discover", { target, profile });
      onNotify("success", `Nmap discovered ${res.hosts_discovered} host(s) on ${res.target}`);
      await loadIntel();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setScanning(false);
    }
  };

  if (loading && !intel) return <LoadingState label="Loading Network Intelligence & Assets..." />;

  return (
    <div className="space-y-5">
      {/* Authorized Nmap Discovery */}
      <div className="ns-card p-5 space-y-3">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2">
            <Radar className="w-5 h-5 text-blue-400" />
            <div>
              <h2 className="text-base font-semibold">Authorized Nmap Discovery & Asset Inventory</h2>
              <p className="text-xs text-slate-400">
                {userIsAdmin ? (
                  <>
                    Restricted strictly to authorized lab targets:{" "}
                    <span className="text-blue-400 font-mono">
                      {(intel?.authorized_lab_targets || []).join(", ")}
                    </span>
                  </>
                ) : (
                  "Policy: Restricted strictly to Admin-approved lab targets."
                )}
              </p>
            </div>
          </div>
        </div>

        {canDiscover ? (
          <form onSubmit={handleNmapScan} className="grid grid-cols-1 md:grid-cols-4 gap-3">
            {userIsAdmin ? (
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="Authorized IP or CIDR (e.g. 127.0.0.1)"
                className="ns-input md:col-span-2"
                required
              />
            ) : (
              <select
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                className="ns-input md:col-span-2"
              >
                {(intel?.authorized_lab_targets || ["127.0.0.1"]).map((t) => (
                  <option key={t} value={t}>
                    Authorized Target: {t}
                  </option>
                ))}
              </select>
            )}
            <select value={profile} onChange={(e) => setProfile(e.target.value)} className="ns-input">
              <option value="quick">Quick Top-25 TCP Ports (-sT)</option>
              <option value="service">Service Version Discovery (-sT -sV)</option>
            </select>
            <button
              type="submit"
              disabled={scanning}
              className="inline-flex items-center justify-center gap-2 py-2 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-semibold cursor-pointer"
            >
              <Play className="w-4 h-4" /> {scanning ? "Scanning..." : "Run Authorized Nmap"}
            </button>
          </form>
        ) : (
          <div className="p-3 rounded-lg ns-elevated text-xs text-slate-400 flex items-center gap-2">
            <Lock className="w-4 h-4 text-slate-400" /> Read-only asset inventory view.
          </div>
        )}
      </div>

      {/* Discovered Assets */}
      <div className="ns-card p-5">
        <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
          <Server className="w-4 h-4 text-cyan-400" /> Discovered Network Assets ({intel?.discovered_assets?.length || 0})
        </h3>
        {!intel?.discovered_assets?.length ? (
          <EmptyState
            title="No assets discovered yet"
            description="Run an authorized Nmap discovery scan above to populate the asset inventory."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="ns-elevated text-slate-400 uppercase">
                <tr>
                  <th className="py-2.5 px-3">IP Address</th>
                  <th className="py-2.5 px-3">Hostname</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Open Ports</th>
                  <th className="py-2.5 px-3">Services</th>
                  <th className="py-2.5 px-3">Last Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ns-border)]">
                {intel.discovered_assets.map((asset) => (
                  <tr key={asset.id}>
                    <td className="py-2.5 px-3 font-mono font-semibold text-blue-400">{asset.ip_address}</td>
                    <td className="py-2.5 px-3">{asset.hostname || "-"}</td>
                    <td className="py-2.5 px-3">
                      <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 font-semibold">
                        {asset.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono">{(asset.open_ports || []).join(", ") || "None"}</td>
                    <td className="py-2.5 px-3 text-slate-300">
                      {(asset.services || [])
                        .map((s) => `${s.port}/${s.service}${s.product ? ` (${s.product})` : ""}`)
                        .join(", ") || "-"}
                    </td>
                    <td className="py-2.5 px-3 text-slate-400">
                      {asset.last_seen ? new Date(asset.last_seen).toLocaleString() : "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Interfaces & Host/Port/DNS Summaries */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="ns-card p-4">
          <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
            <Globe className="w-4 h-4 text-blue-400" /> Local Network Interfaces
          </h3>
          <div className="overflow-x-auto max-h-64">
            <table className="w-full text-left text-xs">
              <thead className="ns-elevated text-slate-400 uppercase">
                <tr>
                  <th className="py-2 px-3">Interface</th>
                  <th className="py-2 px-3">IPv4</th>
                  <th className="py-2 px-3">MAC</th>
                  <th className="py-2 px-3">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ns-border)]">
                {(intel?.interfaces || []).map((i) => (
                  <tr key={i.name}>
                    <td className="py-2 px-3 font-mono font-semibold">{i.name}</td>
                    <td className="py-2 px-3 font-mono text-slate-300">{i.ipv4 || "-"}</td>
                    <td className="py-2 px-3 font-mono text-slate-400">{i.mac || "-"}</td>
                    <td className="py-2 px-3">
                      <span className={i.is_up ? "text-emerald-400" : "text-slate-500"}>
                        {i.is_up ? "UP" : "DOWN"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="ns-card p-4">
          <h3 className="text-sm font-semibold mb-3">DNS Statistics ({intel?.dns_statistics?.total_queries || 0} queries)</h3>
          <div className="space-y-2 max-h-64 overflow-y-auto text-xs">
            {(intel?.dns_statistics?.top_domains || []).length === 0 ? (
              <p className="text-slate-400 py-6 text-center">No DNS queries captured yet.</p>
            ) : (
              intel.dns_statistics.top_domains.map((d) => (
                <div key={d.domain} className="flex items-center justify-between p-2 rounded ns-elevated">
                  <span className="font-mono truncate">{d.domain}</span>
                  <span className="font-semibold text-blue-400">{d.count}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Top Communicating Hosts & Connection Metadata */}
      <div className="ns-card p-4">
        <h3 className="text-sm font-semibold mb-3">Top Connection Tuples</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="ns-elevated text-slate-400 uppercase">
              <tr>
                <th className="py-2 px-3">Source IP</th>
                <th className="py-2 px-3">Destination IP</th>
                <th className="py-2 px-3">Dst Port</th>
                <th className="py-2 px-3">Protocol</th>
                <th className="py-2 px-3">Packets</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--ns-border)]">
              {(intel?.connection_metadata || []).map((c, idx) => (
                <tr key={idx}>
                  <td className="py-2 px-3 font-mono">{c.src_ip}</td>
                  <td className="py-2 px-3 font-mono">{c.dst_ip}</td>
                  <td className="py-2 px-3 font-mono">{c.dst_port}</td>
                  <td className="py-2 px-3 text-blue-400 font-semibold">{c.protocol}</td>
                  <td className="py-2 px-3">{c.packets}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
