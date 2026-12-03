import React, { useCallback, useEffect, useState } from "react";
import { Save, Settings, ShieldAlert } from "lucide-react";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAdmin } from "../utils/rbac";
import { LoadingState } from "../components/Badges";

export default function SettingsPage({ onNotify }) {
  const { user } = useAuth();
  const userIsAdmin = isAdmin(user);
  const [form, setForm] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const loadSettings = useCallback(async () => {
    try {
      const data = await api.get("/api/settings");
      const s = data.settings;
      setForm({
        ...s,
        authorized_interfaces_str: (s.authorized_interfaces || []).join(", "),
        authorized_lab_targets_str: (s.authorized_lab_targets || []).join(", "),
        authorized_web_targets_str: (s.authorized_web_targets || []).join(", "),
      });
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    if (userIsAdmin) {
      loadSettings();
    } else {
      setLoading(false);
    }
  }, [userIsAdmin, loadSettings]);

  if (!userIsAdmin) {
    return (
      <div className="ns-card p-8 max-w-xl mx-auto text-center space-y-3">
        <ShieldAlert className="w-10 h-10 text-red-400 mx-auto" />
        <h2 className="text-base font-semibold">403 — Permission Denied</h2>
        <p className="text-xs text-slate-400">
          Detection thresholds, authorized interfaces, and target allowlists can only be viewed and configured by SOC Administrators.
        </p>
      </div>
    );
  }

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const payload = {
        port_scan_port_threshold: Number(form.port_scan_port_threshold),
        port_scan_window_seconds: Number(form.port_scan_window_seconds),
        traffic_flood_packet_threshold: Number(form.traffic_flood_packet_threshold),
        traffic_flood_window_seconds: Number(form.traffic_flood_window_seconds),
        dns_anomaly_query_threshold: Number(form.dns_anomaly_query_threshold),
        dns_anomaly_window_seconds: Number(form.dns_anomaly_window_seconds),
        connection_flood_threshold: Number(form.connection_flood_threshold),
        connection_flood_window_seconds: Number(form.connection_flood_window_seconds),
        alert_cooldown_seconds: Number(form.alert_cooldown_seconds),
        incident_correlation_window_seconds: Number(form.incident_correlation_window_seconds),
        ml_contamination: Number(form.ml_contamination),
        authorized_interfaces: form.authorized_interfaces_str,
        authorized_lab_targets: form.authorized_lab_targets_str,
        authorized_web_targets: form.authorized_web_targets_str,
      };
      await api.patch("/api/settings", payload);
      onNotify("success", "Detection thresholds & authorized scope persisted to SQLite.");
      await loadSettings();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setSaving(false);
    }
  };

  if (loading || !form) return <LoadingState label="Loading SOC Configuration..." />;

  return (
    <form onSubmit={handleSave} className="space-y-5 max-w-4xl">
      <div className="ns-card p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Settings className="w-5 h-5 text-blue-400" />
            <div>
              <h2 className="text-base font-semibold">Threat Detection & Correlation Thresholds</h2>
              <p className="text-xs text-slate-400">
                Changes persist in SQLite and take effect immediately on incoming telemetry.
              </p>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
          {[
            ["port_scan_port_threshold", "Port Scan Unique Ports Threshold"],
            ["port_scan_window_seconds", "Port Scan Window (sec)"],
            ["traffic_flood_packet_threshold", "Traffic Flood Packet Threshold"],
            ["traffic_flood_window_seconds", "Traffic Flood Window (sec)"],
            ["dns_anomaly_query_threshold", "DNS Anomaly Query Threshold"],
            ["dns_anomaly_window_seconds", "DNS Anomaly Window (sec)"],
            ["connection_flood_threshold", "Connection Flood Threshold"],
            ["connection_flood_window_seconds", "Connection Flood Window (sec)"],
            ["alert_cooldown_seconds", "Alert Deduplication Cooldown (sec)"],
            ["incident_correlation_window_seconds", "Incident Correlation Window (sec)"],
          ].map(([key, label]) => (
            <div key={key}>
              <label className="block text-slate-400 mb-1">{label}</label>
              <input
                type="number"
                value={form[key]}
                disabled={!userIsAdmin}
                onChange={(e) => setForm((f) => ({ ...f, [key]: e.target.value }))}
                className="ns-input w-full"
              />
            </div>
          ))}

          <div>
            <label className="block text-slate-400 mb-1">ML Contamination (0.01–0.45)</label>
            <input
              type="number"
              step="0.01"
              min="0.01"
              max="0.45"
              value={form.ml_contamination}
              disabled={!userIsAdmin}
              onChange={(e) => setForm((f) => ({ ...f, ml_contamination: e.target.value }))}
              className="ns-input w-full"
            />
          </div>
        </div>
      </div>

      <div className="ns-card p-5 space-y-4 text-xs">
        <h3 className="text-sm font-semibold">Authorized Monitoring & Assessment Scope</h3>

        <div>
          <label className="block text-slate-400 mb-1">Authorized Interfaces (comma-separated)</label>
          <input
            type="text"
            value={form.authorized_interfaces_str}
            disabled={!userIsAdmin}
            onChange={(e) => setForm((f) => ({ ...f, authorized_interfaces_str: e.target.value }))}
            className="ns-input w-full font-mono"
          />
        </div>

        <div>
          <label className="block text-slate-400 mb-1">Authorized Nmap Lab Targets (IPs / CIDRs)</label>
          <input
            type="text"
            value={form.authorized_lab_targets_str}
            disabled={!userIsAdmin}
            onChange={(e) => setForm((f) => ({ ...f, authorized_lab_targets_str: e.target.value }))}
            className="ns-input w-full font-mono"
          />
        </div>

        <div>
          <label className="block text-slate-400 mb-1">Authorized Web Assessment Targets (Origins)</label>
          <input
            type="text"
            value={form.authorized_web_targets_str}
            disabled={!userIsAdmin}
            onChange={(e) => setForm((f) => ({ ...f, authorized_web_targets_str: e.target.value }))}
            className="ns-input w-full font-mono"
          />
        </div>

        {userIsAdmin && (
          <div className="pt-2">
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-2 px-5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold cursor-pointer"
            >
              <Save className="w-4 h-4" /> {saving ? "Saving..." : "Save Configuration"}
            </button>
          </div>
        )}
      </div>
    </form>
  );
}
