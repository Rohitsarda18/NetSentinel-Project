import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle, Lock, ShieldAlert } from "lucide-react";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAdmin } from "../utils/rbac";
import { LoadingState } from "../components/Badges";

export default function ApiSecurityPage({ onNotify }) {
  const { user } = useAuth();
  const userIsAdmin = isAdmin(user);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const res = await api.get("/api/security/overview");
      setData(res);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    if (userIsAdmin) {
      load();
    } else {
      setLoading(false);
    }
  }, [userIsAdmin, load]);

  if (!userIsAdmin) {
    return (
      <div className="ns-card p-8 max-w-xl mx-auto text-center space-y-3">
        <ShieldAlert className="w-10 h-10 text-red-400 mx-auto" />
        <h2 className="text-base font-semibold">403 — Permission Denied</h2>
        <p className="text-xs text-slate-400">
          API Security configuration and system audit logs are restricted strictly to SOC Administrators.
        </p>
      </div>
    );
  }

  if (loading && !data) return <LoadingState label="Loading API Security Inventory..." />;

  return (
    <div className="space-y-5">
      {/* Posture Checks */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {(data?.security_checks || []).map((chk) => (
          <div key={chk.id} className="ns-card p-4 flex items-start gap-3">
            <CheckCircle className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            <div className="space-y-1 text-xs">
              <div className="flex items-center gap-2">
                <span className="font-mono text-blue-400">{chk.id}</span>
                <span className="font-semibold text-sm">{chk.title}</span>
              </div>
              <p className="text-slate-400">{chk.recommendation}</p>
            </div>
          </div>
        ))}
      </div>

      {/* Registered Endpoints Inventory */}
      <div className="ns-card p-4">
        <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
          <Lock className="w-4 h-4 text-blue-400" /> Protected Backend API Inventory ({data?.endpoints?.length || 0})
        </h3>
        <div className="overflow-x-auto max-h-80">
          <table className="w-full text-left text-xs">
            <thead className="ns-elevated text-slate-400 uppercase">
              <tr>
                <th className="py-2.5 px-3">Path</th>
                <th className="py-2.5 px-3">Methods</th>
                <th className="py-2.5 px-3">Authentication Status</th>
                <th className="py-2.5 px-3">Rate Limiting</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--ns-border)]">
              {(data?.endpoints || []).map((ep) => (
                <tr key={ep.path + ep.methods.join(",")}>
                  <td className="py-2 px-3 font-mono text-blue-400">{ep.path}</td>
                  <td className="py-2 px-3 font-mono">{ep.methods.join(", ")}</td>
                  <td className="py-2 px-3">
                    <span
                      className={`px-2 py-0.5 rounded font-semibold ${
                        ep.is_protected ? "bg-emerald-500/15 text-emerald-400" : "bg-amber-500/15 text-amber-400"
                      }`}
                    >
                      {ep.auth_status}
                    </span>
                  </td>
                  <td className="py-2 px-3 text-emerald-400">Active</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Audit Trail */}
      <div className="ns-card p-4">
        <h3 className="text-sm font-semibold mb-3">Recent Security Audit Trail</h3>
        <div className="overflow-x-auto max-h-72">
          <table className="w-full text-left text-xs">
            <thead className="ns-elevated text-slate-400 uppercase">
              <tr>
                <th className="py-2 px-3">Timestamp</th>
                <th className="py-2 px-3">Actor</th>
                <th className="py-2 px-3">Action</th>
                <th className="py-2 px-3">Resource</th>
                <th className="py-2 px-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--ns-border)]">
              {(data?.audit_logs || []).map((log) => (
                <tr key={log.id}>
                  <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">
                    {log.created_at ? new Date(log.created_at).toLocaleString() : "-"}
                  </td>
                  <td className="py-2 px-3 font-semibold">{log.username}</td>
                  <td className="py-2 px-3 font-mono text-blue-400">{log.action}</td>
                  <td className="py-2 px-3">{log.resource_id || log.endpoint || "-"}</td>
                  <td className="py-2 px-3 text-slate-300">{log.details || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
