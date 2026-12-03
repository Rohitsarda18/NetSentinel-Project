import React, { useCallback, useEffect, useState } from "react";
import { MessageSquarePlus, Search, Siren } from "lucide-react";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAnalystOrAdmin } from "../utils/rbac";
import { EmptyState, LoadingState, SeverityBadge, SyntheticTag } from "../components/Badges";

const LIFECYCLE_STATUSES = ["Detected", "Open", "Investigating", "Resolved", "False Positive"];

export default function IncidentCenterPage({ dataScope, onNotify }) {
  const { user } = useAuth();
  const canInvestigate = isAnalystOrAdmin(user);
  const [incidents, setIncidents] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [noteText, setNoteText] = useState("");
  const [saving, setSaving] = useState(false);

  const loadIncidents = useCallback(async () => {
    try {
      const params = new URLSearchParams({
        mode: dataScope,
        ...(statusFilter !== "ALL" ? { status: statusFilter } : {}),
        ...(search ? { search } : {}),
      });
      const data = await api.get(`/api/incidents?${params.toString()}`);
      setIncidents(data.incidents || []);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [dataScope, statusFilter, search, onNotify]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const selectIncident = async (uid) => {
    try {
      const data = await api.get(`/api/incidents/${uid}`);
      setSelected(data.incident);
    } catch (err) {
      onNotify("error", err.message);
    }
  };

  const handleStatusChange = async (newStatus) => {
    if (!selected) return;
    setSaving(true);
    try {
      const res = await api.patch(`/api/incidents/${selected.incident_uid}`, { status: newStatus });
      setSelected(res.incident);
      onNotify("success", `Incident ${selected.incident_uid} updated to '${newStatus}'.`);
      await loadIncidents();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!selected || !noteText.trim()) return;
    setSaving(true);
    try {
      const res = await api.post(`/api/incidents/${selected.incident_uid}/notes`, {
        content: noteText.trim(),
      });
      setSelected(res.incident);
      setNoteText("");
      onNotify("success", "Analyst investigation note saved.");
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Filter Bar */}
      <div className="ns-card p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search Incident ID, Source IP, or title..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="ns-input w-full pl-9"
          />
        </div>
        <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="ns-input">
          <option value="ALL">All Statuses</option>
          {LIFECYCLE_STATUSES.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Incident Table */}
        <div className="ns-card lg:col-span-2 overflow-hidden">
          {loading ? (
            <LoadingState label="Loading Correlated Incidents..." />
          ) : incidents.length === 0 ? (
            <EmptyState
              title="No security incidents found"
              description="Correlated alerts from the Threat Detection Engine appear here automatically."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="ns-elevated text-slate-400 uppercase">
                  <tr>
                    <th className="py-3 px-3">Incident ID</th>
                    <th className="py-3 px-3">Title</th>
                    <th className="py-3 px-3">Severity</th>
                    <th className="py-3 px-3">Status</th>
                    <th className="py-3 px-3">Alerts</th>
                    <th className="py-3 px-3">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ns-border)]">
                  {incidents.map((inc) => (
                    <tr
                      key={inc.incident_uid}
                      onClick={() => selectIncident(inc.incident_uid)}
                      className={`cursor-pointer hover:bg-slate-800/40 ${
                        selected?.incident_uid === inc.incident_uid ? "bg-blue-600/10" : ""
                      }`}
                    >
                      <td className="py-2.5 px-3 font-mono text-blue-400">
                        <div>{inc.incident_uid}</div>
                        <SyntheticTag isSynthetic={inc.is_synthetic} />
                      </td>
                      <td className="py-2.5 px-3 font-medium">
                        <div>{inc.title}</div>
                        <div className="text-[11px] text-slate-400 font-mono">{inc.src_ip}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <SeverityBadge severity={inc.severity} />
                      </td>
                      <td className="py-2.5 px-3 font-semibold">{inc.status}</td>
                      <td className="py-2.5 px-3">{inc.alert_count}</td>
                      <td className="py-2.5 px-3 font-bold">{inc.risk_score}/100</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Incident Investigation Panel */}
        <div className="ns-card p-4 space-y-4">
          <div className="flex items-center gap-2 border-b border-[var(--ns-border)] pb-3">
            <Siren className="w-4 h-4 text-red-400" />
            <h3 className="text-sm font-semibold">Incident Investigation & Response</h3>
          </div>

          {!selected ? (
            <p className="text-xs text-slate-400 py-10 text-center">
              Select an incident to inspect correlated alerts, timeline, recommendations, and analyst notes.
            </p>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono text-blue-400 font-semibold">{selected.incident_uid}</span>
                <SeverityBadge severity={selected.severity} />
              </div>

              <div>
                <div className="font-semibold text-sm">{selected.title}</div>
                <div className="text-slate-400 mt-1">
                  Source: <span className="font-mono text-slate-200">{selected.src_ip}</span>
                  {selected.dst_ip && (
                    <> → Target: <span className="font-mono text-slate-200">{selected.dst_ip}</span></>
                  )}
                </div>
                <div className="text-slate-400">Risk Score: <strong className="text-blue-400">{selected.risk_score}/100</strong></div>
              </div>

              {/* Lifecycle Controls (Advisory / Investigation only, no auto-blocking) */}
              <div>
                <label className="block text-slate-400 mb-1">Incident Lifecycle Status</label>
                <select
                  value={selected.status}
                  disabled={saving || !canInvestigate}
                  onChange={(e) => handleStatusChange(e.target.value)}
                  className="ns-input w-full"
                >
                  {LIFECYCLE_STATUSES.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>

              {/* Recommended Defensive Actions */}
              <div className="p-3 rounded-lg ns-elevated space-y-1">
                <div className="font-semibold text-slate-300">Recommended Defensive Actions</div>
                <ul className="list-disc pl-4 space-y-1 text-slate-300">
                  {(selected.recommended_actions || []).map((act, idx) => (
                    <li key={idx}>{act}</li>
                  ))}
                </ul>
              </div>

              {/* Timeline */}
              <div className="p-3 rounded-lg ns-elevated space-y-1.5 max-h-36 overflow-y-auto">
                <div className="font-semibold text-slate-300">Correlation Timeline</div>
                {(selected.timeline || []).map((t, idx) => (
                  <div key={idx} className="text-[11px] text-slate-300">
                    <span className="text-slate-500 font-mono">
                      {t.timestamp ? new Date(t.timestamp).toLocaleTimeString() : ""}
                    </span>{" "}
                    {t.event}
                  </div>
                ))}
              </div>

              {/* Analyst Notes */}
              {canInvestigate && (
                <form onSubmit={handleAddNote} className="space-y-2">
                  <label className="block font-semibold text-slate-300">Analyst Notes ({selected.notes?.length || 0})</label>
                  <textarea
                    rows={2}
                    value={noteText}
                    onChange={(e) => setNoteText(e.target.value)}
                    placeholder="Document investigation observations..."
                    className="ns-input w-full"
                  />
                  <button
                    type="submit"
                    disabled={saving || !noteText.trim()}
                    className="w-full inline-flex items-center justify-center gap-1.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-semibold cursor-pointer"
                  >
                    <MessageSquarePlus className="w-3.5 h-3.5" /> Add Analyst Note
                  </button>
                </form>
              )}

              {(selected.notes || []).length > 0 && (
                <div className="space-y-2 max-h-40 overflow-y-auto">
                  {selected.notes.map((n) => (
                    <div key={n.id} className="p-2.5 rounded ns-elevated">
                      <div className="flex justify-between text-[11px] text-slate-400">
                        <span className="font-semibold text-blue-400">{n.author_username}</span>
                        <span>{new Date(n.created_at).toLocaleString()}</span>
                      </div>
                      <p className="mt-1 text-slate-200">{n.content}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
