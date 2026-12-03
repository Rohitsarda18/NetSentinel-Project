import React, { useCallback, useEffect, useState } from "react";
import { Lock, Play, ShieldCheck, Upload } from "lucide-react";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAdmin, isAnalystOrAdmin } from "../utils/rbac";
import { EmptyState, LoadingState, SeverityBadge } from "../components/Badges";

const SAMPLE_BURP_JSON = JSON.stringify(
  {
    issues: [
      {
        name: "Session Cookie Without SameSite Attribute",
        target: "http://127.0.0.1:5050/api/auth/login",
        severity: "Low",
        evidence: "Observed during manual Burp Proxy verification.",
        owasp_category: "A07:2021 - Identification and Authentication Failures",
        remediation: "Confirm SameSite=Lax or Strict is present on all authentication cookies.",
      },
    ],
  },
  null,
  2
);

export default function SecurityAssessmentPage({ onNotify }) {
  const { user } = useAuth();
  const userIsAdmin = isAdmin(user);
  const canRunAssessment = isAnalystOrAdmin(user);
  const [targetUrl, setTargetUrl] = useState("http://127.0.0.1:5050/api/health");
  const [useZap, setUseZap] = useState(false);
  const [authorizedTargets, setAuthorizedTargets] = useState([]);
  const [assessments, setAssessments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);

  const [showBurp, setShowBurp] = useState(false);
  const [burpFormat, setBurpFormat] = useState("json");
  const [burpContent, setBurpContent] = useState(SAMPLE_BURP_JSON);

  const loadResults = useCallback(async () => {
    try {
      const data = await api.get("/api/assessment/results");
      setAuthorizedTargets(data.authorized_web_targets || []);
      setAssessments(data.assessments || []);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    loadResults();
  }, [loadResults]);

  const handleRunScan = async (e) => {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await api.post("/api/assessment/run", { target_url: targetUrl, use_zap: useZap });
      onNotify("success", `Assessment ${res.assessment.assessment_uid} completed (${res.assessment.total_findings} findings).`);
      await loadResults();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setRunning(false);
    }
  };

  const handleBurpImport = async (e) => {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await api.post("/api/assessment/import-burp", {
        target_url: targetUrl,
        format: burpFormat,
        content: burpContent,
      });
      onNotify("success", `Imported ${res.assessment.total_findings} Burp Suite finding(s).`);
      setShowBurp(false);
      await loadResults();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setRunning(false);
    }
  };

  if (loading) return <LoadingState label="Loading Security Assessment Module..." />;

  return (
    <div className="space-y-5">
      <div className="ns-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-blue-400" />
            <div>
              <h2 className="text-base font-semibold">Authorized Web Security Assessment (Passive VAPT)</h2>
              <p className="text-xs text-slate-400">
                Checks security headers, TLS, cookies, CORS, and OWASP Top 10 mapping. Zero automated exploitation.
                {userIsAdmin ? (
                  <>
                    {" "}
                    Authorized targets: <span className="font-mono text-blue-400">{authorizedTargets.join(", ")}</span>
                  </>
                ) : (
                  " Restricted to existing Admin-authorized targets."
                )}
              </p>
            </div>
          </div>

          {userIsAdmin && (
            <button
              onClick={() => setShowBurp((s) => !s)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg ns-elevated hover:border-blue-500/50 text-xs font-semibold cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5 text-amber-400" /> Import Burp Suite Findings
            </button>
          )}
        </div>

        {canRunAssessment ? (
          <form onSubmit={handleRunScan} className="grid grid-cols-1 md:grid-cols-4 gap-3 items-center">
            {userIsAdmin ? (
              <input
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="http://127.0.0.1:5050/api/health"
                className="ns-input md:col-span-2"
                required
              />
            ) : (
              <select
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                className="ns-input md:col-span-2"
              >
                {(authorizedTargets.length ? authorizedTargets : ["http://127.0.0.1:5050"]).map((origin) => {
                  const optVal = origin.endsWith("/api/health") ? origin : `${origin.replace(/\/$/, "")}/api/health`;
                  return (
                    <option key={origin} value={optVal}>
                      {origin}
                    </option>
                  );
                })}
              </select>
            )}
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={useZap}
                onChange={(e) => setUseZap(e.target.checked)}
                className="rounded"
              />
              Query OWASP ZAP API (if running)
            </label>
            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center justify-center gap-2 py-2 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold cursor-pointer"
            >
              <Play className="w-4 h-4" /> {running ? "Assessing..." : "Run Safe Assessment"}
            </button>
          </form>
        ) : (
          <div className="p-3 rounded-lg ns-elevated text-xs text-slate-400 flex items-center gap-2">
            <Lock className="w-4 h-4 text-slate-400" /> Read-only assessment results view.
          </div>
        )}

        {showBurp && (
          <form onSubmit={handleBurpImport} className="p-4 rounded-lg ns-elevated space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold">Manual Burp Suite Findings Import (JSON or XML)</span>
              <select value={burpFormat} onChange={(e) => setBurpFormat(e.target.value)} className="ns-input py-1 text-xs">
                <option value="json">JSON</option>
                <option value="xml">XML</option>
              </select>
            </div>
            <textarea
              rows={6}
              value={burpContent}
              onChange={(e) => setBurpContent(e.target.value)}
              className="ns-input w-full font-mono text-xs"
              required
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowBurp(false)} className="px-3 py-1.5 rounded text-xs text-slate-400">
                Cancel
              </button>
              <button type="submit" disabled={running} className="px-4 py-1.5 rounded bg-amber-600 text-white text-xs font-semibold cursor-pointer">
                Import Findings
              </button>
            </div>
          </form>
        )}
      </div>

      {assessments.length === 0 ? (
        <div className="ns-card">
          <EmptyState
            title="No security assessments executed yet"
            description="Run a passive web security assessment against an authorized lab target above."
          />
        </div>
      ) : (
        assessments.map((ass) => (
          <div key={ass.assessment_uid} className="ns-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ns-border)] pb-3">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs text-blue-400 font-semibold">{ass.assessment_uid}</span>
                  <span className="text-xs px-2 py-0.5 rounded ns-elevated">{ass.assessment_type}</span>
                </div>
                <div className="text-sm font-semibold mt-0.5">{ass.target_url}</div>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <span className="text-red-400 font-semibold">High: {ass.high_count}</span>
                <span className="text-amber-400 font-semibold">Medium: {ass.medium_count}</span>
                <span className="text-emerald-400 font-semibold">Low: {ass.low_count}</span>
                <span className="text-blue-400 font-semibold">Info: {ass.info_count}</span>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="ns-elevated text-slate-400 uppercase">
                  <tr>
                    <th className="py-2 px-3">Finding Title</th>
                    <th className="py-2 px-3">Severity</th>
                    <th className="py-2 px-3">OWASP Category</th>
                    <th className="py-2 px-3">Evidence</th>
                    <th className="py-2 px-3">Remediation</th>
                    <th className="py-2 px-3">Tool</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ns-border)]">
                  {(ass.findings || []).map((f) => (
                    <tr key={f.finding_uid}>
                      <td className="py-2.5 px-3 font-semibold">{f.title}</td>
                      <td className="py-2.5 px-3">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="py-2.5 px-3 text-blue-400">{f.owasp_category}</td>
                      <td className="py-2.5 px-3 text-slate-300 max-w-xs">{f.evidence}</td>
                      <td className="py-2.5 px-3 text-slate-300 max-w-xs">{f.remediation}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-400">{f.source_tool}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ))
      )}
    </div>
  );
}
