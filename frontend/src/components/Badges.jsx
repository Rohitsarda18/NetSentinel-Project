import React from "react";
import { Loader2, ShieldAlert } from "lucide-react";

const SEVERITY_STYLES = {
  Critical: "bg-red-500/15 text-red-400 border-red-500/40",
  High: "bg-orange-500/15 text-orange-400 border-orange-500/40",
  Medium: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  Low: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  Info: "bg-blue-500/15 text-blue-400 border-blue-500/40",
};

export function SeverityBadge({ severity }) {
  const cls = SEVERITY_STYLES[severity] || SEVERITY_STYLES.Info;
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-xs font-semibold border ${cls}`}>
      {severity || "Info"}
    </span>
  );
}

export function ModeStatusBadge({ mode, isRunning }) {
  if (mode === "LIVE" && isRunning) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/40">
        <span className="w-2 h-2 rounded-full bg-emerald-400 ns-pulse-dot" />
        LIVE CAPTURE
      </span>
    );
  }
  if (mode === "DEMO" && isRunning) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-500/15 text-amber-400 border border-amber-500/40">
        <span className="w-2 h-2 rounded-full bg-amber-400 ns-pulse-dot" />
        DEMO MODE (SYNTHETIC)
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-slate-500/15 text-slate-400 border border-slate-500/30">
      <span className="w-2 h-2 rounded-full bg-slate-400" />
      OFFLINE
    </span>
  );
}

export function SyntheticTag({ isSynthetic }) {
  if (!isSynthetic) {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
        LIVE
      </span>
    );
  }
  return (
    <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-amber-500/15 text-amber-400 border border-amber-500/30">
      SYNTHETIC
    </span>
  );
}

export function KpiCard({ title, value, subtitle, icon: Icon, accent = "blue" }) {
  const accentMap = {
    blue: "text-blue-400 bg-blue-500/10 border-blue-500/25",
    red: "text-red-400 bg-red-500/10 border-red-500/25",
    amber: "text-amber-400 bg-amber-500/10 border-amber-500/25",
    green: "text-emerald-400 bg-emerald-500/10 border-emerald-500/25",
    cyan: "text-cyan-400 bg-cyan-500/10 border-cyan-500/25",
  };
  return (
    <div className="ns-card p-4 flex items-start justify-between gap-3 transition-transform duration-150 hover:-translate-y-0.5">
      <div className="min-w-0">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400 truncate">{title}</p>
        <p className="mt-1.5 text-2xl font-bold tracking-tight">{value}</p>
        {subtitle && <p className="mt-1 text-xs text-slate-400 truncate">{subtitle}</p>}
      </div>
      {Icon && (
        <div className={`p-2.5 rounded-lg border shrink-0 ${accentMap[accent] || accentMap.blue}`}>
          <Icon className="w-5 h-5" />
        </div>
      )}
    </div>
  );
}

export function LoadingState({ label = "Loading telemetry..." }) {
  return (
    <div className="flex flex-col items-center justify-center py-14 text-slate-400 gap-3">
      <Loader2 className="w-7 h-7 animate-spin text-blue-400" />
      <p className="text-sm">{label}</p>
    </div>
  );
}

export function EmptyState({ title = "No data available", description }) {
  return (
    <div className="flex flex-col items-center justify-center py-12 text-center text-slate-400 gap-2">
      <ShieldAlert className="w-8 h-8 text-slate-500" />
      <p className="text-sm font-semibold text-slate-300">{title}</p>
      {description && <p className="text-xs max-w-md">{description}</p>}
    </div>
  );
}
