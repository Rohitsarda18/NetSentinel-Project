import React from "react";
import { Shield } from "lucide-react";

const NODES = [
  { cx: 120, cy: 130, r: 3.5, delay: "0s" },
  { cx: 310, cy: 95, r: 4, delay: "0.7s" },
  { cx: 520, cy: 170, r: 3, delay: "1.4s" },
  { cx: 780, cy: 110, r: 4, delay: "0.4s" },
  { cx: 980, cy: 190, r: 3.5, delay: "1.1s" },
  { cx: 180, cy: 460, r: 4, delay: "0.9s" },
  { cx: 430, cy: 560, r: 3.5, delay: "1.8s" },
  { cx: 740, cy: 520, r: 4, delay: "0.3s" },
  { cx: 960, cy: 470, r: 3.5, delay: "1.5s" },
  { cx: 1090, cy: 310, r: 3, delay: "0.6s" },
];

const EDGES = [
  [120, 130, 310, 95],
  [310, 95, 520, 170],
  [520, 170, 780, 110],
  [780, 110, 980, 190],
  [980, 190, 1090, 310],
  [120, 130, 180, 460],
  [180, 460, 430, 560],
  [430, 560, 740, 520],
  [740, 520, 960, 470],
  [960, 470, 1090, 310],
  [310, 95, 430, 560],
  [780, 110, 740, 520],
];

export default function CyberAuthShell({ subtitle, children }) {
  return (
    <div className="relative min-h-screen w-full overflow-x-hidden flex items-center justify-center px-4 py-8 sm:px-6 bg-[#030712] text-slate-100">
      {/* Subtle radial ambient glow + cyber grid */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 ns-cyber-grid opacity-80"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_20%_20%,rgba(37,99,235,0.18),transparent_45%),radial-gradient(circle_at_80%_75%,rgba(6,182,212,0.14),transparent_48%)]"
      />

      {/* Animated SVG network constellation & circuit traces */}
      <svg
        aria-hidden="true"
        viewBox="0 0 1200 680"
        preserveAspectRatio="xMidYMid slice"
        className="pointer-events-none absolute inset-0 w-full h-full opacity-55"
      >
        <defs>
          <radialGradient id="nsNodeGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.95" />
            <stop offset="100%" stopColor="#2563eb" stopOpacity="0" />
          </radialGradient>
        </defs>

        {/* Subtle circuit-board corner traces */}
        <path
          d="M 40 40 L 140 40 L 175 75 L 260 75"
          fill="none"
          stroke="rgba(56,189,248,0.18)"
          strokeWidth="1.2"
        />
        <path
          d="M 1160 640 L 1040 640 L 1005 605 L 910 605"
          fill="none"
          stroke="rgba(59,130,246,0.22)"
          strokeWidth="1.2"
        />

        {EDGES.map(([x1, y1, x2, y2], idx) => (
          <line
            key={idx}
            x1={x1}
            y1={y1}
            x2={x2}
            y2={y2}
            stroke="rgba(56, 189, 248, 0.22)"
            strokeWidth="1"
            className="ns-circuit-line"
          />
        ))}

        {NODES.map((n, idx) => (
          <g key={idx}>
            <circle cx={n.cx} cy={n.cy} r={n.r * 4.2} fill="url(#nsNodeGlow)" opacity="0.35" />
            <circle
              cx={n.cx}
              cy={n.cy}
              r={n.r}
              fill="#38bdf8"
              style={{ animationDelay: n.delay }}
              className="ns-node-pulse"
            />
          </g>
        ))}
      </svg>

      {/* Glassmorphism SOC Auth Card */}
      <div className="relative z-10 w-full max-w-md rounded-2xl border border-cyan-400/20 bg-[#081022]/80 backdrop-blur-xl shadow-[0_24px_80px_-12px_rgba(37,99,235,0.32)] overflow-hidden">
        <div className="h-1 w-full bg-gradient-to-r from-blue-600 via-cyan-400 to-blue-500" />

        <div className="p-6 sm:p-8 space-y-6">
          {/* Branding Header */}
          <div className="flex items-center gap-3.5">
            <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-blue-600 to-cyan-500 flex items-center justify-center shrink-0 shadow-lg shadow-blue-600/35 ring-1 ring-cyan-300/30">
              <Shield className="w-6 h-6 text-white" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h1 className="text-xl font-bold tracking-tight text-white">NetSentinel SOC</h1>
                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-widest bg-cyan-500/15 text-cyan-300 border border-cyan-400/30">
                  NDR
                </span>
              </div>
              <p className="text-xs text-blue-300/90 font-medium leading-snug mt-0.5">
                {subtitle || "AI-Powered Cyber Threat Detection & Network Intelligence"}
              </p>
            </div>
          </div>

          {children}
        </div>
      </div>
    </div>
  );
}
