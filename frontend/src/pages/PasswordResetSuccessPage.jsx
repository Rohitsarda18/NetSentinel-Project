import React, { useEffect, useState } from "react";
import { CheckCircle2, LogIn } from "lucide-react";
import CyberAuthShell from "../components/CyberAuthShell";

export default function PasswordResetSuccessPage({ message, onReturnToLogin }) {
  const [countdown, setCountdown] = useState(5);

  useEffect(() => {
    if (countdown <= 0) {
      onReturnToLogin();
      return undefined;
    }
    const timer = setTimeout(() => setCountdown((c) => c - 1), 1000);
    return () => clearTimeout(timer);
  }, [countdown, onReturnToLogin]);

  return (
    <CyberAuthShell subtitle="Credential Rotation Confirmed">
      <div className="text-center space-y-4 py-2">
        <div className="w-14 h-14 rounded-2xl bg-emerald-500/15 border border-emerald-400/40 flex items-center justify-center mx-auto shadow-lg shadow-emerald-500/15">
          <CheckCircle2 className="w-8 h-8 text-emerald-400" aria-hidden="true" />
        </div>

        <div className="space-y-1.5">
          <h2 className="text-lg font-bold text-white">Password Reset Successful</h2>
          <p className="text-xs text-slate-300 leading-relaxed">
            {message ||
              "Your SOC password has been updated and all prior sessions have been invalidated."}
          </p>
        </div>

        <p className="text-[11px] text-cyan-300">
          Redirecting to Sign In in <strong>{countdown}s</strong>...
        </p>

        <button
          type="button"
          onClick={onReturnToLogin}
          className="w-full h-11 inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white font-semibold text-sm shadow-lg shadow-blue-600/25 cursor-pointer"
        >
          <LogIn className="w-4 h-4" aria-hidden="true" />
          <span>Return to Sign In</span>
        </button>
      </div>
    </CyberAuthShell>
  );
}
