import React, { useEffect, useState } from "react";
import { AlertCircle, ArrowLeft, CheckCircle2, Info, Loader2, Mail } from "lucide-react";
import { api } from "../services/api";
import CyberAuthShell from "../components/CyberAuthShell";

export default function ForgotPasswordPage({ onBackToLogin, onOpenResetManual }) {
  const [email, setEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [successMsg, setSuccessMsg] = useState("");
  const [recoveryInfo, setRecoveryInfo] = useState({ smtp_configured: true, expiry_minutes: 15 });

  useEffect(() => {
    let active = true;
    api
      .get("/api/auth/recovery-status")
      .then((res) => {
        if (active && res) setRecoveryInfo(res);
      })
      .catch(() => {
        // ignore if unreachable during offline render
      });
    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const cleaned = email.trim();
    if (!cleaned || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(cleaned)) {
      setError("Please enter a valid registered email address.");
      return;
    }

    setError("");
    setSuccessMsg("");
    setSubmitting(true);
    try {
      const res = await api.post("/api/auth/forgot-password", { email: cleaned });
      setSuccessMsg(
        res.message ||
          "If an account matching that email is registered, password recovery instructions have been sent."
      );
    } catch (err) {
      setError(err.message || "Unable to process password recovery request.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <CyberAuthShell subtitle="Account Recovery & Credential Verification">
      <div className="space-y-1">
        <h2 className="text-base font-semibold text-white">Forgot Password</h2>
        <p className="text-xs text-slate-400 leading-relaxed">
          Enter your registered SOC email address to receive a single-use recovery link valid for{" "}
          {recoveryInfo.expiry_minutes || 15} minutes.
        </p>
      </div>

      {!recoveryInfo.smtp_configured && (
        <div className="p-3 rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-200 text-xs flex items-start gap-2.5">
          <Info className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" aria-hidden="true" />
          <div className="leading-relaxed">
            <strong>SMTP Not Configured:</strong> Email recovery requires configuring{" "}
            <code className="text-amber-300">SMTP_HOST</code> and SMTP environment variables on the backend server.
          </div>
        </div>
      )}

      {error && (
        <div
          role="alert"
          aria-live="polite"
          className="p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-300 text-xs flex items-start gap-2.5"
        >
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <span className="leading-relaxed">{error}</span>
        </div>
      )}

      {successMsg ? (
        <div className="space-y-4">
          <div
            role="status"
            className="p-4 rounded-xl bg-emerald-500/15 border border-emerald-500/35 text-emerald-200 text-xs flex items-start gap-2.5"
          >
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-1 leading-relaxed">
              <div className="font-semibold text-emerald-300">Recovery Request Processed</div>
              <p>{successMsg}</p>
            </div>
          </div>

          <button
            type="button"
            onClick={onBackToLogin}
            className="w-full h-11 inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" aria-hidden="true" />
            <span>Back to Login</span>
          </button>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div>
            <label
              htmlFor="recovery-email"
              className="block text-xs font-semibold tracking-wide text-slate-300 mb-2"
            >
              Registered Email Address
            </label>
            <div className="relative flex items-center">
              <Mail
                aria-hidden="true"
                className="w-4 h-4 text-cyan-400/80 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
              />
              <input
                id="recovery-email"
                name="email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                disabled={submitting}
                className="ns-input w-full h-11 pl-12 pr-4 rounded-lg text-sm"
                placeholder="operator@netsentinel.local"
                required
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            aria-busy={submitting}
            className="w-full h-11 inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 disabled:opacity-60 disabled:cursor-not-allowed text-white font-semibold text-sm shadow-lg shadow-blue-600/25 transition-all cursor-pointer"
          >
            {submitting ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                <span>Sending Reset Link...</span>
              </>
            ) : (
              <span>Send Reset Link</span>
            )}
          </button>
        </form>
      )}

      <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs">
        <button
          type="button"
          onClick={onBackToLogin}
          className="inline-flex items-center gap-1.5 text-slate-300 hover:text-cyan-300 font-medium cursor-pointer"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Back to Login</span>
        </button>

        {onOpenResetManual && (
          <button
            type="button"
            onClick={onOpenResetManual}
            className="text-cyan-400 hover:text-cyan-300 hover:underline cursor-pointer"
          >
            Have a reset token?
          </button>
        )}
      </div>
    </CyberAuthShell>
  );
}
