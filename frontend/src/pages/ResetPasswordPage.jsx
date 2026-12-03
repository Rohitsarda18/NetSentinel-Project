import React, { useMemo, useState } from "react";
import { AlertCircle, ArrowLeft, Check, Eye, EyeOff, KeyRound, Loader2, Lock } from "lucide-react";
import { api } from "../services/api";
import CyberAuthShell from "../components/CyberAuthShell";

function evaluatePasswordStrength(pw) {
  const checks = {
    length: pw.length >= 8,
    upper: /[A-Z]/.test(pw),
    lower: /[a-z]/.test(pw),
    digit: /\d/.test(pw),
    special: /[^A-Za-z0-9]/.test(pw),
  };
  const passed = Object.values(checks).filter(Boolean).length;
  let label = "Too Weak";
  let color = "bg-red-500";
  if (passed >= 5 && pw.length >= 12) {
    label = "Enterprise Strong";
    color = "bg-emerald-500";
  } else if (passed === 5) {
    label = "Strong";
    color = "bg-cyan-400";
  } else if (passed >= 3) {
    label = "Fair";
    color = "bg-amber-400";
  }
  return { checks, passed, label, color };
}

export default function ResetPasswordPage({ initialToken = "", onSuccess, onBackToLogin }) {
  const [token, setToken] = useState(initialToken);
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showNew, setShowNew] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const strength = useMemo(() => evaluatePasswordStrength(newPassword), [newPassword]);
  const passwordsMatch = Boolean(newPassword && confirmPassword && newPassword === confirmPassword);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!token.trim()) {
      setError("A valid password reset token is required.");
      return;
    }
    if (strength.passed < 5) {
      setError("Password must meet all complexity requirements below.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("New password and confirmation do not match.");
      return;
    }

    setError("");
    setSubmitting(true);
    try {
      const res = await api.post("/api/auth/reset-password", {
        token: token.trim(),
        new_password: newPassword,
        confirm_password: confirmPassword,
      });
      onSuccess(res.message);
    } catch (err) {
      setError(err.message || "Failed to reset password.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <CyberAuthShell subtitle="Zero-Trust Password Recovery">
      <div className="space-y-1">
        <h2 className="text-base font-semibold text-white">Set New SOC Password</h2>
        <p className="text-xs text-slate-400">
          Choose a strong, unique password. All active sessions will be invalidated upon reset.
        </p>
      </div>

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

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        {!initialToken && (
          <div>
            <label
              htmlFor="reset-token"
              className="block text-xs font-semibold tracking-wide text-slate-300 mb-2"
            >
              Recovery Token
            </label>
            <div className="relative flex items-center">
              <KeyRound
                aria-hidden="true"
                className="w-4 h-4 text-cyan-400/80 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
              />
              <input
                id="reset-token"
                name="token"
                type="text"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                disabled={submitting}
                className="ns-input w-full h-11 pl-12 pr-4 rounded-lg text-sm font-mono"
                placeholder="Paste single-use recovery token"
                required
              />
            </div>
          </div>
        )}

        <div>
          <label
            htmlFor="reset-new-password"
            className="block text-xs font-semibold tracking-wide text-slate-300 mb-2"
          >
            New Password
          </label>
          <div className="relative flex items-center">
            <Lock
              aria-hidden="true"
              className="w-4 h-4 text-cyan-400/80 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
            />
            <input
              id="reset-new-password"
              name="new_password"
              type={showNew ? "text" : "password"}
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              disabled={submitting}
              className="ns-input w-full h-11 pl-12 pr-12 rounded-lg text-sm"
              placeholder="Create strong password"
              required
            />
            <button
              type="button"
              onClick={() => setShowNew((s) => !s)}
              aria-label={showNew ? "Hide new password" : "Show new password"}
              className="absolute right-3 top-1/2 -translate-y-1/2 p-1.5 rounded-md text-slate-400 hover:text-cyan-300 cursor-pointer"
            >
              {showNew ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {/* Password Strength Meter */}
        <div className="space-y-2">
          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-400">Password Strength</span>
            <span className="font-semibold text-cyan-300">{newPassword ? strength.label : "Pending"}</span>
          </div>
          <div className="grid grid-cols-5 gap-1.5 h-1.5">
            {[1, 2, 3, 4, 5].map((step) => (
              <div
                key={step}
                className={`rounded-full transition-colors ${
                  strength.passed >= step ? strength.color : "bg-slate-800"
                }`}
              />
            ))}
          </div>
          <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-[11px] pt-1">
            {[
              [strength.checks.length, "8+ characters"],
              [strength.checks.upper, "Uppercase (A-Z)"],
              [strength.checks.lower, "Lowercase (a-z)"],
              [strength.checks.digit, "Number (0-9)"],
              [strength.checks.special, "Special symbol"],
              [passwordsMatch, "Passwords match"],
            ].map(([met, label]) => (
              <div
                key={label}
                className={`flex items-center gap-1.5 ${met ? "text-emerald-400" : "text-slate-500"}`}
              >
                <Check className="w-3 h-3 shrink-0" aria-hidden="true" />
                <span>{label}</span>
              </div>
            ))}
          </div>
        </div>

        <div>
          <label
            htmlFor="reset-confirm-password"
            className="block text-xs font-semibold tracking-wide text-slate-300 mb-2"
          >
            Confirm New Password
          </label>
          <div className="relative flex items-center">
            <Lock
              aria-hidden="true"
              className="w-4 h-4 text-cyan-400/80 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
            />
            <input
              id="reset-confirm-password"
              name="confirm_password"
              type={showConfirm ? "text" : "password"}
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              disabled={submitting}
              className="ns-input w-full h-11 pl-12 pr-12 rounded-lg text-sm"
              placeholder="Re-enter new password"
              required
            />
            <button
              type="button"
              onClick={() => setShowConfirm((s) => !s)}
              aria-label={showConfirm ? "Hide confirm password" : "Show confirm password"}
              className="absolute right-3 top-1/2 -translate-y-1/2 p-1.5 rounded-md text-slate-400 hover:text-cyan-300 cursor-pointer"
            >
              {showConfirm ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        </div>

        <button
          type="submit"
          disabled={submitting}
          aria-busy={submitting}
          className="w-full h-11 inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 disabled:opacity-60 text-white font-semibold text-sm shadow-lg shadow-blue-600/25 transition-all cursor-pointer"
        >
          {submitting ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              <span>Updating Password...</span>
            </>
          ) : (
            <span>Submit New Password</span>
          )}
        </button>
      </form>

      <div className="pt-2 border-t border-slate-800/80 text-xs">
        <button
          type="button"
          onClick={onBackToLogin}
          className="inline-flex items-center gap-1.5 text-slate-300 hover:text-cyan-300 font-medium cursor-pointer"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Back to Login</span>
        </button>
      </div>
    </CyberAuthShell>
  );
}
