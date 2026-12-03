import React, { useState } from "react";
import { AlertCircle, Eye, EyeOff, Loader2, Lock, ShieldCheck, User } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import CyberAuthShell from "../components/CyberAuthShell";

export default function LoginPage({ onForgotPassword }) {
  const { login } = useAuth();
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const trimmedIdentifier = identifier.trim();
    if (!trimmedIdentifier || !password) {
      setError("Please enter both your username/email and password.");
      return;
    }

    setError("");
    setSubmitting(true);
    try {
      await login(trimmedIdentifier, password, rememberMe);
    } catch (err) {
      setError(err.message || "Authentication failed. Verify your SOC credentials.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <CyberAuthShell subtitle="AI-Powered Cyber Threat Detection & Network Intelligence">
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
        <div>
          <label
            htmlFor="login-username"
            className="block text-xs font-semibold tracking-wide text-slate-300 mb-2"
          >
            Username or Email
          </label>
          <div className="relative flex items-center">
            <User
              aria-hidden="true"
              data-testid="username-icon"
              className="w-4 h-4 text-cyan-400/80 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
            />
            <input
              id="login-username"
              name="username"
              type="text"
              autoComplete="username"
              value={identifier}
              onChange={(e) => setIdentifier(e.target.value)}
              disabled={submitting}
              className="ns-input w-full h-11 pl-12 pr-4 rounded-lg text-sm"
              placeholder="Enter username or registered email"
              required
            />
          </div>
        </div>

        <div>
          <label
            htmlFor="login-password"
            className="block text-xs font-semibold tracking-wide text-slate-300 mb-2"
          >
            Password
          </label>
          <div className="relative flex items-center">
            <Lock
              aria-hidden="true"
              data-testid="password-icon"
              className="w-4 h-4 text-cyan-400/80 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
            />
            <input
              id="login-password"
              name="password"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={submitting}
              className="ns-input w-full h-11 pl-12 pr-12 rounded-lg text-sm"
              placeholder="Enter SOC password"
              required
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              disabled={submitting}
              aria-label={showPassword ? "Hide password" : "Show password"}
              aria-pressed={showPassword}
              className="absolute right-3 top-1/2 -translate-y-1/2 p-1.5 rounded-md text-slate-400 hover:text-cyan-300 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 cursor-pointer"
            >
              {showPassword ? (
                <EyeOff className="w-4 h-4" aria-hidden="true" />
              ) : (
                <Eye className="w-4 h-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 pt-0.5 text-xs">
          <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={rememberMe}
              onChange={(e) => setRememberMe(e.target.checked)}
              disabled={submitting}
              className="w-4 h-4 rounded border-slate-600 bg-[#0b1324] text-blue-500 focus:ring-cyan-400"
            />
            <span>Remember session (7 days)</span>
          </label>

          <button
            type="button"
            onClick={onForgotPassword}
            className="text-cyan-400 hover:text-cyan-300 font-medium hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded cursor-pointer"
          >
            Forgot Password?
          </button>
        </div>

        <button
          type="submit"
          disabled={submitting}
          aria-busy={submitting}
          className="w-full h-11 mt-1 inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-[#081022] disabled:opacity-60 disabled:cursor-not-allowed text-white font-semibold text-sm shadow-lg shadow-blue-600/25 transition-all cursor-pointer"
        >
          {submitting ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              <span>Authenticating...</span>
            </>
          ) : (
            <span>Sign In to SOC Console</span>
          )}
        </button>
      </form>

      <div className="p-3.5 rounded-xl bg-[#0c1730]/80 border border-blue-500/20 text-xs text-slate-400 flex items-start gap-2.5">
        <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="space-y-1 leading-relaxed">
          <div className="font-semibold text-slate-200">Authorized SOC Personnel Only</div>
          <p>
            Sessions are secured with JWT + HttpOnly cookies, RBAC, progressive lockout, and full audit logging.
          </p>
        </div>
      </div>
    </CyberAuthShell>
  );
}
