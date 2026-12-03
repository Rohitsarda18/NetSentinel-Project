import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import { ModeStatusBadge, SeverityBadge, SyntheticTag } from "./components/Badges";

describe("NetSentinel Frontend Components, Auth Flow & RBAC", () => {
  it("renders SeverityBadge, ModeStatusBadge, and SyntheticTag accurately", () => {
    render(
      <div>
        <SeverityBadge severity="Critical" />
        <ModeStatusBadge mode="DEMO" isRunning={true} />
        <ModeStatusBadge mode="LIVE" isRunning={true} />
        <SyntheticTag isSynthetic={true} />
      </div>
    );
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("DEMO MODE (SYNTHETIC)")).toBeInTheDocument();
    expect(screen.getByText("LIVE CAPTURE")).toBeInTheDocument();
    expect(screen.getByText("SYNTHETIC")).toBeInTheDocument();
  });

  it("renders futuristic LoginPage with non-overlapping icons, remember me, and no public passwords", () => {
    localStorage.clear();
    window.history.replaceState(null, "", "/");
    global.fetch = vi.fn(() => Promise.resolve({ ok: false, status: 401 }));
    render(<App />);

    expect(screen.getByText(/NetSentinel SOC/i)).toBeInTheDocument();
    const userInput = screen.getByLabelText("Username or Email");
    const passInput = screen.getByLabelText("Password");
    const userIcon = screen.getByTestId("username-icon");
    const passIcon = screen.getByTestId("password-icon");

    expect(userInput).toHaveClass("pl-12");
    expect(passInput).toHaveClass("pl-12", "pr-12");
    expect(userIcon).toHaveClass("pointer-events-none", "left-4");
    expect(passIcon).toHaveClass("pointer-events-none", "left-4");
    expect(screen.getByLabelText(/Remember session/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Forgot Password\?/i })).toBeInTheDocument();

    // Show / Hide password toggle works
    expect(passInput).toHaveAttribute("type", "password");
    fireEvent.click(screen.getByRole("button", { name: "Show password" }));
    expect(passInput).toHaveAttribute("type", "text");
    fireEvent.click(screen.getByRole("button", { name: "Hide password" }));
    expect(passInput).toHaveAttribute("type", "password");

    // Public default passwords must NOT appear on login screen
    expect(screen.queryByText(/NetSentinel@2026!/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Analyst@2026!/i)).not.toBeInTheDocument();
  });

  it("navigates Login -> Forgot Password -> Reset Password -> Password Reset Success", async () => {
    localStorage.clear();
    window.history.replaceState(null, "", "/");
    global.fetch = vi.fn((url) => {
      if (url.includes("/api/auth/recovery-status")) {
        return Promise.resolve({
          ok: true,
          headers: { get: () => "application/json" },
          json: () => Promise.resolve({ smtp_configured: true, expiry_minutes: 15 }),
        });
      }
      if (url.includes("/api/auth/forgot-password")) {
        return Promise.resolve({
          ok: true,
          headers: { get: () => "application/json" },
          json: () =>
            Promise.resolve({
              message: "If an account matching that email is registered, password recovery instructions have been sent.",
            }),
        });
      }
      if (url.includes("/api/auth/reset-password")) {
        return Promise.resolve({
          ok: true,
          headers: { get: () => "application/json" },
          json: () => Promise.resolve({ message: "Your password has been updated." }),
        });
      }
      return Promise.resolve({ ok: false, status: 401 });
    });

    render(<App />);

    // 1. Go to Forgot Password screen
    fireEvent.click(screen.getByRole("button", { name: /Forgot Password\?/i }));
    await waitFor(() => expect(screen.getByText("Forgot Password")).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText("Registered Email Address"), {
      target: { value: "analyst@netsentinel.local" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Send Reset Link/i }));

    await waitFor(() => expect(screen.getByText(/Recovery Request Processed/i)).toBeInTheDocument());

    // 2. Open Reset Password screen via direct token URL
    window.history.replaceState(null, "", "/reset-password?token=test-reset-token-123");
    render(<App />);
    await waitFor(() => expect(screen.getByText("Set New SOC Password")).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText("New Password"), { target: { value: "StrongSocPass@2026!" } });
    fireEvent.change(screen.getByLabelText("Confirm New Password"), { target: { value: "StrongSocPass@2026!" } });
    expect(screen.getByText("Enterprise Strong")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Submit New Password/i }));
    await waitFor(() => expect(screen.getByText("Password Reset Successful")).toBeInTheDocument());
  });

  it("handles Admin and Analyst login submissions and displays clear errors", async () => {
    localStorage.clear();
    window.history.replaceState(null, "", "/");
    global.fetch = vi.fn((url, opts) => {
      if (url.includes("/api/auth/login")) {
        const body = JSON.parse(opts.body);
        if (body.username === "analyst" && body.password === "goodpass") {
          return Promise.resolve({
            ok: true,
            headers: { get: () => "application/json" },
            json: () =>
              Promise.resolve({
                access_token: "analyst-jwt",
                user: { id: 2, username: "analyst", full_name: "Tier-2 SOC Analyst", role: "analyst" },
              }),
          });
        }
        return Promise.resolve({
          ok: false,
          status: 401,
          headers: { get: () => "application/json" },
          json: () => Promise.resolve({ error: "Invalid username/email or password." }),
        });
      }
      return Promise.resolve({
        ok: true,
        headers: { get: () => "application/json" },
        json: () => Promise.resolve({ kpis: {}, split_counts: {}, protocol_distribution: {}, mode: "OFFLINE", is_running: false }),
      });
    });

    render(<App />);

    fireEvent.change(screen.getByLabelText("Username or Email"), { target: { value: "analyst" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrongpass" } });
    fireEvent.click(screen.getByRole("button", { name: /Sign In to SOC Console/i }));

    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Invalid username/email or password."));

    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "goodpass" } });
    fireEvent.click(screen.getByRole("button", { name: /Sign In to SOC Console/i }));

    await waitFor(() => expect(screen.getByText(/Analyst Workspace/i)).toBeInTheDocument());
  });

  it("hides Admin sidebar items and capture controls for Tier-2 SOC Analyst", async () => {
    localStorage.setItem("ns_token", "analyst-test-token");
    global.fetch = vi.fn((url) => {
      if (url.includes("/api/auth/me")) {
        return Promise.resolve({
          ok: true,
          headers: { get: () => "application/json" },
          json: () =>
            Promise.resolve({
              user: { id: 2, username: "analyst", full_name: "Tier-2 SOC Analyst", role: "analyst" },
            }),
        });
      }
      return Promise.resolve({
        ok: true,
        headers: { get: () => "application/json" },
        json: () => Promise.resolve({ kpis: {}, split_counts: {}, protocol_distribution: {}, mode: "OFFLINE", is_running: false }),
      });
    });

    render(<App />);
    await waitFor(() => expect(screen.getByText(/Analyst Workspace/i)).toBeInTheDocument());
    expect(screen.queryByText("Settings")).not.toBeInTheDocument();
    expect(screen.queryByText("User Management")).not.toBeInTheDocument();
    expect(screen.queryByText("API Security")).not.toBeInTheDocument();
    expect(screen.queryByText("Start Demo Stream")).not.toBeInTheDocument();
    expect(screen.getByText(/Analyst View — Capture Controlled by Admin/i)).toBeInTheDocument();
  });

  it("displays Admin sidebar items and capture controls for Administrator", async () => {
    localStorage.setItem("ns_token", "admin-test-token");
    global.fetch = vi.fn((url) => {
      if (url.includes("/api/auth/me")) {
        return Promise.resolve({
          ok: true,
          headers: { get: () => "application/json" },
          json: () =>
            Promise.resolve({
              user: { id: 1, username: "admin", full_name: "SOC Administrator", role: "admin" },
            }),
        });
      }
      return Promise.resolve({
        ok: true,
        headers: { get: () => "application/json" },
        json: () => Promise.resolve({ kpis: {}, split_counts: {}, protocol_distribution: {}, mode: "OFFLINE", is_running: false }),
      });
    });

    render(<App />);
    await waitFor(() => expect(screen.getByText(/Admin SOC Console/i)).toBeInTheDocument());
    expect(screen.getByText("Settings")).toBeInTheDocument();
    expect(screen.getByText("User Management")).toBeInTheDocument();
    expect(screen.getByText("API Security")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText("Start Demo Stream")).toBeInTheDocument());
  });
});
