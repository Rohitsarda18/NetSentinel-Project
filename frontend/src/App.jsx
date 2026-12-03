import React, { useCallback, useEffect, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { ThemeProvider } from "./context/ThemeContext";
import { useSocket } from "./hooks/useSocket";
import { api } from "./services/api";
import SocLayout from "./layouts/SocLayout";
import LoginPage from "./pages/LoginPage";
import ForgotPasswordPage from "./pages/ForgotPasswordPage";
import ResetPasswordPage from "./pages/ResetPasswordPage";
import PasswordResetSuccessPage from "./pages/PasswordResetSuccessPage";
import DashboardPage from "./pages/DashboardPage";
import LiveMonitorPage from "./pages/LiveMonitorPage";
import NetworkIntelPage from "./pages/NetworkIntelPage";
import ThreatDetectionPage from "./pages/ThreatDetectionPage";
import AiAnalyticsPage from "./pages/AiAnalyticsPage";
import SecurityAssessmentPage from "./pages/SecurityAssessmentPage";
import ApiSecurityPage from "./pages/ApiSecurityPage";
import IncidentCenterPage from "./pages/IncidentCenterPage";
import ReportsPage from "./pages/ReportsPage";
import UserManagementPage from "./pages/UserManagementPage";
import SettingsPage from "./pages/SettingsPage";
import { LoadingState } from "./components/Badges";
import { canAccessPage } from "./utils/rbac";

function PermissionDeniedPanel({ onReturn }) {
  return (
    <div className="ns-card p-8 max-w-xl mx-auto text-center space-y-3">
      <ShieldAlert className="w-10 h-10 text-red-400 mx-auto" />
      <h2 className="text-base font-semibold">403 — Administrator Privileges Required</h2>
      <p className="text-xs text-slate-400">
        Your current role does not permit access to administrative configuration, user management, or API security controls.
      </p>
      <button
        onClick={onReturn}
        className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
      >
        Return to SOC Dashboard
      </button>
    </div>
  );
}

function AuthFlowScreens() {
  const getInitialScreen = () => {
    if (typeof window === "undefined") return { view: "login", token: "" };
    const params = new URLSearchParams(window.location.search);
    const token = params.get("token") || "";
    const path = window.location.pathname || "/";
    if (token || path.includes("reset-password")) {
      return { view: "reset", token };
    }
    if (path.includes("forgot-password")) {
      return { view: "forgot", token: "" };
    }
    return { view: "login", token: "" };
  };

  const initial = getInitialScreen();
  const [authView, setAuthView] = useState(initial.view);
  const [resetToken, setResetToken] = useState(initial.token);
  const [successMsg, setSuccessMsg] = useState("");

  const navigateAuth = (view) => {
    setAuthView(view);
    if (typeof window !== "undefined" && window.history?.replaceState) {
      const targetPath =
        view === "forgot"
          ? "/forgot-password"
          : view === "reset"
          ? "/reset-password"
          : "/";
      window.history.replaceState(null, "", targetPath);
    }
  };

  if (authView === "forgot") {
    return (
      <ForgotPasswordPage
        onBackToLogin={() => navigateAuth("login")}
        onOpenResetManual={() => {
          setResetToken("");
          navigateAuth("reset");
        }}
      />
    );
  }

  if (authView === "reset") {
    return (
      <ResetPasswordPage
        initialToken={resetToken}
        onBackToLogin={() => {
          setResetToken("");
          navigateAuth("login");
        }}
        onSuccess={(msg) => {
          setSuccessMsg(msg);
          setResetToken("");
          navigateAuth("success");
        }}
      />
    );
  }

  if (authView === "success") {
    return (
      <PasswordResetSuccessPage
        message={successMsg}
        onReturnToLogin={() => navigateAuth("login")}
      />
    );
  }

  return <LoginPage onForgotPassword={() => navigateAuth("forgot")} />;
}

function NetSentinelApp() {
  const { user, loading } = useAuth();
  const [activePage, setActivePage] = useState("dashboard");
  const [dataScope, setDataScope] = useState("all");
  const [monitoringStatus, setMonitoringStatus] = useState({ mode: "OFFLINE", is_running: false });
  const [liveEvents, setLiveEvents] = useState([]);
  const [notifications, setNotifications] = useState([]);
  const [toast, setToast] = useState(null);

  const notify = useCallback((type, message) => {
    setToast({ type, message });
    setTimeout(() => {
      setToast((prev) => (prev?.message === message ? null : prev));
    }, 5000);
  }, []);

  const refreshStatus = useCallback(async () => {
    if (!user) return;
    try {
      const st = await api.get("/api/network/status");
      setMonitoringStatus(st);
    } catch {
      // ignore transient poll errors
    }
  }, [user]);

  useEffect(() => {
    if (user) {
      refreshStatus();
      if (!canAccessPage(user, activePage)) {
        setActivePage("dashboard");
      }
    } else {
      setActivePage("dashboard");
    }
  }, [user, activePage, refreshStatus]);

  const { connected: wsConnected } = useSocket(Boolean(user), {
    onPacketBatch: (payload) => {
      if (payload?.events?.length) {
        setLiveEvents((prev) => [...payload.events.slice().reverse(), ...prev].slice(0, 60));
      }
    },
    onThreatAlert: (alert) => {
      setNotifications((prev) => [alert, ...prev].slice(0, 20));
    },
    onMonitoringStatus: (status) => {
      setMonitoringStatus(status);
    },
  });

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <LoadingState label="Initializing NetSentinel SOC..." />
      </div>
    );
  }

  if (!user) {
    return <AuthFlowScreens />;
  }

  const handleNavigate = (pageId) => {
    if (!canAccessPage(user, pageId)) {
      notify("error", "Permission denied: Administrator role required.");
      return;
    }
    setActivePage(pageId);
  };

  const renderPage = () => {
    if (!canAccessPage(user, activePage)) {
      return <PermissionDeniedPanel onReturn={() => setActivePage("dashboard")} />;
    }

    switch (activePage) {
      case "dashboard":
        return (
          <DashboardPage
            dataScope={dataScope}
            liveEvents={liveEvents}
            monitoringStatus={monitoringStatus}
            onStatusChanged={refreshStatus}
            onNotify={notify}
          />
        );
      case "monitor":
        return (
          <LiveMonitorPage
            dataScope={dataScope}
            liveEvents={liveEvents}
            monitoringStatus={monitoringStatus}
            onStatusChanged={refreshStatus}
            onNotify={notify}
          />
        );
      case "intelligence":
        return <NetworkIntelPage onNotify={notify} />;
      case "threats":
        return <ThreatDetectionPage dataScope={dataScope} onNotify={notify} />;
      case "ai":
        return <AiAnalyticsPage dataScope={dataScope} onNotify={notify} />;
      case "assessment":
        return <SecurityAssessmentPage onNotify={notify} />;
      case "apisecurity":
        return <ApiSecurityPage onNotify={notify} />;
      case "users":
        return <UserManagementPage onNotify={notify} />;
      case "incidents":
        return <IncidentCenterPage dataScope={dataScope} onNotify={notify} />;
      case "reports":
        return <ReportsPage onNotify={notify} />;
      case "settings":
        return <SettingsPage onNotify={notify} />;
      default:
        return null;
    }
  };

  return (
    <SocLayout
      activePage={activePage}
      onNavigate={handleNavigate}
      monitoringStatus={monitoringStatus}
      dataScope={dataScope}
      onDataScopeChange={setDataScope}
      wsConnected={wsConnected}
      notifications={notifications}
      onClearNotifications={() => setNotifications([])}
      toast={toast}
      onDismissToast={() => setToast(null)}
    >
      {renderPage()}
    </SocLayout>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <NetSentinelApp />
      </AuthProvider>
    </ThemeProvider>
  );
}
