import React, { useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bell,
  Brain,
  ChevronLeft,
  ChevronRight,
  FileText,
  Globe,
  LayoutDashboard,
  Lock,
  LogOut,
  Moon,
  Radio,
  Settings,
  Shield,
  ShieldCheck,
  Siren,
  Sun,
  Users,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";
import { ModeStatusBadge, SeverityBadge } from "../components/Badges";
import { getRoleDisplayName, isAdmin } from "../utils/rbac";

export const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard, adminOnly: false },
  { id: "monitor", label: "Live Network Monitor", icon: Radio, adminOnly: false },
  { id: "intelligence", label: "Network Intelligence", icon: Globe, adminOnly: false },
  { id: "threats", label: "Threat Detection", icon: AlertTriangle, adminOnly: false },
  { id: "ai", label: "AI Analytics", icon: Brain, adminOnly: false },
  { id: "assessment", label: "Security Assessment", icon: ShieldCheck, adminOnly: false },
  { id: "incidents", label: "Incident Center", icon: Siren, adminOnly: false },
  { id: "reports", label: "Reports", icon: FileText, adminOnly: false },
  { id: "apisecurity", label: "API Security", icon: Lock, adminOnly: true },
  { id: "users", label: "User Management", icon: Users, adminOnly: true },
  { id: "settings", label: "Settings", icon: Settings, adminOnly: true },
];

export default function SocLayout({
  activePage,
  onNavigate,
  monitoringStatus,
  dataScope,
  onDataScopeChange,
  wsConnected,
  notifications,
  onClearNotifications,
  toast,
  onDismissToast,
  children,
}) {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [collapsed, setCollapsed] = useState(false);
  const [showNotifs, setShowNotifs] = useState(false);

  const userIsAdmin = isAdmin(user);
  const visibleNavItems = NAV_ITEMS.filter((item) => !item.adminOnly || userIsAdmin);
  const operationalItems = visibleNavItems.filter((item) => !item.adminOnly);
  const adminItems = visibleNavItems.filter((item) => item.adminOnly);

  const renderNavButton = (item) => {
    const Icon = item.icon;
    const isActive = activePage === item.id;
    return (
      <button
        key={item.id}
        onClick={() => onNavigate(item.id)}
        title={collapsed ? item.label : undefined}
        className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
          isActive
            ? "bg-blue-600/20 text-blue-400 border border-blue-500/40"
            : "text-slate-400 hover:text-[var(--ns-text-primary)] hover:bg-slate-800/40 border border-transparent"
        }`}
      >
        <Icon className="w-4 h-4 shrink-0" />
        {!collapsed && <span className="truncate">{item.label}</span>}
      </button>
    );
  };

  return (
    <div className="min-h-screen flex">
      {/* Collapsible Enterprise Sidebar */}
      <aside
        className={`ns-surface border-r flex flex-col justify-between transition-all duration-200 shrink-0 ${
          collapsed ? "w-16" : "w-64"
        }`}
      >
        <div>
          <div className="h-16 px-4 flex items-center justify-between border-b border-[var(--ns-border)]">
            <div className="flex items-center gap-2.5 overflow-hidden">
              <div className="w-8 h-8 rounded-lg bg-blue-600 flex items-center justify-center shrink-0 shadow-lg shadow-blue-600/30">
                <Shield className="w-5 h-5 text-white" />
              </div>
              {!collapsed && (
                <div className="leading-tight">
                  <div className="font-bold text-sm tracking-wide">NetSentinel</div>
                  <div className="text-[10px] text-blue-400 font-semibold uppercase tracking-widest">
                    {userIsAdmin ? "Admin SOC Console" : "Analyst Workspace"}
                  </div>
                </div>
              )}
            </div>
            <button
              onClick={() => setCollapsed((c) => !c)}
              className="p-1 rounded hover:bg-slate-800/60 text-slate-400"
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
            </button>
          </div>

          <nav className="p-2 space-y-1">
            {!collapsed && (
              <div className="px-3 pt-1 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                SOC Operations
              </div>
            )}
            {operationalItems.map(renderNavButton)}

            {adminItems.length > 0 && (
              <>
                {!collapsed && (
                  <div className="px-3 pt-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-purple-400">
                    Administration
                  </div>
                )}
                {adminItems.map(renderNavButton)}
              </>
            )}
          </nav>
        </div>

        <div className="p-3 border-t border-[var(--ns-border)]">
          {!collapsed && (
            <div className="mb-3 px-2 py-2 rounded-lg ns-elevated text-xs">
              <div className="flex items-center justify-between text-slate-400">
                <span>Stream Link</span>
                {wsConnected ? (
                  <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                    <Wifi className="w-3 h-3" /> Real-time
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-slate-400">
                    <WifiOff className="w-3 h-3" /> Polling
                  </span>
                )}
              </div>
              <div className="mt-1 text-[11px] text-slate-400 truncate">
                Interface: <span className="text-slate-200">{monitoringStatus?.interface_name || "None"}</span>
              </div>
            </div>
          )}

          <button
            onClick={logout}
            className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium text-red-400 hover:bg-red-500/10 transition-colors"
            title="Sign out"
          >
            <LogOut className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Sign Out</span>}
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-16 ns-surface border-b px-5 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <Activity className="w-4 h-4 text-blue-400 shrink-0" />
            <h1 className="font-semibold text-base truncate">
              {visibleNavItems.find((n) => n.id === activePage)?.label || "Dashboard"}
            </h1>
            <ModeStatusBadge
              mode={monitoringStatus?.mode || "OFFLINE"}
              isRunning={Boolean(monitoringStatus?.is_running)}
            />
          </div>

          <div className="flex items-center gap-3">
            {/* Explicit Scope Filter */}
            <div className="hidden md:flex items-center gap-1.5 text-xs">
              <span className="text-slate-400">View Scope:</span>
              <select
                value={dataScope}
                onChange={(e) => onDataScopeChange(e.target.value)}
                className="ns-input py-1 px-2 text-xs"
                aria-label="Data Scope"
              >
                <option value="all">All Telemetry (Labeled)</option>
                <option value="live">LIVE Only</option>
                <option value="demo">DEMO (Synthetic) Only</option>
              </select>
            </div>

            {/* Theme Toggle */}
            <button
              onClick={toggleTheme}
              className="p-2 rounded-lg ns-elevated hover:border-blue-500/50 text-slate-300"
              title="Toggle dark/light theme"
              aria-label="Toggle theme"
            >
              {theme === "dark" ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-blue-600" />}
            </button>

            {/* Notification Bell */}
            <div className="relative">
              <button
                onClick={() => setShowNotifs((s) => !s)}
                className="p-2 rounded-lg ns-elevated hover:border-blue-500/50 relative"
                aria-label="Notifications"
              >
                <Bell className="w-4 h-4 text-slate-300" />
                {notifications.length > 0 && (
                  <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-red-500 text-white text-[10px] font-bold flex items-center justify-center">
                    {notifications.length > 9 ? "9+" : notifications.length}
                  </span>
                )}
              </button>

              {showNotifs && (
                <div className="absolute right-0 mt-2 w-80 ns-card shadow-2xl z-30 overflow-hidden">
                  <div className="px-3.5 py-2.5 border-b border-[var(--ns-border)] flex items-center justify-between">
                    <span className="text-xs font-semibold uppercase tracking-wider">Security Notifications</span>
                    <button
                      onClick={() => {
                        onClearNotifications();
                        setShowNotifs(false);
                      }}
                      className="text-xs text-blue-400 hover:underline"
                    >
                      Clear
                    </button>
                  </div>
                  <div className="max-h-72 overflow-y-auto divide-y divide-[var(--ns-border)]">
                    {notifications.length === 0 ? (
                      <div className="p-4 text-xs text-slate-400 text-center">No new security alerts.</div>
                    ) : (
                      notifications.map((n, i) => (
                        <div key={n.alert_uid || i} className="p-3 text-xs space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <SeverityBadge severity={n.severity} />
                            <span className="text-[10px] text-slate-400">{n.src_ip}</span>
                          </div>
                          <p className="font-medium truncate">{n.title}</p>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* User Profile */}
            <div className="flex items-center gap-2 pl-2 border-l border-[var(--ns-border)]">
              <div
                className={`w-8 h-8 rounded-full flex items-center justify-center text-xs font-bold uppercase border ${
                  userIsAdmin
                    ? "bg-purple-600/20 border-purple-500/40 text-purple-300"
                    : "bg-cyan-600/20 border-cyan-500/40 text-cyan-300"
                }`}
              >
                {user?.username?.slice(0, 2) || "SO"}
              </div>
              <div className="hidden sm:block leading-tight">
                <div className="text-xs font-semibold">{user?.full_name || user?.username}</div>
                <div
                  className={`text-[10px] uppercase tracking-wider font-semibold ${
                    userIsAdmin ? "text-purple-400" : "text-cyan-400"
                  }`}
                >
                  {getRoleDisplayName(user?.role)}
                </div>
              </div>
            </div>
          </div>
        </header>

        {/* Global Toast */}
        {toast && (
          <div className="mx-5 mt-3">
            <div
              className={`px-4 py-2.5 rounded-lg border text-sm flex items-center justify-between ${
                toast.type === "error"
                  ? "bg-red-500/15 border-red-500/40 text-red-300"
                  : "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
              }`}
            >
              <span>{toast.message}</span>
              <button onClick={onDismissToast} className="p-0.5 hover:opacity-80">
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}

        {/* Active Page */}
        <main className="flex-1 p-5 overflow-x-hidden">{children}</main>
      </div>
    </div>
  );
}
