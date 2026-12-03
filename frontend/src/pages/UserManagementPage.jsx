import React, { useCallback, useEffect, useState } from "react";
import { ShieldAlert, Trash2, UserCheck, UserPlus, Users, UserX } from "lucide-react";
import { api } from "../services/api";
import { useAuth } from "../context/AuthContext";
import { isAdmin } from "../utils/rbac";
import { LoadingState } from "../components/Badges";

export default function UserManagementPage({ onNotify }) {
  const { user: currentUser } = useAuth();
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({
    username: "",
    email: "",
    full_name: "",
    role: "analyst",
    password: "",
  });

  const loadUsers = useCallback(async () => {
    try {
      const data = await api.get("/api/users");
      setUsers(data.users || []);
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    if (isAdmin(currentUser)) {
      loadUsers();
    } else {
      setLoading(false);
    }
  }, [currentUser, loadUsers]);

  if (!isAdmin(currentUser)) {
    return (
      <div className="ns-card p-8 max-w-xl mx-auto text-center space-y-3">
        <ShieldAlert className="w-10 h-10 text-red-400 mx-auto" />
        <h2 className="text-base font-semibold">403 — Permission Denied</h2>
        <p className="text-xs text-slate-400">
          User and role management is restricted strictly to SOC Administrators.
        </p>
      </div>
    );
  }

  const handleCreate = async (e) => {
    e.preventDefault();
    setCreating(true);
    try {
      await api.post("/api/users", form);
      onNotify("success", `Created user '${form.username}' (${form.role}).`);
      setForm({ username: "", email: "", full_name: "", role: "analyst", password: "" });
      await loadUsers();
    } catch (err) {
      onNotify("error", err.message);
    } finally {
      setCreating(false);
    }
  };

  const handleRoleChange = async (target, newRole) => {
    try {
      await api.patch(`/api/users/${target.id}`, { role: newRole });
      onNotify("success", `Updated '${target.username}' role to ${newRole}.`);
      await loadUsers();
    } catch (err) {
      onNotify("error", err.message);
    }
  };

  const handleToggleActive = async (target) => {
    try {
      await api.patch(`/api/users/${target.id}`, { is_active: !target.is_active });
      onNotify("success", `${target.username} ${!target.is_active ? "activated" : "deactivated"}.`);
      await loadUsers();
    } catch (err) {
      onNotify("error", err.message);
    }
  };

  const handleDelete = async (target) => {
    try {
      await api.request(`/api/users/${target.id}`, { method: "DELETE" });
      onNotify("success", `Deleted user '${target.username}'.`);
      await loadUsers();
    } catch (err) {
      onNotify("error", err.message);
    }
  };

  if (loading) return <LoadingState label="Loading User & Role Directory..." />;

  return (
    <div className="space-y-5 max-w-5xl">
      {/* Create User Form */}
      <div className="ns-card p-5 space-y-4">
        <div className="flex items-center gap-2">
          <UserPlus className="w-5 h-5 text-blue-400" />
          <div>
            <h2 className="text-base font-semibold">User & Role Provisioning</h2>
            <p className="text-xs text-slate-400">
              Create SOC accounts and assign least-privilege roles (Admin, Tier-2 Analyst, or Viewer).
            </p>
          </div>
        </div>

        <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-5 gap-3 text-xs">
          <input
            type="text"
            placeholder="Username"
            value={form.username}
            onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
            className="ns-input"
            required
          />
          <input
            type="email"
            placeholder="Email"
            value={form.email}
            onChange={(e) => setForm((f) => ({ ...f, email: e.target.value }))}
            className="ns-input"
            required
          />
          <input
            type="text"
            placeholder="Full Name"
            value={form.full_name}
            onChange={(e) => setForm((f) => ({ ...f, full_name: e.target.value }))}
            className="ns-input"
          />
          <select
            value={form.role}
            onChange={(e) => setForm((f) => ({ ...f, role: e.target.value }))}
            className="ns-input"
          >
            <option value="analyst">Tier-2 SOC Analyst</option>
            <option value="admin">Administrator</option>
            <option value="viewer">SOC Viewer</option>
          </select>
          <input
            type="password"
            placeholder="Password (min 8 chars)"
            value={form.password}
            onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
            className="ns-input"
            minLength={8}
            required
          />
          <div className="md:col-span-5 flex justify-end">
            <button
              type="submit"
              disabled={creating}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
            >
              <UserPlus className="w-3.5 h-3.5" /> {creating ? "Creating..." : "Create SOC User"}
            </button>
          </div>
        </form>
      </div>

      {/* Users Table */}
      <div className="ns-card p-4">
        <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
          <Users className="w-4 h-4 text-blue-400" /> Registered SOC Accounts ({users.length})
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="ns-elevated text-slate-400 uppercase">
              <tr>
                <th className="py-2.5 px-3">Username</th>
                <th className="py-2.5 px-3">Full Name</th>
                <th className="py-2.5 px-3">Email</th>
                <th className="py-2.5 px-3">Role</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Last Login</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--ns-border)]">
              {users.map((u) => {
                const isSelf = u.id === currentUser?.id;
                return (
                  <tr key={u.id}>
                    <td className="py-2.5 px-3 font-mono font-semibold text-blue-400">
                      {u.username} {isSelf && <span className="text-[10px] text-slate-400">(You)</span>}
                    </td>
                    <td className="py-2.5 px-3">{u.full_name}</td>
                    <td className="py-2.5 px-3 text-slate-300">{u.email}</td>
                    <td className="py-2.5 px-3">
                      <select
                        value={u.role}
                        disabled={isSelf}
                        onChange={(e) => handleRoleChange(u, e.target.value)}
                        className="ns-input py-1 px-2 text-xs"
                        aria-label={`Role for ${u.username}`}
                      >
                        <option value="admin">admin</option>
                        <option value="analyst">analyst</option>
                        <option value="viewer">viewer</option>
                      </select>
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded font-semibold ${
                          u.is_active ? "bg-emerald-500/15 text-emerald-400" : "bg-red-500/15 text-red-400"
                        }`}
                      >
                        {u.is_active ? "Active" : "Disabled"}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-400">
                      {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "Never"}
                    </td>
                    <td className="py-2.5 px-3 text-right space-x-2">
                      <button
                        type="button"
                        disabled={isSelf}
                        onClick={() => handleToggleActive(u)}
                        className="p-1.5 rounded ns-elevated hover:border-amber-500/50 disabled:opacity-40 cursor-pointer"
                        title={u.is_active ? "Disable account" : "Enable account"}
                      >
                        {u.is_active ? <UserX className="w-3.5 h-3.5 text-amber-400" /> : <UserCheck className="w-3.5 h-3.5 text-emerald-400" />}
                      </button>
                      <button
                        type="button"
                        disabled={isSelf}
                        onClick={() => handleDelete(u)}
                        className="p-1.5 rounded ns-elevated hover:border-red-500/50 disabled:opacity-40 cursor-pointer"
                        title="Delete user"
                      >
                        <Trash2 className="w-3.5 h-3.5 text-red-400" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
