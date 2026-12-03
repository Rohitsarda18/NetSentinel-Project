const API_BASE = import.meta.env.VITE_API_BASE || "";

class ApiClient {
  getToken() {
    return localStorage.getItem("ns_token");
  }

  setToken(token) {
    if (token) {
      localStorage.setItem("ns_token", token);
    } else {
      localStorage.removeItem("ns_token");
    }
  }

  getCookie(name) {
    if (typeof document === "undefined") return null;
    const match = document.cookie.match(new RegExp(`(^| )${name}=([^;]+)`));
    return match ? decodeURIComponent(match[2]) : null;
  }

  async request(path, options = {}) {
    const token = this.getToken();
    const csrfToken = this.getCookie("ns_csrf_token");
    const headers = {
      ...(options.body && !(options.body instanceof FormData)
        ? { "Content-Type": "application/json" }
        : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
      ...(options.headers || {}),
    };

    const res = await fetch(`${API_BASE}${path}`, {
      ...options,
      credentials: "include",
      headers,
    });

    if (options.rawResponse) {
      if (!res.ok) {
        let msg = `Request failed (${res.status})`;
        try {
          const j = await res.json();
          msg = j.error || msg;
        } catch {
          // ignore
        }
        throw new Error(msg);
      }
      return res;
    }

    const contentType = res.headers.get("content-type") || "";
    const data = contentType.includes("application/json") ? await res.json() : await res.text();

    if (!res.ok) {
      const error = new Error(data?.error || `HTTP ${res.status}`);
      error.status = res.status;
      throw error;
    }
    return data;
  }

  get(path) {
    return this.request(path, { method: "GET" });
  }

  post(path, body = {}) {
    return this.request(path, { method: "POST", body: JSON.stringify(body) });
  }

  patch(path, body = {}) {
    return this.request(path, { method: "PATCH", body: JSON.stringify(body) });
  }

  async downloadFile(path, filename) {
    const res = await this.request(path, { method: "GET", rawResponse: true });
    const blob = await res.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  }
}

export const api = new ApiClient();
