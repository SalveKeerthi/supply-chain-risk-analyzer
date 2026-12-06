const BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export const getToken = () => localStorage.getItem("token");
export const setToken = (t) => (t ? localStorage.setItem("token", t) : localStorage.removeItem("token"));

async function request(path, { method = "GET", json, form, file, blob = false } = {}) {
  const headers = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;

  let body;
  if (json) { headers["Content-Type"] = "application/json"; body = JSON.stringify(json); }
  if (form) body = new URLSearchParams(form);          // OAuth2 login expects form encoding
  if (file) { body = new FormData(); body.append("file", file); }

  let res;
  try {
    res = await fetch(BASE + path, { method, headers, body });
  } catch {
    throw new Error("Cannot reach the backend. Is uvicorn running on " + BASE + "?");
  }
  if (res.status === 401 && token) { setToken(null); window.location.reload(); }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const d = (await res.json()).detail;
      msg = typeof d === "string" ? d : Array.isArray(d) ? d.map((e) => e.msg).join("; ") : msg;
    } catch { /* ignore */ }
    throw new Error(msg);
  }
  if (res.status === 204) return null;
  return blob ? res.blob() : res.json();
}

export const api = {
  get: (p) => request(p),
  post: (p, json) => request(p, { method: "POST", json }),
  patch: (p, json) => request(p, { method: "PATCH", json }),
  del: (p) => request(p, { method: "DELETE" }),
  login: (email, password) => request("/api/auth/login", { method: "POST", form: { username: email, password } }),
  upload: (p, file) => request(p, { method: "POST", file }),
  download: async (path, filename) => {
    const blob = await request(path, { blob: true });
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement("a"), { href: url, download: filename });
    a.click();
    URL.revokeObjectURL(url);
  },
};
