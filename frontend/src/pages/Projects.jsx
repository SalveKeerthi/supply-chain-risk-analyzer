import { useEffect, useState } from "react";
import { api } from "../api";

export default function Projects({ onOpen }) {
  const [projects, setProjects] = useState([]);
  const [form, setForm] = useState({ name: "", description: "" });
  const [error, setError] = useState("");

  const load = () => api.get("/api/projects").then(setProjects).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  async function create(e) {
    e.preventDefault();
    try {
      await api.post("/api/projects", form);
      setForm({ name: "", description: "" });
      load();
    } catch (err) { setError(err.message); }
  }

  async function remove(p) {
    if (!confirm(`Delete "${p.name}" and all its scans?`)) return;
    await api.del(`/api/projects/${p.id}`);
    load();
  }

  return (
    <>
      <h2>Projects</h2>
      {error && <div className="alert error">{error}</div>}
      <form className="card row" onSubmit={create}>
        <input placeholder="Project name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
        <input placeholder="Description (optional)" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        <button className="btn">+ New project</button>
      </form>
      <div className="grid">
        {projects.map((p) => (
          <div key={p.id} className="card clickable" onClick={() => onOpen(p)}>
            <h3>{p.name}</h3>
            <p className="muted">{p.description || "No description"}</p>
            <div className="row between">
              <small className="muted">{new Date(p.created_at).toLocaleDateString()}</small>
              <button className="btn ghost danger" onClick={(e) => { e.stopPropagation(); remove(p); }}>Delete</button>
            </div>
          </div>
        ))}
        {projects.length === 0 && <p className="muted">No projects yet. Create one above.</p>}
      </div>
    </>
  );
}
