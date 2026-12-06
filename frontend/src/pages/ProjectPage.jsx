import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { SeverityBar } from "../components/Badges.jsx";

export default function ProjectPage({ project, onBack, onOpenScan }) {
  const [scans, setScans] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const input = useRef();

  const load = () => api.get(`/api/projects/${project.id}/scans`).then(setScans).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  async function upload(file) {
    if (!file) return;
    setError(""); setBusy(true);
    try {
      const scan = await api.upload(`/api/projects/${project.id}/scans`, file);
      onOpenScan(scan.id);
    } catch (err) { setError(err.message); setBusy(false); }
  }

  return (
    <>
      <a className="link" onClick={onBack}>← Projects</a>
      <h2>{project.name}</h2>
      <p className="muted">{project.description}</p>
      {error && <div className="alert error">{error}</div>}

      <div className="card dropzone"
           onDragOver={(e) => e.preventDefault()}
           onDrop={(e) => { e.preventDefault(); upload(e.dataTransfer.files[0]); }}>
        <p><strong>Upload a dependency file to scan</strong></p>
        <p className="muted">package-lock.json or requirements.txt</p>
        <input ref={input} type="file" accept=".json,.txt" hidden onChange={(e) => upload(e.target.files[0])} />
        <button className="btn" disabled={busy} onClick={() => input.current.click()}>
          {busy ? "Uploading…" : "Choose file"}
        </button>
      </div>

      <h3>Scan history</h3>
      <div className="card">
        <table>
          <thead><tr><th>File</th><th>Ecosystem</th><th>Packages</th><th>Findings</th><th>Status</th><th>Date</th></tr></thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.id} className="clickable" onClick={() => onOpenScan(s.id)}>
                <td>{s.filename}</td>
                <td>{s.ecosystem}</td>
                <td>{s.stats.total}</td>
                <td>{s.summary ? <SeverityBar counts={s.summary.by_severity} /> : "—"}</td>
                <td><span className={`status ${s.status}`}>{s.status}</span></td>
                <td>{new Date(s.created_at).toLocaleString()}</td>
              </tr>
            ))}
            {scans.length === 0 && <tr><td colSpan="6" className="muted">No scans yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}
