import { useEffect, useState } from "react";
import { api } from "../api";
import DependencyTree from "../components/DependencyTree.jsx";
import { Severity, SEVERITIES } from "../components/Badges.jsx";

export default function ScanView({ scanId, onBack }) {
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [tree, setTree] = useState([]);
  const [tab, setTab] = useState("vulns");
  const [filter, setFilter] = useState("ALL");
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);

  // poll while the backend is querying OSV, then load results
  useEffect(() => {
    let timer, cancelled = false;
    async function tick() {
      try {
        const s = await api.get(`/api/scans/${scanId}`);
        if (cancelled) return;
        setScan(s);
        if (s.status === "scanning") timer = setTimeout(tick, 1500);
        else if (s.status === "completed") {
          const [f, t] = await Promise.all([api.get(`/api/scans/${scanId}/findings`), api.get(`/api/scans/${scanId}/tree`)]);
          if (!cancelled) { setFindings(f); setTree(t); }
        }
      } catch (e) { if (!cancelled) setError(e.message); }
    }
    tick();
    return () => { cancelled = true; clearTimeout(timer); };
  }, [scanId, reload]);

  async function rescan() {
    try { await api.post(`/api/scans/${scanId}/rescan`); setReload((n) => n + 1); }
    catch (e) { setError(e.message); }
  }

  if (!scan) return <p>{error ? <span className="alert error">{error}</span> : "Loading…"}</p>;
  const shown = filter === "ALL" ? findings : findings.filter((f) => f.severity === filter);

  return (
    <>
      <a className="link" onClick={onBack}>← Back to project</a>
      <div className="row between">
        <h2>{scan.filename} <span className="muted">({scan.ecosystem})</span></h2>
        <div className="row">
          {scan.status === "failed" && <button className="btn" onClick={rescan}>↻ Retry scan</button>}
          <button className="btn" disabled={scan.status !== "completed"}
                  onClick={() => api.download(`/api/scans/${scanId}/sbom`, `sbom-${scanId}.cdx.json`).catch((e) => setError(e.message))}>
            ⬇ Download SBOM (CycloneDX)
          </button>
        </div>
      </div>

      {error && <div className="alert error">{error}</div>}
      {scan.notes.map((n, i) => <div key={i} className="alert info">ℹ {n}</div>)}
      {scan.status === "scanning" && <div className="alert info">⏳ Checking packages against the OSV database…</div>}
      {scan.status === "failed" && <div className="alert error">Scan failed: {scan.error}</div>}

      <div className="stats">
        <Stat label="Packages" value={scan.stats.total} />
        <Stat label="Direct" value={scan.stats.direct} />
        <Stat label="Transitive" value={scan.stats.transitive} />
        <Stat label="Max depth" value={scan.stats.max_depth} />
        {scan.summary && <Stat label="Vulnerabilities" value={scan.summary.total} bad={scan.summary.total > 0} />}
        {scan.summary && <Stat label="Vulnerable packages" value={scan.summary.vulnerable_packages} bad={scan.summary.vulnerable_packages > 0} />}
      </div>

      {scan.status === "completed" && (
        <>
          <div className="tabs">
            <button className={tab === "vulns" ? "active" : ""} onClick={() => setTab("vulns")}>Vulnerabilities ({findings.length})</button>
            <button className={tab === "tree" ? "active" : ""} onClick={() => setTab("tree")}>Dependency tree</button>
          </div>

          {tab === "vulns" && (
            <div className="card">
              <div className="row">
                <label className="muted">Severity:</label>
                <select value={filter} onChange={(e) => setFilter(e.target.value)}>
                  <option value="ALL">All</option>
                  {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
                </select>
              </div>
              <div className="scroll">
                <table>
                  <thead><tr><th>Severity</th><th>Package</th><th>Type</th><th>Advisory</th><th>Summary</th><th>Fixed in</th></tr></thead>
                  <tbody>
                    {shown.map((f) => (
                      <tr key={f.purl + f.vuln_id}>
                        <td><Severity level={f.severity} /></td>
                        <td><strong>{f.package}</strong><br /><small className="muted">{f.version}</small></td>
                        <td>{f.is_direct ? "Direct" : `Transitive (depth ${f.depth})`}</td>
                        <td>
                          <a href={f.url} target="_blank" rel="noreferrer">{f.vuln_id}</a>
                          {f.cves.map((c) => <div key={c}><small className="muted">{c}</small></div>)}
                        </td>
                        <td>{f.summary}</td>
                        <td>{f.fixed_versions.length ? f.fixed_versions.join(", ") : <span className="muted">no fix listed</span>}</td>
                      </tr>
                    ))}
                    {shown.length === 0 && <tr><td colSpan="6" className="ok">✓ No vulnerabilities found.</td></tr>}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "tree" && <div className="card"><DependencyTree tree={tree} findings={findings} /></div>}
        </>
      )}
    </>
  );
}

const Stat = ({ label, value, bad }) => (
  <div className="card stat"><div className={`num ${bad ? "bad" : ""}`}>{value}</div><div className="muted">{label}</div></div>
);
