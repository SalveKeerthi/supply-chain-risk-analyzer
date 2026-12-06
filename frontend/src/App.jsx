import { useState } from "react";
import { getToken, setToken } from "./api";
import Login from "./pages/Login.jsx";
import Projects from "./pages/Projects.jsx";
import ProjectPage from "./pages/ProjectPage.jsx";
import ScanView from "./pages/ScanView.jsx";

export default function App() {
  const [authed, setAuthed] = useState(!!getToken());
  const [view, setView] = useState({ name: "projects" });

  if (!authed) return <Login onLogin={() => setAuthed(true)} />;

  const logout = () => { setToken(null); setAuthed(false); setView({ name: "projects" }); };

  return (
    <>
      <header className="topbar">
        <strong onClick={() => setView({ name: "projects" })} style={{ cursor: "pointer" }}>
          🛡️ Supply-Chain Risk Analyzer
        </strong>
        <button className="btn ghost" onClick={logout}>Log out</button>
      </header>
      <main className="container">
        {view.name === "projects" && <Projects onOpen={(p) => setView({ name: "project", project: p })} />}
        {view.name === "project" && (
          <ProjectPage
            project={view.project}
            onBack={() => setView({ name: "projects" })}
            onOpenScan={(id) => setView({ name: "scan", scanId: id, project: view.project })}
          />
        )}
        {view.name === "scan" && (
          <ScanView scanId={view.scanId} onBack={() => setView({ name: "project", project: view.project })} />
        )}
      </main>
    </>
  );
}
