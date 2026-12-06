import { useState } from "react";

function Node({ node, vulnCounts }) {
  const [open, setOpen] = useState(node.depth === 1);
  const has = node.children.length > 0;
  const vulns = vulnCounts[node.purl] || 0;
  return (
    <li>
      <div className="node" onClick={() => has && setOpen(!open)}>
        <span className="caret">{has ? (open ? "▾" : "▸") : "•"}</span>
        <span className="pkg">{node.name}</span>
        <span className="muted">@{node.version}</span>
        {node.is_dev && <span className="tag">dev</span>}
        {vulns > 0 && <span className="sev critical">⚠ {vulns}</span>}
        {node.ref && <span className="muted"> (shown above)</span>}
      </div>
      {has && open && (
        <ul>{node.children.map((c) => <Node key={c.purl} node={c} vulnCounts={vulnCounts} />)}</ul>
      )}
    </li>
  );
}

export default function DependencyTree({ tree, findings }) {
  const vulnCounts = {};
  findings.forEach((f) => { vulnCounts[f.purl] = (vulnCounts[f.purl] || 0) + 1; });
  return <ul className="tree">{tree.map((n) => <Node key={n.purl} node={n} vulnCounts={vulnCounts} />)}</ul>;
}
