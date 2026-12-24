import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageHeader, ErrorBanner, SuccessBanner, StatusBadge, Loading } from "../components/UI";

export default function EvidenceLineagePage() {
  const [evidences, setEvidences] = useState([]);
  const [rootId, setRootId] = useState("");
  const [graph, setGraph] = useState(null);
  const [relation, setRelation] = useState("DERIVED");
  const [operation, setOperation] = useState("");
  const [notes, setNotes] = useState("");
  const [file, setFile] = useState(null);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function loadGraph(id) {
    if (!id) return;
    try {
      setGraph(await api.get(`/lineage/${id}`));
    } catch (e) {
      setError(e.message);
    }
  }

  useEffect(() => {
    api.get("/evidence").then((d) => {
      setEvidences(d.items || []);
      if (d.items?.[0]) {
        setRootId(d.items[0].id);
        loadGraph(d.items[0].id);
      }
    }).catch((e) => setError(e.message));
  }, []);

  async function addDerived(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    if (!rootId || !file || !operation.trim()) return setError("Select parent evidence, operation, and file.");
    try {
      const fd = new FormData();
      fd.append("parentEvidenceId", rootId);
      fd.append("relation", relation);
      fd.append("operation", operation.trim());
      fd.append("notes", notes);
      fd.append("file", file);
      await api.upload("/lineage", fd);
      setOperation("");
      setNotes("");
      setFile(null);
      setSuccess("Derived evidence uploaded and linked to lineage graph.");
      loadGraph(rootId);
    } catch (err) {
      setError(err.message);
    }
  }

  // Simple layered SVG layout
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  const pos = Object.fromEntries(nodes.map((n, i) => [n.id, { x: 40 + (i % 3) * 260, y: 40 + Math.floor(i / 3) * 130 }]));

  return (
    <div className="space-y-6">
      <PageHeader title="Evidence Lineage" subtitle="Parent-child provenance graph tracking original evidence, copies, derived artifacts, and analysis outputs." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <div className="panel p-4">
        <label className="text-xs text-slate-400">Select Evidence Node</label>
        <select className="input mt-1" value={rootId} onChange={(e) => { setRootId(e.target.value); loadGraph(e.target.value); }}>
          {evidences.map((e) => <option key={e.id} value={e.id}>{e.fileName} ({e.id})</option>)}
        </select>
      </div>

      {!graph ? <Loading text="Select evidence to view lineage graph..." /> : (
        <div className="panel p-4 overflow-x-auto">
          <svg width={Math.max(760, nodes.length * 160)} height={Math.max(220, Math.ceil(nodes.length / 3) * 150 + 40)} className="bg-slate-950 rounded-lg border border-slate-800">
            {edges.map((ed) => {
              const a = pos[ed.source];
              const b = pos[ed.target];
              if (!a || !b) return null;
              return (
                <g key={ed.id}>
                  <line x1={a.x + 100} y1={a.y + 38} x2={b.x + 100} y2={b.y + 38} stroke="#06b6d4" strokeWidth="2" />
                  <text x={(a.x + b.x) / 2 + 100} y={(a.y + b.y) / 2 + 30} fill="#94a3b8" fontSize="10" textAnchor="middle">
                    {ed.relation}: {ed.operation}
                  </text>
                </g>
              );
            })}
            {nodes.map((n) => {
              const p = pos[n.id];
              return (
                <g key={n.id} transform={`translate(${p.x}, ${p.y})`}>
                  <rect width="210" height="76" rx="10" fill="#0f172a" stroke={n.id === rootId ? "#06b6d4" : "#334155"} strokeWidth="2" />
                  <text x="12" y="22" fill="#e2e8f0" fontSize="12" fontWeight="600">{n.fileName.slice(0, 24)}</text>
                  <text x="12" y="40" fill="#38bdf8" fontSize="10">{n.relation} • {n.operation}</text>
                  <text x="12" y="58" fill="#64748b" fontSize="10">{n.id}</text>
                </g>
              );
            })}
          </svg>
        </div>
      )}

      <form onSubmit={addDerived} className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-cyan-300">Attach Derived / Related Artifact to Selected Parent</h2>
        <div className="grid md:grid-cols-3 gap-3">
          <select className="input" value={relation} onChange={(e) => setRelation(e.target.value)}>
            <option value="COPY">COPY</option>
            <option value="DERIVED">DERIVED</option>
            <option value="ANALYSIS_OUTPUT">ANALYSIS_OUTPUT</option>
            <option value="RELATED_ARTIFACT">RELATED_ARTIFACT</option>
          </select>
          <input className="input" placeholder="Operation (e.g. MEMORY_DUMP_EXTRACT)" required value={operation} onChange={(e) => setOperation(e.target.value)} />
          <input type="file" className="input" required onChange={(e) => setFile(e.target.files?.[0] || null)} />
        </div>
        <input className="input" placeholder="Transformation notes (optional)" value={notes} onChange={(e) => setNotes(e.target.value)} />
        <button type="submit" className="btn-primary">Upload Derived Artifact</button>
      </form>
    </div>
  );
}
