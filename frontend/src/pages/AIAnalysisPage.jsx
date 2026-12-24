import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, fmtDate } from "../components/UI";

const TYPES = [
  "METADATA_ANALYSIS", "FILE_ANOMALY", "EVIDENCE_RISK",
  "INVESTIGATOR_ACTIVITY", "ACCESS_PATTERN", "CORRELATION", "INSIGHTS",
];
const NEEDS_EVIDENCE = new Set(["METADATA_ANALYSIS", "FILE_ANOMALY", "EVIDENCE_RISK"]);

export default function AIAnalysisPage() {
  const [status, setStatus] = useState(null);
  const [evidences, setEvidences] = useState([]);
  const [items, setItems] = useState([]);
  const [type, setType] = useState("FILE_ANOMALY");
  const [evidenceId, setEvidenceId] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    setLoading(true);
    try {
      const [st, ev, list] = await Promise.all([api.get("/ai/status"), api.get("/evidence"), api.get("/ai/analyses")]);
      setStatus(st);
      setEvidences(ev.items || []);
      setItems(list.items || []);
      if (!evidenceId && ev.items?.[0]) setEvidenceId(ev.items[0].id);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function run(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    setBusy(true);
    try {
      const body = { type, ...(NEEDS_EVIDENCE.has(type) ? { evidenceId } : {}) };
      const r = await api.post("/ai/analyze", body);
      setSuccess(`Completed ${r.analysisType} via ${r.engine} (${r.modelVersion}) — risk score ${r.riskScore}/100.`);
      load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Forensic Analysis"
        subtitle="Statistical anomaly detection (IsolationForest ML service) with clearly labelled rule-based fallback. Does not claim malware scanning."
      />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      {status && (
        <div className="panel p-4 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div>
            <span className="text-slate-400">Python ML Engine: </span>
            <StatusBadge value={status.available ? "ML_MODEL" : "RULE_BASED"} />
            <span className="ml-2 text-slate-400">
              {status.available ? `Connected (${status.modelVersion})` : `Service offline — using rule-based fallback (${status.fallback})`}
            </span>
          </div>
          <span className="font-mono text-slate-500">{status.url}</span>
        </div>
      )}

      <form onSubmit={run} className="panel p-5 flex flex-wrap items-end gap-3">
        <div className="w-56">
          <label className="text-xs text-slate-400">Analysis Type</label>
          <select className="input mt-1" value={type} onChange={(e) => setType(e.target.value)}>
            {TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        {NEEDS_EVIDENCE.has(type) && (
          <div className="flex-1 min-w-[220px]">
            <label className="text-xs text-slate-400">Target Evidence</label>
            <select className="input mt-1" value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)} required>
              {evidences.map((e) => <option key={e.id} value={e.id}>{e.fileName} ({e.id})</option>)}
            </select>
          </div>
        )}
        <button type="submit" disabled={busy} className="btn-primary">{busy ? "Analyzing..." : "Run Analysis"}</button>
      </form>

      {loading ? <Loading /> : (
        <div className="space-y-3">
          {items.map((a) => (
            <div key={a.id} className="panel p-4 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-slate-100">{a.analysisType}</span>
                  <StatusBadge value={a.engine} />
                  <span className="font-mono text-slate-500">{a.modelVersion}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-bold text-cyan-300">Risk {a.riskScore}/100</span>
                  {a.confidence != null && <span className="text-slate-400">Conf {(a.confidence * 100).toFixed(0)}%</span>}
                  <span className="text-slate-500">{fmtDate(a.createdAt)}</span>
                </div>
              </div>
              <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div className={`h-full ${a.riskScore >= 70 ? "bg-rose-500" : a.riskScore >= 40 ? "bg-amber-500" : "bg-emerald-500"}`} style={{ width: `${Math.max(3, a.riskScore)}%` }} />
              </div>
              <p className="text-slate-300">{a.summary}</p>
              <div className="space-y-1">
                {(a.findings || []).map((f, idx) => (
                  <div key={idx} className="flex items-center gap-2 text-slate-300">
                    <StatusBadge value={f.severity || "LOW"} />
                    <span className="font-mono text-slate-500">{f.ruleId || f.code}</span>
                    <span>{f.detail}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
