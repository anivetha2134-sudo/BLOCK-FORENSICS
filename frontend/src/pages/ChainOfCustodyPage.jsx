import React, { useEffect, useState } from "react";
import { api } from "../api";
import { sendContractTx } from "../wallet";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, shortHash, fmtDate } from "../components/UI";

export default function ChainOfCustodyPage() {
  const [evidences, setEvidences] = useState([]);
  const [evidenceId, setEvidenceId] = useState("");
  const [events, setEvents] = useState([]);
  const [verify, setVerify] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function loadEvents(id) {
    setLoading(true);
    try {
      const q = id ? `?evidenceId=${id}` : "";
      const [list, ver] = await Promise.all([
        api.get(`/custody${q}`),
        id ? api.get(`/custody/${id}/verify`) : Promise.resolve(null),
      ]);
      setEvents(list.items || []);
      setVerify(ver);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    api.get("/evidence").then((d) => {
      setEvidences(d.items || []);
      const first = d.items?.[0]?.id || "";
      setEvidenceId(first);
      loadEvents(first);
    }).catch((e) => { setError(e.message); setLoading(false); });
  }, []);

  async function commitEvent(ev) {
    setError("");
    setSuccess("");
    try {
      const p = ev.commitParams;
      const { txHash } = await sendContractTx(p.contractAddress, "commitCustodyEvent", [p.args.evidenceId, p.args.eventHash]);
      await api.post(`/custody/events/${ev.id}/commit`, { txHash });
      setSuccess(`Custody event #${ev.seq} committed on-chain.`);
      loadEvents(evidenceId);
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader title="Chain of Custody" subtitle="Chronological, hash-linked tamper-evident custody log with optional Ethereum event commitment." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <div className="panel p-4 flex flex-wrap items-center gap-3">
        <select className="input flex-1 min-w-[240px]" value={evidenceId} onChange={(e) => { setEvidenceId(e.target.value); loadEvents(e.target.value); }}>
          <option value="">All Workspace Custody Events</option>
          {evidences.map((e) => <option key={e.id} value={e.id}>{e.fileName} ({e.id})</option>)}
        </select>
        {verify && (
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-400">Hash Chain:</span>
            <StatusBadge value={verify.local.valid ? "INTACT" : "COMPROMISED"} />
            <span className="text-slate-400">On-Chain Anchors: {verify.onchain.count}</span>
          </div>
        )}
      </div>

      {loading ? <Loading /> : (
        <div className="space-y-3">
          {events.map((e) => (
            <div key={e.id} className="panel p-4 flex flex-wrap items-start justify-between gap-3 text-xs">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono">#{e.seq}</span>
                  <span className="font-semibold text-slate-100">{e.action}</span>
                  <span className="text-slate-500">{fmtDate(e.timestamp)}</span>
                </div>
                <div className="font-mono text-slate-400">
                  Evidence: {e.evidenceId} • Actor: {shortHash(e.actorWallet, 8)}
                </div>
                <div className="font-mono text-[11px] text-slate-500">
                  Event Hash: {shortHash(e.eventHash, 12)} • Prev: {shortHash(e.previousHash, 12)}
                </div>
              </div>
              <div className="flex items-center gap-2">
                {e.txHash ? (
                  <span className="font-mono text-emerald-300">Tx: {shortHash(e.txHash, 8)}</span>
                ) : (
                  <button className="btn-secondary text-xs py-1 px-2" onClick={() => commitEvent(e)}>Commit On-Chain</button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
