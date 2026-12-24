import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner, Loading, shortHash, fmtDate } from "../components/UI";

export default function BlockchainRegistryPage() {
  const [net, setNet] = useState(null);
  const [reg, setReg] = useState(null);
  const [txHash, setTxHash] = useState("");
  const [txInfo, setTxInfo] = useState(null);
  const [verifyRes, setVerifyRes] = useState({});
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([api.get("/blockchain/network"), api.get("/blockchain/registry")])
      .then(([n, r]) => { setNet(n); setReg(r); })
      .catch((e) => setError(e.message));
  }, []);

  async function verifyCommitment(id) {
    setError("");
    try {
      const r = await api.post(`/blockchain/evidence/${id}/verify-commitment`);
      setVerifyRes((v) => ({ ...v, [id]: r }));
    } catch (e) {
      setError(e.message);
    }
  }

  async function lookupTx(e) {
    e.preventDefault();
    setError("");
    try {
      setTxInfo(await api.get(`/blockchain/tx/${txHash.trim()}`));
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Blockchain Registry" subtitle="On-chain evidence commitments on Ethereum (no raw files or keys stored on-chain)." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />

      {net && (
        <div className="panel p-4 grid md:grid-cols-4 gap-3 text-xs">
          <div><span className="text-slate-500">Network</span><div className="font-semibold text-slate-100 mt-0.5">{net.workspaceNetwork || net.name} (Chain {net.workspaceChainId})</div></div>
          <div><span className="text-slate-500">RPC Status</span><div className="mt-0.5"><StatusBadge value={net.connected ? "ACTIVE" : "FAILED"} /></div></div>
          <div><span className="text-slate-500">Latest Block</span><div className="font-mono text-cyan-300 mt-0.5">{net.blockNumber ?? "—"}</div></div>
          <div><span className="text-slate-500">Contract Address</span><div className="font-mono text-slate-200 mt-0.5 break-all">{net.contractAddress}</div></div>
        </div>
      )}

      <form onSubmit={lookupTx} className="panel p-4 flex flex-wrap gap-2">
        <input className="input flex-1 font-mono text-xs" placeholder="Lookup workspace transaction hash (0x...)" value={txHash} onChange={(e) => setTxHash(e.target.value)} />
        <button className="btn-secondary" type="submit">Inspect Tx</button>
      </form>
      {txInfo && (
        <div className="panel p-4 text-xs font-mono space-y-1">
          <div>Status: <StatusBadge value={txInfo.status} /> • Block: {txInfo.blockNumber ?? "—"} • Confirmations: {txInfo.confirmations}</div>
          <div className="text-slate-400">From: {txInfo.from} → Contract: {txInfo.to}</div>
        </div>
      )}

      {!reg ? <Loading /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Evidence</th>
                <th className="p-3">SHA-256 Commitment</th>
                <th className="p-3">Tx Hash</th>
                <th className="p-3">Block</th>
                <th className="p-3">Status</th>
                <th className="p-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(reg.items || []).map((ev) => (
                <tr key={ev.id}>
                  <td className="p-3"><div className="font-medium text-slate-100">{ev.fileName}</div><div className="font-mono text-slate-500">{ev.id}</div></td>
                  <td className="p-3 font-mono text-cyan-300">{shortHash(ev.sha256, 10)}</td>
                  <td className="p-3 font-mono text-slate-300">{shortHash(ev.txHash, 10)}</td>
                  <td className="p-3 font-mono">{ev.blockNumber ?? "—"}</td>
                  <td className="p-3"><StatusBadge value={ev.status} /></td>
                  <td className="p-3">
                    <button className="btn-secondary text-xs py-1 px-2" onClick={() => verifyCommitment(ev.id)}>Verify On-Chain</button>
                    {verifyRes[ev.id] && (
                      <div className="mt-1">
                        <StatusBadge value={verifyRes[ev.id].matches ? "INTACT" : "FAILED"} />
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
