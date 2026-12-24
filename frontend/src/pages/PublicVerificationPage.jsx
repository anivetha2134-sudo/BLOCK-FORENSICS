import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner } from "../components/UI";

export default function PublicVerificationPage() {
  const [network, setNetwork] = useState(null);
  const [contract, setContract] = useState("");
  const [evidenceId, setEvidenceId] = useState("");
  const [sha256, setSha256] = useState("");
  const [txHash, setTxHash] = useState("");
  const [result, setResult] = useState(null);
  const [txResult, setTxResult] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.get("/public/verify/network").then(setNetwork).catch(() => {});
  }, []);

  async function verifyCommitment(e) {
    e.preventDefault();
    setError("");
    try {
      const p = new URLSearchParams({ contract: contract.trim(), evidenceId: evidenceId.trim() });
      if (sha256.trim()) p.set("sha256", sha256.trim());
      setResult(await api.get(`/public/verify/commitment?${p.toString()}`));
    } catch (err) {
      setError(err.message);
    }
  }

  async function lookupTx(e) {
    e.preventDefault();
    setError("");
    try {
      const p = new URLSearchParams({ hash: txHash.trim() });
      if (contract.trim()) p.set("contract", contract.trim());
      setTxResult(await api.get(`/public/verify/tx?${p.toString()}`));
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      <PageHeader
        title="Public Blockchain Commitment Verification"
        subtitle="Verify non-sensitive on-chain commitments directly from Ethereum. Private evidence files, keys, investigators, and case records are never exposed."
      />
      <ErrorBanner error={error} onDismiss={() => setError("")} />

      {network && (
        <div className="panel p-4 flex flex-wrap items-center justify-between text-xs">
          <div>Network: <span className="font-semibold text-cyan-300">{network.name}</span> (Chain {network.chainId ?? "—"})</div>
          <StatusBadge value={network.connected ? "ACTIVE" : "FAILED"} />
        </div>
      )}

      <form onSubmit={verifyCommitment} className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-cyan-300">Verify Evidence Commitment</h2>
        <input className="input font-mono text-xs" required placeholder="Workspace Smart Contract Address (0x...)" value={contract} onChange={(e) => setContract(e.target.value)} />
        <input className="input font-mono text-xs" required placeholder="Evidence ID (e.g. EV-... or bytes32)" value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)} />
        <input className="input font-mono text-xs" placeholder="Expected Original SHA-256 (optional, 64 hex chars)" value={sha256} onChange={(e) => setSha256(e.target.value)} />
        <button type="submit" className="btn-primary">Verify On-Chain Commitment</button>
      </form>

      {result && (
        <div className="panel p-5 space-y-2 text-xs font-mono">
          <div className="flex items-center gap-2">
            <span className="font-sans font-semibold text-sm text-slate-100">Result:</span>
            <StatusBadge value={result.registered ? (result.matches === false ? "COMPROMISED" : "INTACT") : "FAILED"} />
          </div>
          {result.registered ? (
            <>
              <div>On-Chain SHA-256: <span className="text-cyan-300 break-all">{result.sha256Commitment}</span></div>
              <div>Encrypted IPFS CID: <span className="text-slate-300 break-all">{result.cid}</span></div>
              <div>Registered At: <span className="text-slate-300">{result.registeredAt}</span></div>
              <div>Frozen: <span className="text-slate-300">{String(result.frozen)}</span></div>
            </>
          ) : (
            <div className="text-rose-300">No evidence commitment found on-chain for that ID.</div>
          )}
        </div>
      )}

      <form onSubmit={lookupTx} className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Transaction Hash Lookup</h2>
        <div className="flex gap-2">
          <input className="input flex-1 font-mono text-xs" required placeholder="Transaction Hash (0x...)" value={txHash} onChange={(e) => setTxHash(e.target.value)} />
          <button type="submit" className="btn-secondary">Lookup</button>
        </div>
        {txResult && (
          <div className="text-xs font-mono text-slate-300 pt-2">
            Status: <StatusBadge value={txResult.status} /> • Block {txResult.blockNumber} • Events: {(txResult.events || []).map((e) => e.name).join(", ") || "None"}
          </div>
        )}
      </form>
    </div>
  );
}
