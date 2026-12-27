import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Wallet, PlusCircle, ShieldCheck } from "lucide-react";
import { api } from "../api";
import { connectWallet, signText, deployWorkspaceContract, hasMetaMask, switchToSepolia } from "../wallet";
import { PageHeader, ErrorBanner, SuccessBanner } from "../components/UI";

export default function WalletLoginPage({ onLogin }) {
  const navigate = useNavigate();
  const [wallet, setWallet] = useState("");
  const [chainId, setChainId] = useState(null);
  const [workspaces, setWorkspaces] = useState([]);
  const [selectedWs, setSelectedWs] = useState("");
  const [newWsName, setNewWsName] = useState("");
  const [existingContract, setExistingContract] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function handleConnect() {
    setError("");
    try {
      const info = await connectWallet();
      setWallet(info.address);
      setChainId(info.chainId);
    } catch (e) {
      setError(e.message);
    }
  }

  async function handleSignIn(wsIdOverride) {
    setError("");
    setBusy(true);
    try {
      const w = wallet || (await connectWallet()).address;
      setWallet(w);
      const { nonce, message } = await api.post("/auth/nonce", { wallet: w });
      const { signature } = await signText(message);
      const res = await api.post("/auth/login", {
        wallet: w,
        nonce,
        signature,
        ...(wsIdOverride || selectedWs ? { workspaceId: wsIdOverride || selectedWs } : {}),
      });
      onLogin(res.user);
      navigate("/dashboard");
    } catch (e) {
      if (e.code === "WORKSPACE_CHOICE" && e.data?.workspaces) {
        setWorkspaces(e.data.workspaces);
        setSelectedWs(e.data.workspaces[0]?.workspaceId || "");
        setError("Multiple workspaces found for this wallet. Select one and click Sign In again.");
      } else {
        setError(e.message);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateWorkspace(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    if (newWsName.trim().length < 2) return setError("Enter a workspace name (min 2 characters).");
    setBusy(true);
    try {
      let contractAddress = existingContract.trim();
      let deploymentTx;
      let w = wallet;
      if (!contractAddress) {
        const dep = await deployWorkspaceContract(newWsName.trim());
        contractAddress = dep.contractAddress;
        deploymentTx = dep.deploymentTx;
        w = dep.deployer;
        setWallet(w);
      } else if (!w) {
        w = (await connectWallet()).address;
        setWallet(w);
      }
      const { nonce, message } = await api.post("/auth/nonce", { wallet: w });
      const { signature } = await signText(message);
      const res = await api.post("/auth/bootstrap", {
        wallet: w,
        nonce,
        signature,
        workspaceName: newWsName.trim(),
        contractAddress,
        ...(deploymentTx ? { deploymentTx } : {}),
      });
      setSuccess(`Workspace "${res.user.workspaceName}" initialized.`);
      onLogin(res.user);
      navigate("/dashboard");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-3xl mx-auto">
      <PageHeader
        title="Wallet Authentication"
        subtitle="Authenticate with MetaMask cryptographic signature verification. Private keys never leave your wallet."
      />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      {!hasMetaMask() && (
        <div className="mb-4 p-4 panel border-amber-500/40 text-amber-200 text-sm">
          MetaMask browser extension was not detected. Install MetaMask to sign authentication challenges and blockchain transactions.
        </div>
      )}

      <div className="grid md:grid-cols-2 gap-6">
        <div className="panel p-5 space-y-4">
          <div className="flex items-center gap-2 text-lg font-semibold text-cyan-300">
            <Wallet className="w-5 h-5" />
            <span>Sign In to Workspace</span>
          </div>
          <p className="text-xs text-slate-400">
            Supports Initial Admin, Additional Admin, and Authorized Investigator wallets. Role and workspace membership are verified strictly on the server.
          </p>

          <div className="space-y-2">
            <button type="button" onClick={handleConnect} className="btn-secondary w-full" disabled={busy}>
              {wallet ? `Connected: ${wallet.slice(0, 8)}…${wallet.slice(-6)}` : "Connect MetaMask"}
            </button>
            {chainId && (
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Active Chain ID: <span className="font-mono text-slate-200">{chainId}</span></span>
                {chainId !== 11155111 && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setError("");
                      try {
                        const info = await switchToSepolia();
                        setWallet(info.address);
                        setChainId(info.chainId);
                      } catch (e) { setError(e.message); }
                    }}
                    className="text-cyan-400 hover:underline font-medium"
                  >
                    Switch to Sepolia
                  </button>
                )}
              </div>
            )}
          </div>

          {workspaces.length > 0 && (
            <div className="space-y-1">
              <label className="text-xs text-slate-400">Select Workspace</label>
              <select className="input" value={selectedWs} onChange={(e) => setSelectedWs(e.target.value)}>
                {workspaces.map((w) => (
                  <option key={w.workspaceId} value={w.workspaceId}>
                    {w.name} ({w.role})
                  </option>
                ))}
              </select>
            </div>
          )}

          <button type="button" onClick={() => handleSignIn()} disabled={busy} className="btn-primary w-full">
            <ShieldCheck className="w-4 h-4" />
            <span>{busy ? "Signing challenge..." : "Sign Challenge & Login"}</span>
          </button>
        </div>

        <form onSubmit={handleCreateWorkspace} className="panel p-5 space-y-4">
          <div className="flex items-center gap-2 text-lg font-semibold text-emerald-300">
            <PlusCircle className="w-5 h-5" />
            <span>Initialize New Workspace</span>
          </div>
          <p className="text-xs text-slate-400">
            Deploys an independent BlockForensics smart contract from your MetaMask wallet (msg.sender becomes the Initial Admin) or binds an existing contract you deployed.
          </p>
          <div>
            <label className="text-xs text-slate-400">Workspace Name</label>
            <input
              className="input mt-1"
              placeholder="e.g. Cyber Forensics Lab A"
              value={newWsName}
              onChange={(e) => setNewWsName(e.target.value)}
              required
            />
          </div>
          <div>
            <label className="text-xs text-slate-400">Existing Contract Address (optional — leave blank to deploy new)</label>
            <input
              className="input mt-1 font-mono text-xs"
              placeholder="0x..."
              value={existingContract}
              onChange={(e) => setExistingContract(e.target.value)}
            />
          </div>
          <button type="submit" disabled={busy} className="btn-primary w-full">
            {busy ? "Processing..." : existingContract ? "Bind Deployed Contract" : "Deploy Contract & Initialize"}
          </button>
        </form>
      </div>
    </div>
  );
}
