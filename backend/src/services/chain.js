const { ethers } = require("ethers");
const config = require("../config");
const artifact = require("../abi/BlockForensics.json");

const iface = new ethers.Interface(artifact.abi);
let _provider;
const provider = () => (_provider ||= new ethers.JsonRpcProvider(config.rpcUrl, undefined, { staticNetwork: false, batchMaxCount: 1 }));
const contractFor = (ws) => new ethers.Contract(ws.contractAddress, artifact.abi, provider());
const idHash = (s) => ethers.id(s); // bytes32 for evidence / case / process ids

async function networkInfo() {
  try {
    const n = await provider().getNetwork();
    const block = await provider().getBlockNumber();
    return { connected: true, chainId: Number(n.chainId), name: config.networkName, blockNumber: block, rpc: config.rpcUrl.replace(/\/\/([^/@]+@)?/, "//").replace(/(\/v\d\/)[^/]+$/, "$1***") };
  } catch (e) { return { connected: false, error: e.shortMessage || e.message, name: config.networkName }; }
}

/** Verifies a contract deployment is genuinely a BlockForensics workspace owned by `wallet`. */
async function verifyDeployment(address, wallet) {
  const code = await provider().getCode(address);
  if (!code || code === "0x") throw new Error("No contract code at address");
  const c = new ethers.Contract(address, artifact.abi, provider());
  const [workspaceId, initialAdmin, isAdmin] = await Promise.all([c.workspaceId(), c.initialAdmin(), c.isAdmin(wallet)]);
  if (initialAdmin.toLowerCase() !== wallet.toLowerCase() || !isAdmin) throw new Error("Wallet is not the contract's initial admin");
  const n = await provider().getNetwork();
  return { workspaceId, initialAdmin: initialAdmin.toLowerCase(), chainId: Number(n.chainId) };
}

async function getTx(ws, txHash) {
  const [tx, receipt] = await Promise.all([provider().getTransactionReceipt(txHash), provider().getTransaction(txHash)].map((p) => p.catch(() => null))).then(([r, t]) => [t, r]);
  return { tx, receipt };
}

/** Fetches receipt and returns decoded logs emitted by this workspace's contract. */
async function receiptLogs(ws, txHash) {
  const receipt = await provider().getTransactionReceipt(txHash);
  if (!receipt) return { receipt: null, logs: [] };
  const logs = receipt.logs.filter((l) => l.address.toLowerCase() === ws.contractAddress.toLowerCase()).map((l) => { try { return iface.parseLog(l); } catch { return null; } }).filter(Boolean);
  const block = await provider().getBlock(receipt.blockNumber);
  return { receipt, logs, timestamp: block ? new Date(block.timestamp * 1000) : null };
}

/** Confirms EvidenceRegistered event on-chain matches expected values. */
async function confirmRegistration(ws, txHash, exp) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) throw new Error("Invalid transaction hash");
  const { receipt, logs, timestamp } = await receiptLogs(ws, txHash);
  if (!receipt) throw new Error("Transaction not found or not yet mined");
  if (receipt.status !== 1) throw new Error("Transaction reverted on-chain");
  const ev = logs.find((l) => l.name === "EvidenceRegistered" && l.args.evidenceId === exp.evidenceIdHash);
  if (!ev) throw new Error("No matching EvidenceRegistered event for this evidence in transaction");
  if (ev.args.sha256Hash.toLowerCase() !== exp.sha256Bytes32.toLowerCase()) throw new Error("On-chain SHA-256 commitment does not match");
  if (ev.args.cid !== exp.cid) throw new Error("On-chain CID does not match");
  if (ev.args.caseId !== exp.caseIdHash) throw new Error("On-chain case id does not match");
  return { blockNumber: receipt.blockNumber, timestamp, registrant: ev.args.registrant.toLowerCase() };
}

async function getCommitment(ws, evidenceIdHash) {
  const e = await contractFor(ws).getEvidence(evidenceIdHash);
  return { sha256Hash: e.sha256Hash, cid: e.cid, registrant: e.registrant.toLowerCase(), custodian: e.custodian.toLowerCase(), registeredAt: Number(e.registeredAt), frozen: e.frozen };
}

async function isAdminOnChain(ws, wallet) { return contractFor(ws).isAdmin(wallet); }

/** Returns on-chain custody event hashes (in order) for an evidence id. */
async function custodyCommitments(ws, evidenceIdHash) {
  const c = contractFor(ws);
  const evs = await c.queryFilter(c.filters.CustodyEventCommitted(evidenceIdHash), 0, "latest");
  return evs.map((e) => ({ index: Number(e.args.index), eventHash: e.args.eventHash, previousHash: e.args.previousHash, txHash: e.transactionHash, blockNumber: e.blockNumber }));
}

module.exports = { provider, contractFor, idHash, networkInfo, verifyDeployment, receiptLogs, confirmRegistration, getCommitment, isAdminOnChain, custodyCommitments, iface, getTx };
