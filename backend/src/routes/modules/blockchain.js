const express = require("express");
const M = require("../../models");
const chain = require("../../services/chain");
const { wrap, HttpError, publicEvidence } = require("../../middleware");
const { getAuthorizedEvidence } = require("../../services/access");

const router = express.Router();

router.get("/network", wrap(async (req, res) => {
  const net = await chain.networkInfo();
  res.json({
    ...net,
    workspaceId: req.ws.workspaceId,
    contractAddress: req.ws.contractAddress,
    workspaceChainId: req.ws.chainId,
    workspaceNetwork: req.ws.networkName,
  });
}));

router.get("/registry", wrap(async (req, res) => {
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: req.user.id }).select("id");
    f.caseId = { $in: mine.map((c) => c.id) };
  }
  const items = await M.Evidence.find(f).select("-crypto").sort({ createdAt: -1 }).limit(100);
  res.json({
    contractAddress: req.ws.contractAddress,
    chainId: req.ws.chainId,
    networkName: req.ws.networkName,
    items: items.map(publicEvidence),
  });
}));

router.get("/evidence/:id", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  let onchain = null;
  let error = null;
  try {
    onchain = await chain.getCommitment(req.ws, ev.evidenceIdHash);
  } catch (e) {
    error = e.shortMessage || e.message;
  }
  const shaMatch = onchain ? onchain.sha256Hash.replace(/^0x/, "").toLowerCase() === ev.sha256.toLowerCase() : false;
  const cidMatch = onchain ? onchain.cid === ev.cid : false;
  res.json({
    evidence: publicEvidence(ev),
    onchain,
    matches: !!(onchain && shaMatch && cidMatch),
    error,
  });
}));

router.post("/evidence/:id/verify-commitment", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  try {
    const onchain = await chain.getCommitment(req.ws, ev.evidenceIdHash);
    const shaMatch = onchain.sha256Hash.replace(/^0x/, "").toLowerCase() === ev.sha256.toLowerCase();
    const cidMatch = onchain.cid === ev.cid;
    res.json({ registered: true, matches: shaMatch && cidMatch, shaMatch, cidMatch, onchain });
  } catch (e) {
    res.json({ registered: false, matches: false, error: e.shortMessage || e.message });
  }
}));

router.get("/tx/:hash", wrap(async (req, res) => {
  if (!/^0x[0-9a-fA-F]{64}$/.test(req.params.hash)) throw new HttpError(400, "Invalid tx hash", "VALIDATION");
  const { tx, receipt } = await chain.getTx(req.ws, req.params.hash);
  if (!tx && !receipt) throw new HttpError(404, "Transaction not found", "NOT_FOUND");
  const target = (tx?.to || receipt?.to || "").toLowerCase();
  if (target && target !== req.ws.contractAddress.toLowerCase()) {
    throw new HttpError(404, "Transaction does not belong to this workspace contract", "NOT_FOUND");
  }
  const currentBlock = await chain.provider().getBlockNumber().catch(() => null);
  res.json({
    hash: req.params.hash,
    status: receipt ? (receipt.status === 1 ? "CONFIRMED" : "REVERTED") : "PENDING",
    blockNumber: receipt?.blockNumber || null,
    confirmations: receipt && currentBlock ? Math.max(0, currentBlock - receipt.blockNumber + 1) : 0,
    from: tx?.from || receipt?.from || null,
    to: target || null,
  });
}));

module.exports = router;
