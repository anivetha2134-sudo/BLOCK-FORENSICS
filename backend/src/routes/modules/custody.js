const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const chain = require("../../services/chain");
const { toBytes32 } = require("../../services/crypto");
const { wrap, parse, HttpError, clean } = require("../../middleware");
const { audit, verifyCustodyChain } = require("../../services/core");
const { getAuthorizedEvidence } = require("../../services/access");

const router = express.Router();

router.get("/", wrap(async (req, res) => {
  const q = parse(z.object({
    evidenceId: z.string().optional(),
    caseId: z.string().optional(),
    action: z.string().optional(),
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(50),
  }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: req.user.id }).select("id");
    const ids = mine.map((c) => c.id);
    f.caseId = q.caseId ? (ids.includes(q.caseId) ? q.caseId : { $in: [] }) : { $in: ids };
  } else if (q.caseId) {
    f.caseId = q.caseId;
  }
  if (q.evidenceId) f.evidenceId = q.evidenceId;
  if (q.action) f.action = q.action;

  const [items, total] = await Promise.all([
    M.CustodyEvent.find(f).sort({ timestamp: -1 }).skip((q.page - 1) * q.limit).limit(q.limit),
    M.CustodyEvent.countDocuments(f),
  ]);
  res.json({
    items: items.map((e) => ({
      ...clean(e),
      commitParams: {
        contractAddress: req.ws.contractAddress,
        chainId: req.ws.chainId,
        function: "commitCustodyEvent(bytes32 evidenceId, bytes32 eventHash)",
        args: { evidenceId: chain.idHash(e.evidenceId), eventHash: toBytes32(e.eventHash) },
      },
    })),
    total,
    page: q.page,
  });
}));

router.get("/:evidenceId/verify", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.evidenceId);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  const local = await verifyCustodyChain(req.ws.workspaceId, ev.id);
  let onchain = [];
  let chainError = null;
  try {
    onchain = await chain.custodyCommitments(req.ws, ev.evidenceIdHash);
  } catch (e) {
    chainError = e.shortMessage || e.message;
  }
  const events = await M.CustodyEvent.find({ workspaceId: req.ws.workspaceId, evidenceId: ev.id }).sort({ seq: 1 });
  const localHashes = new Set(events.map((e) => toBytes32(e.eventHash).toLowerCase()));
  const onchainMatched = onchain.every((c) => localHashes.has(c.eventHash.toLowerCase()));
  res.json({
    evidenceId: ev.id,
    local,
    onchain: { count: onchain.length, commitments: onchain, allPresentLocally: onchainMatched, error: chainError },
    events: events.map(clean),
  });
}));

router.post("/events/:eventId/commit", wrap(async (req, res) => {
  const { txHash } = parse(z.object({ txHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/) }).strict(), req.body);
  const event = await M.CustodyEvent.findOne({ workspaceId: req.ws.workspaceId, id: req.params.eventId });
  if (!event) throw new HttpError(404, "Custody event not found", "NOT_FOUND");
  const ev = await getAuthorizedEvidence(req, event.evidenceId);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");

  const { receipt, logs } = await chain.receiptLogs(req.ws, txHash);
  if (!receipt || receipt.status !== 1) throw new HttpError(422, "Transaction not found or reverted", "CHAIN_NOT_CONFIRMED");
  const expHash = toBytes32(event.eventHash).toLowerCase();
  const match = logs.find(
    (l) => l.name === "CustodyEventCommitted" && l.args.evidenceId === ev.evidenceIdHash && l.args.eventHash.toLowerCase() === expHash
  );
  if (!match) throw new HttpError(422, "No matching CustodyEventCommitted log in transaction", "CHAIN_NOT_CONFIRMED");

  event.txHash = txHash.toLowerCase();
  await event.save();
  await audit(req, "CUSTODY_EVENT_COMMITTED", { resource: "custody_event", resourceId: event.id, details: { txHash: event.txHash } });
  res.json({ event: clean(event) });
}));

module.exports = router;
