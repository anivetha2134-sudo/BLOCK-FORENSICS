const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const chain = require("../../services/chain");
const { sha256Hex, toBytes32 } = require("../../services/crypto");
const { wrap, parse, HttpError, clean } = require("../../middleware");
const { audit, addCustody } = require("../../services/core");
const { getAuthorizedEvidence } = require("../../services/access");

const router = express.Router();

const PROCESS_NAMES = [
  "EVIDENCE_ACQUISITION",
  "HASH_CALCULATION",
  "EVIDENCE_ENCRYPTION",
  "EVIDENCE_PRESERVATION",
  "MALWARE_ANALYSIS",
  "MEMORY_ANALYSIS",
  "INTEGRITY_VERIFICATION",
  "EVIDENCE_TRANSFER",
];

function attestParams(ws, rec) {
  return {
    contractAddress: ws.contractAddress,
    chainId: ws.chainId,
    function: "attestProcess(bytes32 processId, bytes32 evidenceId, bytes32 inputHash, bytes32 outputHash, bytes32 processNameHash)",
    args: {
      processId: chain.idHash(rec.id),
      evidenceId: chain.idHash(rec.evidenceId),
      inputHash: toBytes32(rec.inputHash),
      outputHash: rec.outputHash && /^[0-9a-f]{64}$/i.test(rec.outputHash) ? toBytes32(rec.outputHash) : "0x" + "0".repeat(64),
      processNameHash: chain.idHash(rec.processName),
    },
  };
}

router.get("/", wrap(async (req, res) => {
  const q = parse(z.object({ evidenceId: z.string().optional() }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: req.user.id }).select("id");
    f.caseId = { $in: mine.map((c) => c.id) };
  }
  if (q.evidenceId) f.evidenceId = q.evidenceId;
  const items = await M.ProcessAttestation.find(f).sort({ executedAt: -1 }).limit(100);
  res.json({
    items: items.map((r) => ({ ...clean(r), registration: attestParams(req.ws, r) })),
  });
}));

router.post("/", wrap(async (req, res) => {
  const b = parse(z.object({
    evidenceId: z.string().min(1),
    processName: z.enum(PROCESS_NAMES),
    tool: z.string().trim().min(1).max(120),
    toolVersion: z.string().trim().max(60).default(""),
    inputHash: z.string().regex(/^[0-9a-fA-F]{64}$/, "inputHash must be 64 hex chars (SHA-256)").transform((s) => s.toLowerCase()),
    outputHash: z.string().regex(/^[0-9a-fA-F]{64}$/).transform((s) => s.toLowerCase()).optional(),
    notes: z.string().max(1000).default(""),
  }).strict(), req.body);

  const ev = await getAuthorizedEvidence(req, b.evidenceId);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");

  const rec = await M.ProcessAttestation.create({
    workspaceId: req.ws.workspaceId,
    evidenceId: ev.id,
    caseId: ev.caseId,
    processName: b.processName,
    tool: b.tool,
    toolVersion: b.toolVersion,
    investigatorId: req.user.id,
    investigatorWallet: req.user.wallet,
    inputHash: b.inputHash,
    outputHash: b.outputHash,
    status: "RECORDED",
    executedBy: "INVESTIGATOR_DECLARED",
    attestationHash: sha256Hex(`${ev.id}|${b.processName}|${b.inputHash}|${b.outputHash || ""}|${b.tool}`),
    notes: b.notes,
  });

  await addCustody(req.ws.workspaceId, ev, "PROCESS_ATTESTED", {
    actor: req.user,
    details: { processId: rec.id, processName: b.processName, tool: b.tool, executedBy: "INVESTIGATOR_DECLARED" },
  });
  await audit(req, "PROCESS_ATTESTED", { resource: "attestation", resourceId: rec.id, details: { evidenceId: ev.id, processName: b.processName } });
  res.status(201).json({ attestation: clean(rec), registration: attestParams(req.ws, rec) });
}));

router.post("/:id/commit", wrap(async (req, res) => {
  const { txHash } = parse(z.object({ txHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/) }).strict(), req.body);
  const rec = await M.ProcessAttestation.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!rec) throw new HttpError(404, "Attestation not found", "NOT_FOUND");
  const ev = await getAuthorizedEvidence(req, rec.evidenceId);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");

  const { receipt, logs } = await chain.receiptLogs(req.ws, txHash);
  if (!receipt || receipt.status !== 1) throw new HttpError(422, "Transaction not found or reverted", "CHAIN_NOT_CONFIRMED");
  const p = attestParams(req.ws, rec).args;
  const match = logs.find(
    (l) =>
      l.name === "ProcessAttested" &&
      l.args.processId === p.processId &&
      l.args.evidenceId === p.evidenceId &&
      l.args.inputHash.toLowerCase() === p.inputHash.toLowerCase()
  );
  if (!match) throw new HttpError(422, "No matching ProcessAttested log in transaction", "CHAIN_NOT_CONFIRMED");

  rec.txHash = txHash.toLowerCase();
  rec.status = "COMMITTED";
  await rec.save();
  await audit(req, "ATTESTATION_COMMITTED", { resource: "attestation", resourceId: rec.id, details: { txHash: rec.txHash } });
  res.json({ attestation: clean(rec) });
}));

module.exports = router;
