const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const { wrap, parse, requireRole, HttpError, publicEvidence } = require("../../middleware");
const { audit, addCustody } = require("../../services/core");
const { getAuthorizedEvidence } = require("../../services/access");

const router = express.Router();

// Update non-cryptographic metadata; strictly blocked while evidence is frozen.
router.patch("/:id", wrap(async (req, res) => {
  const b = parse(z.object({
    category: z.string().trim().min(1).max(60).optional(),
    description: z.string().max(2000).optional(),
  }).strict(), req.body);

  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  if (ev.frozen) throw new HttpError(409, "Frozen evidence cannot be modified", "EVIDENCE_FROZEN");
  if (req.user.role === "INVESTIGATOR" && ev.custodianId !== req.user.id && ev.uploadedBy !== req.user.id) {
    throw new HttpError(403, "Only the custodian, uploader, or an Admin may edit metadata", "FORBIDDEN");
  }

  if (b.category !== undefined) ev.category = b.category;
  if (b.description !== undefined) ev.description = b.description;
  await ev.save();

  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_METADATA_UPDATED", { actor: req.user, details: b });
  await audit(req, "EVIDENCE_UPDATED", { resource: "evidence", resourceId: ev.id, details: Object.keys(b) });
  res.json({ evidence: publicEvidence(ev) });
}));

// Delete is strictly blocked for frozen or on-chain registered evidence. Custody history is preserved.
router.delete("/:id", requireRole("ADMIN"), wrap(async (req, res) => {
  const ev = await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  if (ev.frozen) throw new HttpError(409, "Frozen evidence cannot be deleted", "EVIDENCE_FROZEN");
  if (ev.status === "REGISTERED" || ev.txHash) {
    throw new HttpError(409, "Blockchain-registered evidence cannot be deleted", "EVIDENCE_REGISTERED");
  }
  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_DRAFT_DELETED", { actor: req.user, details: { fileName: ev.fileName } });
  await M.Evidence.deleteOne({ workspaceId: req.ws.workspaceId, id: ev.id });
  await audit(req, "EVIDENCE_DELETED", { resource: "evidence", resourceId: ev.id });
  res.json({ ok: true, id: ev.id });
}));

module.exports = router;
