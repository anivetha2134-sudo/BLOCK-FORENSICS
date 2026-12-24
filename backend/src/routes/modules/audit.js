const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const { wrap, parse, requireRole, clean } = require("../../middleware");

const router = express.Router();

router.get("/", requireRole("ADMIN"), wrap(async (req, res) => {
  const q = parse(z.object({
    action: z.string().optional(),
    actorId: z.string().optional(),
    outcome: z.string().optional(),
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(50),
  }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (q.action) f.action = q.action;
  if (q.actorId) f.actorId = q.actorId;
  if (q.outcome) f.outcome = q.outcome;
  const [items, total] = await Promise.all([
    M.AuditLog.find(f).sort({ createdAt: -1 }).skip((q.page - 1) * q.limit).limit(q.limit),
    M.AuditLog.countDocuments(f),
  ]);
  res.json({ items: items.map(clean), total, page: q.page });
}));

module.exports = router;
