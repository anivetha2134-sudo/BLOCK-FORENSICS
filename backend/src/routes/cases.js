const express = require("express");
const { z } = require("zod");
const M = require("../models");
const { wrap, parse, requireRole, HttpError, clean, publicEvidence } = require("../middleware");
const { audit, raiseAlert } = require("../services/core");
const { getAuthorizedCase } = require("../services/access");

const router = express.Router();
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const STATUSES = ["OPEN", "IN_PROGRESS", "ON_HOLD", "CLOSED", "ARCHIVED"];
const caseBody = z.object({
  title: z.string().trim().min(3).max(200),
  description: z.string().max(5000).optional(),
  category: z.string().trim().max(60).optional(),
  investigationStart: z.coerce.date().optional(),
  investigationEnd: z.coerce.date().optional(),
}).strict();

async function enrich(req, cases) {
  const userIds = [...new Set(cases.flatMap((c) => [c.createdBy, ...c.assignedInvestigators]))];
  const users = await M.User.find({ workspaceId: req.ws.workspaceId, id: { $in: userIds } });
  const map = Object.fromEntries(users.map((u) => [u.id, { id: u.id, wallet: u.wallet, displayName: u.displayName }]));
  const counts = await M.Evidence.aggregate([{ $match: { workspaceId: req.ws.workspaceId, caseId: { $in: cases.map((c) => c.id) } } }, { $group: { _id: "$caseId", n: { $sum: 1 } } }]);
  const cm = Object.fromEntries(counts.map((c) => [c._id, c.n]));
  return cases.map((c) => ({ ...clean(c), createdByUser: map[c.createdBy], assignedUsers: c.assignedInvestigators.map((i) => map[i]).filter(Boolean), evidenceCount: cm[c.id] || 0 }));
}

router.get("/", wrap(async (req, res) => {
  const q = parse(z.object({ status: z.enum(STATUSES).optional(), category: z.string().max(60).optional(), q: z.string().max(100).optional(), page: z.coerce.number().int().min(1).default(1), limit: z.coerce.number().int().min(1).max(100).default(25) }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") f.assignedInvestigators = req.user.id;
  if (q.status) f.status = q.status;
  if (q.category) f.category = q.category;
  if (q.q) { const r = new RegExp(escapeRe(q.q), "i"); f.$or = [{ title: r }, { description: r }, { id: r }]; }
  const [items, total] = await Promise.all([M.Case.find(f).sort({ updatedAt: -1 }).skip((q.page - 1) * q.limit).limit(q.limit), M.Case.countDocuments(f)]);
  res.json({ items: await enrich(req, items), total, page: q.page });
}));

router.post("/", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(caseBody, req.body);
  const c = await M.Case.create({ ...b, workspaceId: req.ws.workspaceId, createdBy: req.user.id, investigationStart: b.investigationStart || new Date() });
  await audit(req, "CASE_CREATED", { resource: "case", resourceId: c.id });
  res.status(201).json((await enrich(req, [c]))[0]);
}));

router.get("/:id", wrap(async (req, res) => {
  const c = await getAuthorizedCase(req, req.params.id);
  if (!c) throw new HttpError(404, "Case not found", "NOT_FOUND");
  const ev = await M.Evidence.find({ workspaceId: req.ws.workspaceId, caseId: c.id }).sort({ createdAt: -1 });
  res.json({ ...(await enrich(req, [c]))[0], evidence: ev.map(publicEvidence) });
}));

router.patch("/:id", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(caseBody.partial(), req.body);
  const c = await M.Case.findOneAndUpdate({ workspaceId: req.ws.workspaceId, id: req.params.id }, { $set: b }, { new: true });
  if (!c) throw new HttpError(404, "Case not found", "NOT_FOUND");
  await audit(req, "CASE_UPDATED", { resource: "case", resourceId: c.id, details: Object.keys(b) });
  res.json((await enrich(req, [c]))[0]);
}));

router.post("/:id/status", requireRole("ADMIN"), wrap(async (req, res) => {
  const { status } = parse(z.object({ status: z.enum(STATUSES) }), req.body);
  const set = { status };
  if (["CLOSED", "ARCHIVED"].includes(status)) set.investigationEnd = new Date();
  const c = await M.Case.findOneAndUpdate({ workspaceId: req.ws.workspaceId, id: req.params.id }, { $set: set }, { new: true });
  if (!c) throw new HttpError(404, "Case not found", "NOT_FOUND");
  await audit(req, "CASE_STATUS_CHANGED", { resource: "case", resourceId: c.id, details: { status } });
  res.json((await enrich(req, [c]))[0]);
}));

router.post("/:id/assign", requireRole("ADMIN"), wrap(async (req, res) => {
  const { investigatorIds } = parse(z.object({ investigatorIds: z.array(z.string()).min(1).max(50) }), req.body);
  // Only ACTIVE investigators of THIS workspace may be assigned.
  const valid = await M.User.find({ workspaceId: req.ws.workspaceId, role: "INVESTIGATOR", status: "ACTIVE", id: { $in: investigatorIds } });
  if (valid.length !== new Set(investigatorIds).size) throw new HttpError(400, "One or more investigators are invalid, inactive or belong to another workspace", "BAD_INVESTIGATOR");
  const c = await M.Case.findOneAndUpdate({ workspaceId: req.ws.workspaceId, id: req.params.id }, { $addToSet: { assignedInvestigators: { $each: valid.map((v) => v.id) } } }, { new: true });
  if (!c) throw new HttpError(404, "Case not found", "NOT_FOUND");
  await M.Notification.insertMany(valid.map((v) => ({ workspaceId: req.ws.workspaceId, userId: v.id, title: "Case assigned", message: `You were assigned to case ${c.title}`, type: "ASSIGNMENT", link: `/cases/${c.id}` })));
  await audit(req, "CASE_ASSIGNED", { resource: "case", resourceId: c.id, details: { investigatorIds: valid.map((v) => v.id) } });
  res.json((await enrich(req, [c]))[0]);
}));

router.delete("/:id/assign/:userId", requireRole("ADMIN"), wrap(async (req, res) => {
  const c = await M.Case.findOneAndUpdate({ workspaceId: req.ws.workspaceId, id: req.params.id }, { $pull: { assignedInvestigators: req.params.userId } }, { new: true });
  if (!c) throw new HttpError(404, "Case not found", "NOT_FOUND");
  await audit(req, "CASE_UNASSIGNED", { resource: "case", resourceId: c.id, details: { userId: req.params.userId } });
  res.json((await enrich(req, [c]))[0]);
}));

module.exports = router;
