const express = require("express");
const M = require("../../models");
const { wrap, HttpError, clean } = require("../../middleware");

const router = express.Router();

router.get("/", wrap(async (req, res) => {
  const items = await M.Notification.find({ workspaceId: req.ws.workspaceId, userId: req.user.id }).sort({ createdAt: -1 }).limit(50);
  const unreadCount = await M.Notification.countDocuments({ workspaceId: req.ws.workspaceId, userId: req.user.id, read: false });
  res.json({ items: items.map(clean), unreadCount });
}));

router.post("/:id/read", wrap(async (req, res) => {
  const n = await M.Notification.findOneAndUpdate(
    { workspaceId: req.ws.workspaceId, userId: req.user.id, id: req.params.id },
    { $set: { read: true } },
    { new: true }
  );
  if (!n) throw new HttpError(404, "Notification not found", "NOT_FOUND");
  res.json(clean(n));
}));

router.post("/read-all", wrap(async (req, res) => {
  await M.Notification.updateMany({ workspaceId: req.ws.workspaceId, userId: req.user.id, read: false }, { $set: { read: true } });
  res.json({ ok: true });
}));

module.exports = router;
