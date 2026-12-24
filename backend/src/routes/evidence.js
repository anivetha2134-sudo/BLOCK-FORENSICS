const express = require("express");
const path = require("path");
const multer = require("multer");
const { z } = require("zod");
const config = require("../config");
const M = require("../models");
const cryptoSvc = require("../services/crypto");
const storage = require("../services/storage");
const chain = require("../services/chain");
const { wrap, parse, HttpError, publicEvidence, clean } = require("../middleware");
const { audit, raiseAlert, addCustody, verifyCustodyChain, notifyAdmins } = require("../services/core");
const { getAuthorizedCase, getAuthorizedEvidence, canAccessContent } = require("../services/access");
const { verifyEvidence } = require("../services/verify");

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: config.maxUploadBytes, files: 1 } });
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const MAGIC = [["PDF", "25504446"], ["PNG", "89504e47"], ["JPEG", "ffd8ff"], ["ZIP/OOXML/APK/JAR", "504b0304"], ["GIF", "47494638"], ["PE executable", "4d5a"], ["ELF executable", "7f454c46"], ["gzip", "1f8b"], ["SQLite", "53514c69"], ["RAR", "52617221"], ["7z", "377abcaf"]];
function analyzeBytes(buf, fileName, mime) {
  const head = buf.subarray(0, 16).toString("hex");
  const detected = (MAGIC.find(([, m]) => head.startsWith(m)) || [null])[0];
  const counts = new Array(256).fill(0);
  const sample = buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024));
  for (const b of sample) counts[b]++;
  let entropy = 0;
  for (const c of counts) if (c) { const p = c / sample.length; entropy -= p * Math.log2(p); }
  const ext = path.extname(fileName).toLowerCase().replace(".", "");
  const extMap = { pdf: "PDF", png: "PNG", jpg: "JPEG", jpeg: "JPEG", gif: "GIF", exe: "PE executable", dll: "PE executable", zip: "ZIP/OOXML/APK/JAR", docx: "ZIP/OOXML/APK/JAR", xlsx: "ZIP/OOXML/APK/JAR", apk: "ZIP/OOXML/APK/JAR", jar: "ZIP/OOXML/APK/JAR", gz: "gzip", db: "SQLite", sqlite: "SQLite", rar: "RAR", "7z": "7z" };
  const expected = extMap[ext];
  return { extension: ext, magicBytesHex: head.slice(0, 16), entropy: Number(entropy.toFixed(4)), detectedType: detected || "unknown/text", mimeDeclared: mime, extensionMismatch: !!(expected && detected && expected !== detected) };
}
const cleanName = (n) => path.basename(String(n || "file")).replace(/[^\w.\- ()]/g, "_").slice(0, 200) || "file";

async function deny(req, ev, reason) {
  await audit(req, "EVIDENCE_ACCESS_DENIED", { resource: "evidence", resourceId: ev.id, outcome: "DENIED", details: { reason } });
  const expired = reason === "ACCESS_EXPIRED";
  await raiseAlert(req.ws.workspaceId, { category: expired ? "EXPIRED_ACCESS_USAGE" : "UNAUTHORIZED_ACCESS", severity: expired ? "HIGH" : "MEDIUM", description: `${req.user.wallet} attempted content access to ${ev.fileName} (${reason})`, evidenceId: ev.id, caseId: ev.caseId, actorId: req.user.id, actorWallet: req.user.wallet });
  throw new HttpError(403, expired ? "Temporary access has expired" : "Access to evidence content denied", reason);
}

const regParams = (ws, ev) => ({
  contractAddress: ws.contractAddress, chainId: ws.chainId,
  function: "registerEvidence(bytes32 evidenceId, bytes32 caseId, bytes32 sha256Hash, string cid)",
  args: { evidenceId: ev.evidenceIdHash, caseId: chain.idHash(ev.caseId), sha256Hash: cryptoSvc.toBytes32(ev.sha256), cid: ev.cid },
});

// ---- list / search / filter ----
router.get("/", wrap(async (req, res) => {
  const q = parse(z.object({ caseId: z.string().optional(), status: z.string().optional(), integrity: z.enum(["PENDING", "INTACT", "COMPROMISED", "VERIFICATION_FAILED"]).optional(), category: z.string().max(60).optional(), q: z.string().max(100).optional(), page: z.coerce.number().int().min(1).default(1), limit: z.coerce.number().int().min(1).max(100).default(25) }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: req.user.id }).select("id");
    f.caseId = { $in: mine.map((c) => c.id) };
    if (q.caseId) f.caseId = mine.some((c) => c.id === q.caseId) ? q.caseId : { $in: [] };
  } else if (q.caseId) f.caseId = q.caseId;
  for (const k of ["status", "integrity", "category"]) if (q[k]) f[k] = q[k];
  if (q.q) { const r = new RegExp(escapeRe(q.q), "i"); f.$or = [{ fileName: r }, { id: r }, { sha256: r }, { cid: r }, { description: r }]; }
  const [items, total] = await Promise.all([M.Evidence.find(f).sort({ createdAt: -1 }).skip((q.page - 1) * q.limit).limit(q.limit), M.Evidence.countDocuments(f)]);
  res.json({ items: items.map(publicEvidence), total, page: q.page });
}));

// ---- upload (steps 1-8: validate, hash, encrypt, store, prepare chain registration) ----
router.post("/", upload.single("file"), wrap(async (req, res) => {
  const b = parse(z.object({ caseId: z.string().min(1), category: z.string().max(60).default("GENERAL"), description: z.string().max(2000).default("") }), req.body);
  if (!req.file) throw new HttpError(400, "File is required", "NO_FILE");
  const c = await getAuthorizedCase(req, b.caseId);
  if (!c) throw new HttpError(404, "Case not found", "NOT_FOUND");
  if (["CLOSED", "ARCHIVED"].includes(c.status)) throw new HttpError(409, "Case is closed/archived", "CASE_CLOSED");
  if (req.user.role === "INVESTIGATOR") {
    const prof = await M.Investigator.findOne({ workspaceId: req.ws.workspaceId, userId: req.user.id });
    if (!prof || prof.status !== "ACTIVE" || !prof.permissions.includes("UPLOAD")) throw new HttpError(403, "Upload permission required", "FORBIDDEN");
  }
  const buf = req.file.buffer;
  const fileName = cleanName(req.file.originalname);
  if (!buf.length) throw new HttpError(400, "Empty file", "EMPTY_FILE");
  if (buf.length > req.ws.settings.maxUploadMb * 1024 * 1024) throw new HttpError(413, "File exceeds workspace size limit", "TOO_LARGE");
  const ext = path.extname(fileName).toLowerCase().replace(".", "");
  const allowed = req.ws.settings.allowedExtensions;
  if (allowed.length && !allowed.includes(ext)) throw new HttpError(415, `File type .${ext} not allowed by workspace policy`, "TYPE_NOT_ALLOWED");

  const sha256 = cryptoSvc.sha256Hex(buf);
  if (await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, caseId: c.id, sha256 })) throw new HttpError(409, "This file is already registered in the case", "DUPLICATE_EVIDENCE");

  const id = M.uid("EV");
  const enc = cryptoSvc.encryptEvidence(req.ws.workspaceId, id, buf);
  const encryptedSha256 = cryptoSvc.sha256Hex(enc.encrypted);
  let stored;
  try { stored = await storage.put(enc.encrypted, `${id}.enc`); }
  catch (e) {
    await raiseAlert(req.ws.workspaceId, { category: "EVIDENCE_PRESERVATION_ISSUE", severity: "HIGH", description: `Storage upload failed for ${fileName}: ${e.message}`, caseId: c.id, actorId: req.user.id, source: "SYSTEM" });
    throw new HttpError(502, `Evidence storage failed: ${e.message}`, "STORAGE_FAILED");
  }
  const ev = await M.Evidence.create({
    workspaceId: req.ws.workspaceId, id, caseId: c.id, fileName, mimeType: req.file.mimetype, fileSize: buf.length, category: b.category, description: b.description,
    sha256, encryptedSha256, cid: stored.cid, storageProvider: stored.provider, crypto: enc.crypto, evidenceIdHash: chain.idHash(id),
    uploadedBy: req.user.id, uploadedByWallet: req.user.wallet, custodianId: req.user.id, status: "PENDING_CHAIN",
  });
  await M.EvidenceMetadata.create({ workspaceId: req.ws.workspaceId, evidenceId: id, ...analyzeBytes(buf, fileName, req.file.mimetype), computedAt: new Date() });
  await M.EvidenceLineage.create({ workspaceId: req.ws.workspaceId, evidenceId: id, relation: "ORIGINAL", operation: "ACQUISITION_UPLOAD", createdBy: req.user.id });
  // Platform-executed processes (these really ran in this request)
  const att = (processName, inputHash, outputHash, tool) => M.ProcessAttestation.create({ workspaceId: req.ws.workspaceId, evidenceId: id, caseId: c.id, processName, tool, toolVersion: "blockforensics-backend/1.0", investigatorId: req.user.id, investigatorWallet: req.user.wallet, inputHash, outputHash, executedBy: "PLATFORM", attestationHash: cryptoSvc.sha256Hex(`${id}|${processName}|${inputHash}|${outputHash}`) });
  await att("HASH_CALCULATION", sha256, sha256, "node:crypto SHA-256");
  await att("EVIDENCE_ENCRYPTION", sha256, encryptedSha256, "node:crypto AES-256-GCM");
  await att("EVIDENCE_PRESERVATION", encryptedSha256, stored.cid, stored.provider === "pinata" ? "Pinata IPFS" : "local content store");
  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_CREATED", { actor: req.user, details: { fileName, sha256 } });
  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_UPLOADED", { actor: req.user, details: { cid: stored.cid, provider: stored.provider, encryptedSha256 } });
  await audit(req, "EVIDENCE_UPLOADED", { resource: "evidence", resourceId: id, details: { caseId: c.id, sha256 } });
  res.status(201).json({ evidence: publicEvidence(ev), registration: regParams(req.ws, ev), message: "Encrypted and stored. Sign the registration transaction with your wallet, then confirm it. Evidence is NOT registered until the on-chain transaction is confirmed." });
}));

// ---- confirm on-chain registration (server verifies the real transaction) ----
router.post("/:id/confirm-registration", wrap(async (req, res) => {
  const { txHash } = parse(z.object({ txHash: z.string() }), req.body);
  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  if (ev.status !== "PENDING_CHAIN") throw new HttpError(409, "Evidence already registered", "ALREADY_REGISTERED");
  if (await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, txHash: txHash.toLowerCase() })) throw new HttpError(409, "Transaction already used", "TX_REUSED");
  let info;
  try {
    info = await chain.confirmRegistration(req.ws, txHash, { evidenceIdHash: ev.evidenceIdHash, sha256Bytes32: cryptoSvc.toBytes32(ev.sha256), cid: ev.cid, caseIdHash: chain.idHash(ev.caseId) });
    if (info.registrant !== req.user.wallet) throw new Error("Transaction was not sent by the authenticated wallet");
  } catch (e) {
    await raiseAlert(req.ws.workspaceId, { category: "BLOCKCHAIN_REGISTRATION_FAILURE", severity: "HIGH", description: `Registration of ${ev.fileName} failed: ${e.shortMessage || e.message}`, evidenceId: ev.id, caseId: ev.caseId, actorId: req.user.id, actorWallet: req.user.wallet, source: "SYSTEM" });
    await audit(req, "EVIDENCE_REGISTRATION_FAILED", { resource: "evidence", resourceId: ev.id, outcome: "FAILED", details: { error: e.message } });
    throw new HttpError(422, `Blockchain registration not confirmed: ${e.shortMessage || e.message}`, "CHAIN_NOT_CONFIRMED");
  }
  ev.txHash = txHash.toLowerCase(); ev.blockNumber = info.blockNumber; ev.chainTimestamp = info.timestamp; ev.status = "REGISTERED";
  await ev.save();
  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_REGISTERED", { actor: req.user, details: { blockNumber: info.blockNumber }, txHash: ev.txHash });
  await audit(req, "EVIDENCE_REGISTERED", { resource: "evidence", resourceId: ev.id, details: { txHash: ev.txHash } });
  res.json({ evidence: publicEvidence(ev) });
}));

router.get("/:id/registration-params", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  res.json(regParams(req.ws, ev));
}));

// ---- detail ----
router.get("/:id", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) {
    if (req.user.role === "INVESTIGATOR" && (await M.Evidence.exists({ workspaceId: req.ws.workspaceId, id: String(req.params.id) }))) {
      await audit(req, "EVIDENCE_ACCESS_DENIED", { resource: "evidence", resourceId: String(req.params.id), outcome: "DENIED", details: { reason: "NOT_ASSIGNED" } });
      await raiseAlert(req.ws.workspaceId, { category: "UNAUTHORIZED_ACCESS", severity: "MEDIUM", description: `${req.user.wallet} requested unassigned evidence ${req.params.id}`, evidenceId: String(req.params.id), actorId: req.user.id, actorWallet: req.user.wallet });
    }
    throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  }
  const [metadata, lineage, verifications, custody, freezes, uploader] = await Promise.all([
    M.EvidenceMetadata.findOne({ workspaceId: req.ws.workspaceId, evidenceId: ev.id }),
    M.EvidenceLineage.find({ workspaceId: req.ws.workspaceId, evidenceId: ev.id }),
    M.Verification.find({ workspaceId: req.ws.workspaceId, evidenceId: ev.id }).sort({ verifiedAt: -1 }).limit(10),
    M.CustodyEvent.find({ workspaceId: req.ws.workspaceId, evidenceId: ev.id }).sort({ seq: 1 }),
    M.FreezeRecord.find({ workspaceId: req.ws.workspaceId, evidenceId: ev.id }).sort({ frozenAt: -1 }),
    M.User.findOne({ workspaceId: req.ws.workspaceId, id: ev.uploadedBy }),
  ]);
  const content = await canAccessContent(req, ev);
  res.json({
    evidence: publicEvidence(ev), uploadedByUser: uploader && { id: uploader.id, wallet: uploader.wallet, displayName: uploader.displayName },
    metadata: metadata && clean(metadata), lineage: lineage.map(clean), verifications: verifications.map(clean), custody: custody.map(clean), freezes: freezes.map(clean),
    contentAccess: { allowed: content.ok, reason: content.reason || null }, chain: { contractAddress: req.ws.contractAddress, chainId: req.ws.chainId, networkName: req.ws.networkName },
  });
}));

// ---- verify integrity ----
router.post("/:id/verify", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  const acc = await canAccessContent(req, ev);
  if (!acc.ok) await deny(req, ev, acc.reason);
  const v = await verifyEvidence(req.ws, ev, req.user);
  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_VERIFIED", { actor: req.user, details: { result: v.result } });
  await audit(req, "EVIDENCE_VERIFIED", { resource: "evidence", resourceId: ev.id, details: { result: v.result } });
  res.json({ verification: clean(v) });
}));

// ---- authorized decrypted download ----
router.get("/:id/download", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  const acc = await canAccessContent(req, ev);
  if (!acc.ok) await deny(req, ev, acc.reason);
  let plain;
  try {
    const enc = await storage.get(ev.cid, ev.storageProvider);
    if (cryptoSvc.sha256Hex(enc) !== ev.encryptedSha256) throw new Error("Encrypted object hash mismatch");
    plain = cryptoSvc.decryptEvidence(req.ws.workspaceId, ev.id, enc, ev.crypto);
    if (cryptoSvc.sha256Hex(plain) !== ev.sha256) throw new Error("Recovered file hash mismatch");
  } catch (e) {
    await raiseAlert(req.ws.workspaceId, { category: "INTEGRITY_MISMATCH", severity: "CRITICAL", description: `Download of ${ev.fileName} failed integrity checks: ${e.message}`, evidenceId: ev.id, caseId: ev.caseId, source: "SYSTEM" });
    throw new HttpError(422, `Evidence could not be recovered intact: ${e.message}`, "INTEGRITY_FAILURE");
  }
  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_ACCESSED", { actor: req.user, details: { via: "download" } });
  await audit(req, "EVIDENCE_DOWNLOADED", { resource: "evidence", resourceId: ev.id });
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Disposition", `attachment; filename="${encodeURIComponent(ev.fileName)}"`);
  res.setHeader("X-Content-SHA256", ev.sha256);
  res.send(plain);
}));

// ---- custody chain (read + verify) ----
router.get("/:id/custody", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.id);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  const events = await M.CustodyEvent.find({ workspaceId: req.ws.workspaceId, evidenceId: ev.id }).sort({ seq: 1 });
  res.json({ events: events.map(clean), integrity: await verifyCustodyChain(req.ws.workspaceId, ev.id) });
}));

module.exports = router;
