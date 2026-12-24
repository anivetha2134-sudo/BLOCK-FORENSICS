const path = require("path");
const M = require("../models");
const cryptoSvc = require("./crypto");
const storage = require("./storage");
const chain = require("./chain");
const { HttpError, publicEvidence } = require("../middleware");
const { audit, raiseAlert, addCustody } = require("./core");

const MAGIC = [
  ["PDF", "25504446"], ["PNG", "89504e47"], ["JPEG", "ffd8ff"],
  ["ZIP/OOXML/APK/JAR", "504b0304"], ["GIF", "47494638"],
  ["PE executable", "4d5a"], ["ELF executable", "7f454c46"],
  ["gzip", "1f8b"], ["SQLite", "53514c69"], ["RAR", "52617221"], ["7z", "377abcaf"],
];

function analyzeBytes(buf, fileName, mime) {
  const head = buf.subarray(0, 16).toString("hex");
  const detected = (MAGIC.find(([, m]) => head.startsWith(m)) || [null])[0];
  const counts = new Array(256).fill(0);
  const sample = buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024));
  for (const b of sample) counts[b]++;
  let entropy = 0;
  for (const c of counts) if (c) { const p = c / sample.length; entropy -= p * Math.log2(p); }
  const ext = path.extname(fileName).toLowerCase().replace(".", "");
  const extMap = {
    pdf: "PDF", png: "PNG", jpg: "JPEG", jpeg: "JPEG", gif: "GIF",
    exe: "PE executable", dll: "PE executable", zip: "ZIP/OOXML/APK/JAR",
    docx: "ZIP/OOXML/APK/JAR", xlsx: "ZIP/OOXML/APK/JAR", apk: "ZIP/OOXML/APK/JAR",
    jar: "ZIP/OOXML/APK/JAR", gz: "gzip", db: "SQLite", sqlite: "SQLite", rar: "RAR", "7z": "7z",
  };
  const expected = extMap[ext];
  return {
    extension: ext,
    magicBytesHex: head.slice(0, 16),
    entropy: Number(entropy.toFixed(4)),
    detectedType: detected || "unknown/text",
    mimeDeclared: mime,
    extensionMismatch: !!(expected && detected && expected !== detected),
  };
}

const cleanName = (n) => path.basename(String(n || "file")).replace(/[^\w.\- ()]/g, "_").slice(0, 200) || "file";

const regParams = (ws, ev) => ({
  contractAddress: ws.contractAddress,
  chainId: ws.chainId,
  function: "registerEvidence(bytes32 evidenceId, bytes32 caseId, bytes32 sha256Hash, string cid)",
  args: { evidenceId: ev.evidenceIdHash, caseId: chain.idHash(ev.caseId), sha256Hash: cryptoSvc.toBytes32(ev.sha256), cid: ev.cid },
});

async function createEvidenceFromUpload(req, { caseDoc, file, category = "GENERAL", description = "", lineage = null }) {
  if (!file) throw new HttpError(400, "File is required", "NO_FILE");
  if (["CLOSED", "ARCHIVED"].includes(caseDoc.status)) throw new HttpError(409, "Case is closed/archived", "CASE_CLOSED");

  const buf = file.buffer;
  const fileName = cleanName(file.originalname);
  if (!buf.length) throw new HttpError(400, "Empty file", "EMPTY_FILE");
  if (buf.length > req.ws.settings.maxUploadMb * 1024 * 1024) throw new HttpError(413, "File exceeds workspace size limit", "TOO_LARGE");
  const ext = path.extname(fileName).toLowerCase().replace(".", "");
  const allowed = req.ws.settings.allowedExtensions || [];
  if (allowed.length && !allowed.includes(ext)) throw new HttpError(415, `File type .${ext} not allowed by workspace policy`, "TYPE_NOT_ALLOWED");

  const sha256 = cryptoSvc.sha256Hex(buf);
  if (await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, caseId: caseDoc.id, sha256 })) {
    throw new HttpError(409, "This file is already registered in the case", "DUPLICATE_EVIDENCE");
  }

  const id = M.uid("EV");
  const enc = cryptoSvc.encryptEvidence(req.ws.workspaceId, id, buf);
  const encryptedSha256 = cryptoSvc.sha256Hex(enc.encrypted);
  let stored;
  try {
    stored = await storage.put(enc.encrypted, `${id}.enc`);
  } catch (e) {
    await raiseAlert(req.ws.workspaceId, { category: "EVIDENCE_PRESERVATION_ISSUE", severity: "HIGH", description: `Storage upload failed for ${fileName}: ${e.message}`, caseId: caseDoc.id, actorId: req.user.id, source: "SYSTEM" });
    throw new HttpError(502, `Evidence storage failed: ${e.message}`, "STORAGE_FAILED");
  }

  const ev = await M.Evidence.create({
    workspaceId: req.ws.workspaceId, id, caseId: caseDoc.id, fileName, mimeType: file.mimetype, fileSize: buf.length,
    category, description, sha256, encryptedSha256, cid: stored.cid, storageProvider: stored.provider,
    crypto: enc.crypto, evidenceIdHash: chain.idHash(id), uploadedBy: req.user.id,
    uploadedByWallet: req.user.wallet, custodianId: req.user.id, status: "PENDING_CHAIN",
  });

  await M.EvidenceMetadata.create({ workspaceId: req.ws.workspaceId, evidenceId: id, ...analyzeBytes(buf, fileName, file.mimetype), computedAt: new Date() });

  const lin = await M.EvidenceLineage.create({
    workspaceId: req.ws.workspaceId,
    evidenceId: id,
    parentId: lineage?.parentId || null,
    relation: lineage?.relation || "ORIGINAL",
    operation: lineage?.operation || "ACQUISITION_UPLOAD",
    createdBy: req.user.id,
    notes: lineage?.notes || "",
  });

  const att = (processName, inputHash, outputHash, tool) =>
    M.ProcessAttestation.create({
      workspaceId: req.ws.workspaceId, evidenceId: id, caseId: caseDoc.id, processName, tool,
      toolVersion: "blockforensics-backend/1.0", investigatorId: req.user.id, investigatorWallet: req.user.wallet,
      inputHash, outputHash, executedBy: "PLATFORM",
      attestationHash: cryptoSvc.sha256Hex(`${id}|${processName}|${inputHash}|${outputHash}`),
    });
  await att("HASH_CALCULATION", sha256, sha256, "node:crypto SHA-256");
  await att("EVIDENCE_ENCRYPTION", sha256, encryptedSha256, "node:crypto AES-256-GCM");
  await att("EVIDENCE_PRESERVATION", encryptedSha256, stored.cid, stored.provider === "pinata" ? "Pinata IPFS" : "local content store");

  await addCustody(req.ws.workspaceId, ev, lineage ? "DERIVED_EVIDENCE_CREATED" : "EVIDENCE_CREATED", {
    actor: req.user, details: { fileName, sha256, parentId: lineage?.parentId || null, relation: lin.relation },
  });
  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_UPLOADED", {
    actor: req.user, details: { cid: stored.cid, provider: stored.provider, encryptedSha256 },
  });
  await audit(req, "EVIDENCE_UPLOADED", { resource: "evidence", resourceId: id, details: { caseId: caseDoc.id, sha256 } });

  return { evidence: publicEvidence(ev), lineage: lin, registration: regParams(req.ws, ev) };
}

module.exports = { createEvidenceFromUpload, analyzeBytes, cleanName, regParams };
