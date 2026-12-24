const crypto = require("crypto");
const { masterKey } = require("../config");

const sha256Hex = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

// Workspace key = HKDF(master, salt=workspaceId). Different workspaces can never decrypt each other's DEKs.
function workspaceKey(workspaceId) {
  return Buffer.from(crypto.hkdfSync("sha256", masterKey, Buffer.from(workspaceId), Buffer.from("blockforensics-dek-wrap-v1"), 32));
}

function gcmEncrypt(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  if (aad) c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { iv, tag: c.getAuthTag(), ct };
}
function gcmDecrypt(key, iv, tag, ct, aad) {
  const d = crypto.createDecipheriv("aes-256-gcm", key, iv);
  if (aad) d.setAAD(Buffer.from(aad));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

/** Encrypts a file with a fresh random DEK (AES-256-GCM); DEK is wrapped under the workspace key. */
function encryptEvidence(workspaceId, evidenceId, plaintext) {
  const dek = crypto.randomBytes(32);
  const f = gcmEncrypt(dek, plaintext, evidenceId);
  const w = gcmEncrypt(workspaceKey(workspaceId), dek, `dek:${evidenceId}`);
  return {
    encrypted: f.ct,
    crypto: {
      alg: "AES-256-GCM", fileIv: f.iv.toString("hex"), fileTag: f.tag.toString("hex"),
      dekIv: w.iv.toString("hex"), dekTag: w.tag.toString("hex"), dekWrapped: w.ct.toString("hex"),
    },
  };
}
function decryptEvidence(workspaceId, evidenceId, encrypted, c) {
  const dek = gcmDecrypt(workspaceKey(workspaceId), Buffer.from(c.dekIv, "hex"), Buffer.from(c.dekTag, "hex"), Buffer.from(c.dekWrapped, "hex"), `dek:${evidenceId}`);
  return gcmDecrypt(dek, Buffer.from(c.fileIv, "hex"), Buffer.from(c.fileTag, "hex"), encrypted, evidenceId);
}

const canonical = (o) => JSON.stringify(o, Object.keys(o).sort());
const toBytes32 = (hex) => "0x" + hex.replace(/^0x/, "").padStart(64, "0");

module.exports = { sha256Hex, encryptEvidence, decryptEvidence, canonical, toBytes32 };
