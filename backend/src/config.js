const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
require("dotenv").config({ path: process.env.BF_ENV_FILE || path.join(__dirname, "..", ".env") });

// All writable runtime data lives in BF_DATA_DIR (Electron sets this to app.getPath('userData')).
const dataDir = path.resolve(process.env.BF_DATA_DIR || path.join(__dirname, "..", "data"));
const dirs = {
  data: dataDir,
  uploads: path.join(dataDir, "uploads"),
  reports: path.join(dataDir, "reports"),
  logs: path.join(dataDir, "logs"),
  tmp: path.join(dataDir, "tmp"),
  keys: path.join(dataDir, "keys"),
  db: path.join(dataDir, "mongodb"),
  localIpfs: path.join(dataDir, "ipfs-local"),
};
for (const d of Object.values(dirs)) fs.mkdirSync(d, { recursive: true });

// Master key: from env, else generated once and stored in the data dir (never in source).
function loadMasterKey() {
  if (process.env.BF_MASTER_KEY) {
    const k = Buffer.from(process.env.BF_MASTER_KEY, "hex");
    if (k.length !== 32) throw new Error("BF_MASTER_KEY must be 64 hex chars (32 bytes)");
    return k;
  }
  const f = path.join(dirs.keys, "master.key");
  if (!fs.existsSync(f)) fs.writeFileSync(f, crypto.randomBytes(32).toString("hex"), { mode: 0o600 });
  return Buffer.from(fs.readFileSync(f, "utf8").trim(), "hex");
}
function loadJwtSecret() {
  if (process.env.BF_JWT_SECRET) return process.env.BF_JWT_SECRET;
  const f = path.join(dirs.keys, "jwt.secret");
  if (!fs.existsSync(f)) fs.writeFileSync(f, crypto.randomBytes(48).toString("hex"), { mode: 0o600 });
  return fs.readFileSync(f, "utf8").trim();
}

module.exports = {
  dirs,
  port: Number(process.env.PORT || 4000),
  mongoUri: process.env.MONGO_URI || "", // empty => embedded MongoDB persisted in dirs.db
  rpcUrl: process.env.RPC_URL || process.env.SEPOLIA_RPC_URL || "http://127.0.0.1:8545",
  expectedChainId: process.env.CHAIN_ID ? Number(process.env.CHAIN_ID) : null,
  networkName: process.env.NETWORK_NAME || "sepolia",
  pinataJwt: process.env.PINATA_JWT || "",
  pinataGateway: process.env.PINATA_GATEWAY || "https://gateway.pinata.cloud",
  aiServiceUrl: process.env.AI_SERVICE_URL || "http://127.0.0.1:8001",
  maxUploadBytes: Number(process.env.MAX_UPLOAD_MB || 100) * 1024 * 1024,
  corsOrigins: (process.env.CORS_ORIGINS || "http://localhost:5173,http://127.0.0.1:5173").split(","),
  staticDir: process.env.BF_STATIC_DIR ? path.resolve(process.env.BF_STATIC_DIR) : "", // built frontend served by backend (Electron/Render)
  cookieSecure: process.env.COOKIE_SECURE === "true",
  sessionHours: Number(process.env.SESSION_HOURS || 8),
  nonceTtlSec: Number(process.env.NONCE_TTL_SEC || 300),
  monitorIntervalMin: Number(process.env.MONITOR_INTERVAL_MIN || 60),
  masterKey: loadMasterKey(),
  jwtSecret: loadJwtSecret(),
  isTest: process.env.NODE_ENV === "test",
};
