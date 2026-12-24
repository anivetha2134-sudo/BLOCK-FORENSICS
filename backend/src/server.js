const config = require("./config");
const db = require("./db");
const { createApp } = require("./app");

async function start() {
  await db.connect();
  const app = createApp();
  const host = process.env.HOST || "127.0.0.1";
  const server = app.listen(config.port, host, () => console.log(`BlockForensics backend listening on http://${host}:${config.port}`));
  let monitor;
  try { monitor = require("./services/monitor"); monitor.start && monitor.start(); } catch (e) { if (e.code !== "MODULE_NOT_FOUND") throw e; }
  const shutdown = async () => { try { monitor?.stop && monitor.stop(); server.close(); await db.disconnect(); } finally { process.exit(0); } };
  process.on("SIGINT", shutdown); process.on("SIGTERM", shutdown);
  process.on("message", (m) => { if (m === "shutdown") shutdown(); });
  return server;
}
if (require.main === module) start().catch((e) => { console.error("Fatal:", e); process.exit(1); });
module.exports = { start };
