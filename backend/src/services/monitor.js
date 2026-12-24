const M = require("../models");
const config = require("../config");
const { runWorkspaceCheck } = require("./preservation");
const { expireGrants } = require("./access");
const { expireApprovals } = require("./governance");

let timer = null;
let running = false;

async function tick() {
  if (running) return;
  running = true;
  try {
    const workspaces = await M.Workspace.find({ status: "ACTIVE" });
    for (const ws of workspaces) {
      await expireGrants(ws.workspaceId);
      await expireApprovals(ws.workspaceId);
      await runWorkspaceCheck(ws, "SCHEDULED");
    }
  } catch (e) {
    if (!config.isTest) console.error("Preservation monitor tick error:", e.message);
  } finally {
    running = false;
  }
}

function start() {
  if (config.isTest || timer) return;
  const ms = Math.max(5, config.monitorIntervalMin || 60) * 60 * 1000;
  timer = setInterval(tick, ms);
  timer.unref();
}

function stop() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

module.exports = { start, stop, tick };
