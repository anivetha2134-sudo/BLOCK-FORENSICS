const { app, BrowserWindow, dialog, shell } = require("electron");
const path = require("path");
const fs = require("fs");
const net = require("net");
const { spawn } = require("child_process");

let mainWindow = null;
let backendProc = null;
let backendPort = 4000;

function findFreePort(preferred) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", () => {
      const s2 = net.createServer();
      s2.listen(0, "127.0.0.1", () => {
        const p = s2.address().port;
        s2.close(() => resolve(p));
      });
    });
    srv.listen(preferred, "127.0.0.1", () => {
      srv.close(() => resolve(preferred));
    });
  });
}

function resolvePaths() {
  if (app.isPackaged) {
    return {
      backendDir: path.join(process.resourcesPath, "backend"),
      backendEntry: path.join(process.resourcesPath, "backend", "src", "server.js"),
      staticDir: path.join(process.resourcesPath, "frontend", "dist"),
    };
  }
  const root = path.join(__dirname, "..");
  return {
    backendDir: path.join(root, "backend"),
    backendEntry: path.join(root, "backend", "src", "server.js"),
    staticDir: path.join(root, "frontend", "dist"),
  };
}

async function waitForHealth(port, timeoutMs = 45000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/health`);
      if (res.ok) return true;
    } catch {
      // keep polling until ready
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("Backend server did not respond to health check within timeout.");
}

async function startBackend() {
  const userDataDir = app.getPath("userData");
  const logsDir = path.join(userDataDir, "logs");
  fs.mkdirSync(logsDir, { recursive: true });
  const envFile = path.join(userDataDir, ".env");

  const { backendDir, backendEntry, staticDir } = resolvePaths();
  backendPort = await findFreePort(4000);

  const logStream = fs.createWriteStream(path.join(logsDir, "backend.log"), { flags: "a" });
  logStream.write(`\n--- BlockForensics Desktop start ${new Date().toISOString()} on port ${backendPort} ---\n`);

  backendProc = spawn(process.execPath, [backendEntry], {
    cwd: backendDir,
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: "1",
      PORT: String(backendPort),
      BF_DATA_DIR: userDataDir,
      BF_STATIC_DIR: staticDir,
      BF_ENV_FILE: fs.existsSync(envFile) ? envFile : "",
      NODE_ENV: "production",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  backendProc.stdout.pipe(logStream);
  backendProc.stderr.pipe(logStream);
  backendProc.on("exit", (code) => {
    logStream.write(`Backend exited with code ${code}\n`);
  });

  await waitForHealth(backendPort);
}

function stopBackend() {
  if (backendProc && !backendProc.killed) {
    try {
      backendProc.kill("SIGTERM");
    } catch {
      // ignore
    }
    backendProc = null;
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 1024,
    minHeight: 680,
    backgroundColor: "#070b14",
    title: "BlockForensics",
    icon: path.join(__dirname, "assets", "icon.ico"),
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });

  mainWindow.loadURL(`http://127.0.0.1:${backendPort}`);
  mainWindow.on("closed", () => { mainWindow = null; });
}

app.whenReady().then(async () => {
  try {
    await startBackend();
    createWindow();
  } catch (err) {
    dialog.showErrorBox("BlockForensics Startup Error", err.message || String(err));
    stopBackend();
    app.quit();
  }
});

app.on("before-quit", stopBackend);
app.on("window-all-closed", () => {
  stopBackend();
  if (process.platform !== "darwin") app.quit();
});
