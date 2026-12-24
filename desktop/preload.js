const { contextBridge } = require("electron");

contextBridge.exposeInMainWorld("blockforensicsDesktop", {
  platform: process.platform,
  isDesktop: true,
});
