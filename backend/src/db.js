const mongoose = require("mongoose");
const config = require("./config");

let memServer = null;

async function connect() {
  let uri = config.mongoUri;
  if (!uri) {
    // Embedded MongoDB with a persistent dbPath in the user-data directory (desktop / no external DB).
    const { MongoMemoryServer } = require("mongodb-memory-server");
    memServer = await MongoMemoryServer.create({
      instance: { dbPath: config.isTest ? undefined : config.dirs.db, storageEngine: config.isTest ? "ephemeralForTest" : "wiredTiger" },
    });
    uri = memServer.getUri("blockforensics");
  }
  await mongoose.connect(uri);
  await Promise.all(Object.values(mongoose.models).map((m) => m.init()));
  return uri;
}
async function disconnect() {
  await mongoose.disconnect();
  if (memServer) await memServer.stop();
}
module.exports = { connect, disconnect };
