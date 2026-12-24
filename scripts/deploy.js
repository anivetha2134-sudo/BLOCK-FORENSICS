// Deploys one independent workspace contract. msg.sender (the signer) becomes the initial Admin.
const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  const label = process.env.WORKSPACE_LABEL || `workspace-${Date.now()}`;
  const workspaceId = hre.ethers.id(label + ":" + deployer.address);
  const F = await hre.ethers.getContractFactory("BlockForensics");
  const c = await F.deploy(workspaceId);
  await c.waitForDeployment();
  const address = await c.getAddress();
  const net = await hre.ethers.provider.getNetwork();
  const out = { address, workspaceId, initialAdmin: deployer.address, chainId: Number(net.chainId), network: hre.network.name, txHash: c.deploymentTransaction().hash };
  const dir = path.join(__dirname, "..", "deployments");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${hre.network.name}-${address}.json`), JSON.stringify(out, null, 2));
  console.log(out);
}
main().catch((e) => { console.error(e); process.exit(1); });
