import { BrowserProvider, Contract, ContractFactory, id as ethersId } from "ethers";
import artifact from "./abi/BlockForensics.json";

export function hasMetaMask() {
  return typeof window !== "undefined" && !!window.ethereum;
}

export async function connectWallet() {
  if (!hasMetaMask()) throw new Error("MetaMask is not installed in this browser.");
  const provider = new BrowserProvider(window.ethereum);
  const accounts = await provider.send("eth_requestAccounts", []);
  if (!accounts || !accounts.length) throw new Error("No wallet account selected.");
  const signer = await provider.getSigner();
  const network = await provider.getNetwork();
  return {
    address: accounts[0].toLowerCase(),
    chainId: Number(network.chainId),
    provider,
    signer,
  };
}

export async function signText(message) {
  const { signer, address } = await connectWallet();
  const signature = await signer.signMessage(message);
  return { address, signature };
}

export async function switchToSepolia() {
  if (!hasMetaMask()) throw new Error("MetaMask is not installed in this browser.");
  try {
    await window.ethereum.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: "0xaa36a7" }],
    });
  } catch (err) {
    if (err.code === 4902) {
      await window.ethereum.request({
        method: "wallet_addEthereumChain",
        params: [{
          chainId: "0xaa36a7",
          chainName: "Sepolia",
          nativeCurrency: { name: "SepoliaETH", symbol: "ETH", decimals: 18 },
          rpcUrls: ["https://rpc.sepolia.org"],
          blockExplorerUrls: ["https://sepolia.etherscan.io"],
        }],
      });
    } else {
      throw err;
    }
  }
  return connectWallet();
}

export async function deployWorkspaceContract(workspaceLabel) {
  const current = await connectWallet();
  if (current.chainId === 1) {
    await switchToSepolia();
  }
  const { signer, address, chainId } = await connectWallet();
  const workspaceId = ethersId(`${workspaceLabel}:${address}:${Date.now()}`);
  const factory = new ContractFactory(artifact.abi, artifact.bytecode, signer);
  const contract = await factory.deploy(workspaceId);
  const tx = contract.deploymentTransaction();
  await contract.waitForDeployment();
  const contractAddress = await contract.getAddress();
  return {
    contractAddress: contractAddress.toLowerCase(),
    workspaceId,
    deploymentTx: tx?.hash,
    deployer: address,
    chainId,
  };
}

export async function sendContractTx(contractAddress, method, args) {
  const { signer } = await connectWallet();
  const contract = new Contract(contractAddress, artifact.abi, signer);
  const tx = await contract[method](...args);
  const receipt = await tx.wait();
  return { txHash: tx.hash, blockNumber: receipt.blockNumber };
}

export function hashString(str) {
  return ethersId(String(str));
}
