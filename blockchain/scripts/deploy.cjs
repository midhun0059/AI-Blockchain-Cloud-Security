const hre = require('hardhat');

async function main() {
  const Factory = await hre.ethers.getContractFactory('SecureXAuditLog');
  const contract = await Factory.deploy();
  await contract.waitForDeployment();
  const address = await contract.getAddress();
  console.log('SecureXAuditLog deployed to:', address);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
