const fs = require('node:fs');
const path = require('node:path');
const solc = require('solc');

function compileSecureXContract() {
  const contractPath = path.resolve(__dirname, '../contracts/SecureXAuditLog.sol');
  const source = fs.readFileSync(contractPath, 'utf8');

  const input = {
    language: 'Solidity',
    sources: {
      'SecureXAuditLog.sol': {
        content: source,
      },
    },
    settings: {
      optimizer: {
        enabled: true,
        runs: 200,
      },
      outputSelection: {
        '*': {
          '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'],
        },
      },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  if (output.errors) {
    const fatal = output.errors.filter((e) => e.severity === 'error');
    if (fatal.length > 0) {
      throw new Error(fatal.map((e) => e.formattedMessage).join('\n'));
    }
  }

  const compiled = output.contracts['SecureXAuditLog.sol'].SecureXAuditLog;
  const artifact = {
    contractName: 'SecureXAuditLog',
    compiler: solc.version(),
    abi: compiled.abi,
    bytecode: `0x${compiled.evm.bytecode.object}`,
    deployedBytecode: `0x${compiled.evm.deployedBytecode.object}`,
  };

  const outDir = path.resolve(__dirname, '../artifacts');
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, 'SecureXAuditLog.json');
  fs.writeFileSync(outPath, JSON.stringify(artifact, null, 2));
  return artifact;
}

if (require.main === module) {
  const artifact = compileSecureXContract();
  console.log(`Compiled ${artifact.contractName} with solc ${artifact.compiler} (${artifact.bytecode.length} hex chars)`);
}

module.exports = { compileSecureXContract };
