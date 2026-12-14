const assert = require('node:assert/strict');
const { ethers } = require('hardhat');

describe('SecureXAuditLog', function () {
  it('records SHA-256 event hash, prevents duplicates, and verifies tampering', async function () {
    const Factory = await ethers.getContractFactory('SecureXAuditLog');
    const contract = await Factory.deploy();
    await contract.waitForDeployment();

    const eventId = 'evt_test_001';
    const eventHash = ethers.sha256(ethers.toUtf8Bytes('{"eventId":"evt_test_001","risk":91.2}'));

    const tx = await contract.recordSecurityEvent(eventId, eventHash);
    const receipt = await tx.wait();
    assert.ok(receipt.hash.startsWith('0x'));

    const [verified, exists, storedHash] = await contract.verifyEventHash(eventId, eventHash);
    assert.equal(verified, true);
    assert.equal(exists, true);
    assert.equal(storedHash, eventHash);

    // Tampered hash check
    const tamperedHash = ethers.sha256(ethers.toUtf8Bytes('{"eventId":"evt_test_001","risk":10.0}'));
    const [tamperVerified, tamperExists] = await contract.verifyEventHash(eventId, tamperedHash);
    assert.equal(tamperVerified, false);
    assert.equal(tamperExists, true);

    // Duplicate prevention check
    let duplicateRejected = false;
    try {
      await contract.recordSecurityEvent(eventId, eventHash);
    } catch (err) {
      duplicateRejected = String(err.message).includes('Duplicate security event record');
    }
    assert.equal(duplicateRejected, true);
  });
});
