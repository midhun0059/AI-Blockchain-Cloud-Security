// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title SecureXAuditLog
 * @notice Immutable on-chain security event hash registry for SECUREX AI PRO.
 *         Stores event IDs alongside SHA-256 hashes of security event payloads
 *         to prevent duplicate logs and detect post-ingestion tampering.
 */
contract SecureXAuditLog {
    struct AuditRecord {
        string eventId;
        bytes32 eventHash;
        uint256 recordedAt;
        address recorder;
        bool exists;
    }

    address public owner;
    uint256 public totalEvents;
    mapping(bytes32 => AuditRecord) private records;

    event SecurityEventRecorded(
        bytes32 indexed eventKey,
        string eventId,
        bytes32 eventHash,
        uint256 recordedAt,
        address indexed recorder
    );

    constructor() {
        owner = msg.sender;
    }

    /**
     * @notice Record a new security event ID and its SHA-256 event hash on-chain.
     * @dev Rejects duplicate event IDs and zero hashes.
     */
    function recordSecurityEvent(string calldata eventId, bytes32 eventHash) external {
        require(bytes(eventId).length > 0, "Event ID cannot be empty");
        require(eventHash != bytes32(0), "Event hash cannot be zero");

        bytes32 eventKey = keccak256(abi.encodePacked(eventId));
        require(!records[eventKey].exists, "Duplicate security event record");

        records[eventKey] = AuditRecord({
            eventId: eventId,
            eventHash: eventHash,
            recordedAt: block.timestamp,
            recorder: msg.sender,
            exists: true
        });
        totalEvents += 1;

        emit SecurityEventRecorded(eventKey, eventId, eventHash, block.timestamp, msg.sender);
    }

    /**
     * @notice Verify a recomputed SHA-256 event hash against the immutable on-chain record.
     */
    function verifyEventHash(
        string calldata eventId,
        bytes32 recomputedHash
    )
        external
        view
        returns (
            bool verified,
            bool exists,
            bytes32 storedHash,
            uint256 recordedAt,
            address recorder
        )
    {
        bytes32 eventKey = keccak256(abi.encodePacked(eventId));
        AuditRecord storage rec = records[eventKey];
        if (!rec.exists) {
            return (false, false, bytes32(0), 0, address(0));
        }
        return (
            rec.eventHash == recomputedHash,
            true,
            rec.eventHash,
            rec.recordedAt,
            rec.recorder
        );
    }

    /**
     * @notice Fetch stored metadata for a recorded security event ID.
     */
    function getEventRecord(
        string calldata eventId
    )
        external
        view
        returns (
            bool exists,
            bytes32 eventHash,
            uint256 recordedAt,
            address recorder
        )
    {
        bytes32 eventKey = keccak256(abi.encodePacked(eventId));
        AuditRecord storage rec = records[eventKey];
        return (rec.exists, rec.eventHash, rec.recordedAt, rec.recorder);
    }
}
