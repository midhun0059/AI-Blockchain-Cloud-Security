import crypto from 'node:crypto';
import express from 'express';
import { authenticate, isAdminUser, isOwnedByUser } from '../middleware/auth.js';
import { getClientIp } from '../middleware/rateLimiter.js';
import { inspectUploadBuffer, storeUploadSafely } from '../services/fileSecurityService.js';
import { ingestSecurityEvent } from '../services/adaptiveEngine.js';

export function createUploadsRouter(db, blockchainService) {
  const router = express.Router();

  router.get('/', authenticate, async (req, res, next) => {
    try {
      const { status, limit } = req.query;
      const requestedLimit = limit ? Math.min(Number(limit), 200) : 100;
      const uploads = await db.listFileUploads({
        status,
        limit: isAdminUser(req.user) ? requestedLimit : 200,
      });
      const scoped = isAdminUser(req.user)
        ? uploads
        : uploads.filter((u) => isOwnedByUser(u, req.user)).slice(0, requestedLimit);
      res.json({ uploads: scoped });
    } catch (err) {
      next(err);
    }
  });

  router.post('/', authenticate, async (req, res, next) => {
    try {
      const user = await db.findUserById(req.user.id);
      if (user?.flagged) {
        return res.status(403).json({
          error: 'Zero Trust CHALLENGE active: File uploads restricted for flagged account pending administrator review.',
          zeroTrustDecision: 'CHALLENGE',
        });
      }

      const { filename, mimeType, contentBase64, contentText } = req.body || {};
      if (!filename || (!contentBase64 && contentText === undefined)) {
        return res.status(400).json({ error: 'filename and contentBase64 (or contentText) are required' });
      }

      const buffer = contentBase64
        ? Buffer.from(String(contentBase64), 'base64')
        : Buffer.from(String(contentText), 'utf8');

      const inspection = inspectUploadBuffer({ filename, mimeType, buffer });
      const storedName = storeUploadSafely(buffer, inspection);

      const clientIp = req.body?.sourceIp || getClientIp(req);

      const eventOutcome = await ingestSecurityEvent(db, blockchainService, {
        userId: req.user.id,
        username: req.user.email,
        sourceIp: clientIp,
        authenticated: true,
        eventType: 'FILE_UPLOAD',
        scenario: `File Upload: ${inspection.safeOriginal}`,
        requestInfo: {
          method: 'POST',
          path: '/api/uploads',
          filename: inspection.safeOriginal,
          mimeType: inspection.mimeType,
          sizeBytes: inspection.sizeBytes,
          sha256: inspection.sha256Hash,
          userAgent: req.headers['user-agent'] || 'SecureX-Client',
        },
        deviceSignal: {
          userAgent: req.headers['user-agent'] || 'SecureX-Client',
          platform: req.headers['sec-ch-ua-platform'] || 'web',
          language: req.headers['accept-language'] || 'en-US',
          deviceToken: req.headers['x-device-id'] || '',
        },
        failed_login_attempts: 0,
        login_frequency_per_min: 3,
        unique_ips_for_user: 1,
        endpoint_access_rate: 22,
        unique_endpoints_accessed: 5,
        suspicious_payload_score: inspection.uploadRiskScore >= 0.7 ? 0.45 : 0.05,
        abnormal_file_upload_score: inspection.uploadRiskScore,
      });

      const uploadRecord = await db.createFileUpload({
        id: `upl_${crypto.randomUUID().slice(0, 8)}`,
        eventId: eventOutcome.event.id,
        userId: req.user.id,
        username: req.user.email,
        originalName: inspection.safeOriginal,
        storedName,
        mimeType: inspection.mimeType,
        sizeBytes: inspection.sizeBytes,
        sha256Hash: inspection.sha256Hash,
        sourceIp: clientIp,
        deviceId: eventOutcome.device.deviceId,
        uploadStatus: inspection.uploadStatus,
        riskScore: eventOutcome.event.riskScore,
        reason: inspection.reason,
        createdAt: new Date().toISOString(),
      });

      const statusCode = inspection.uploadStatus === 'BLOCKED' ? 422 : 201;
      return res.status(statusCode).json({
        upload: uploadRecord,
        event: eventOutcome.event,
        alert: eventOutcome.alert,
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
