import { config } from '../config.js';

const AUTH_MUTATION_PATHS = new Set([
  '/api/auth/login',
  '/api/auth/register',
  '/api/auth/change-password',
]);

const EXEMPT_API_PATHS = new Set(['/api/health', '/api/stream']);

/**
 * Resolve the client IP from the TCP connection (or Express `req.ip` when
 * `trust proxy` is explicitly enabled), never trusting arbitrary client headers.
 */
export function getClientIp(req) {
  const raw = req.ip || req.socket?.remoteAddress || '127.0.0.1';
  let ip = String(raw).trim();
  if (ip === '::1') return '127.0.0.1';
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip || '127.0.0.1';
}

function classifyApiBucket(req, fullPath) {
  const method = String(req.method || 'GET').toUpperCase();
  if (AUTH_MUTATION_PATHS.has(fullPath) && method === 'POST') {
    return 'auth';
  }
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    return 'sensitive';
  }
  return 'read';
}

export function createRateLimiter(db, overrides = {}) {
  const hits = new Map();
  const windowMs = overrides.windowMs ?? config.rateLimitWindowMs;
  const maxRead = overrides.maxRead ?? config.rateLimitMaxRequests;
  const maxSensitive = overrides.maxSensitive ?? config.rateLimitSensitiveMaxRequests;
  const maxAuth = overrides.maxAuth ?? config.rateLimitAuthMaxRequests;

  return async function rateLimiter(req, res, next) {
    const fullPath = `${req.baseUrl || ''}${req.path || ''}`.replace(/\/+$/, '') || '/';

    // Only rate-limit API traffic; never throttle frontend pages or static assets
    if (!fullPath.startsWith('/api')) {
      return next();
    }

    // Allow SSE stream and health check without friction
    if (EXEMPT_API_PATHS.has(fullPath)) {
      return next();
    }

    const clientIp = getClientIp(req);
    const bucket = classifyApiBucket(req, fullPath);

    let limit = bucket === 'auth' ? maxAuth : bucket === 'sensitive' ? maxSensitive : maxRead;

    try {
      const ipRec = await db.findIp(clientIp);
      if (ipRec && ipRec.lastRiskScore >= 30) {
        const policyCfg = await db.getPolicyConfig();
        const adaptiveRpm = Number(policyCfg?.rateLimitRpm || 30);
        if (bucket === 'auth') {
          limit = Math.min(maxAuth, adaptiveRpm);
        } else if (bucket === 'sensitive') {
          limit = Math.min(maxSensitive, adaptiveRpm);
        } else {
          // Keep dashboard reads functional under adaptive throttling while capping abuse
          limit = Math.min(maxRead, Math.max(adaptiveRpm * 4, 120));
        }
      }
    } catch {
      // Fallback to configured bucket limit
    }

    const now = Date.now();
    const windowStart = now - windowMs;
    const key = `${bucket}:${clientIp}`;
    const prev = (hits.get(key) || []).filter((ts) => ts > windowStart);

    if (prev.length >= limit) {
      const oldest = prev[0] || now;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      hits.set(key, prev);
      res.setHeader('Retry-After', String(retryAfterSeconds));
      res.setHeader('X-RateLimit-Limit', String(limit));
      res.setHeader('X-RateLimit-Remaining', '0');
      return res.status(429).json({
        error: `Rate limit exceeded for IP ${clientIp} on ${bucket} endpoints (limit ${limit} req/min)`,
        bucket,
        limit,
        retryAfterSeconds,
      });
    }

    prev.push(now);
    hits.set(key, prev);

    // Opportunistic cleanup when map grows
    if (hits.size > 2000) {
      for (const [k, timestamps] of hits.entries()) {
        const fresh = timestamps.filter((ts) => ts > windowStart);
        if (fresh.length === 0) hits.delete(k);
        else hits.set(k, fresh);
      }
    }

    res.setHeader('X-RateLimit-Limit', String(limit));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, limit - prev.length)));
    return next();
  };
}
