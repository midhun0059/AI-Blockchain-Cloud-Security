import jwt from 'jsonwebtoken';
import { config } from '../config.js';

export const VALID_ROLES = ['admin', 'user'];

export function normalizeRole(role) {
  return String(role || '').toLowerCase() === 'admin' ? 'admin' : 'user';
}

export function isAdminUser(user) {
  return normalizeRole(user?.role) === 'admin';
}

export function isOwnedByUser(record, user) {
  if (!record || !user) return false;
  if (record.userId && user.id && record.userId === user.id) return true;
  if (record.username && user.email) {
    return String(record.username).trim().toLowerCase() === String(user.email).trim().toLowerCase();
  }
  return false;
}

export function signToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      email: user.email,
      name: user.name,
      role: normalizeRole(user.role),
    },
    config.jwtSecret,
    { expiresIn: config.jwtExpiresIn }
  );
}

export function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication token required' });
  }
  const token = header.slice(7).trim();
  try {
    const payload = jwt.verify(token, config.jwtSecret);
    req.user = {
      id: payload.sub,
      email: payload.email,
      name: payload.name,
      role: normalizeRole(payload.role),
    };
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired authentication token' });
  }
}

export function requireRole(...roles) {
  return (req, res, next) => {
    const userRole = normalizeRole(req.user?.role);
    if (!req.user || !roles.includes(userRole)) {
      return res.status(403).json({ error: 'Insufficient permissions for this operation' });
    }
    return next();
  };
}
