export function errorHandler(err, _req, res, _next) {
  const status = err.statusCode || 500;
  const message = err.message || 'Internal server error';
  if (status >= 500) {
    console.error('[SECUREX ERROR]', err);
  }
  res.status(status).json({ error: message });
}
