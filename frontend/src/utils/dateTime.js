export const IST_TIME_ZONE = 'Asia/Kolkata';

const istDateTimeFormatter = new Intl.DateTimeFormat('en-IN', {
  timeZone: IST_TIME_ZONE,
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: 'numeric',
  minute: '2-digit',
  hour12: true,
});

const istDayKeyFormatter = new Intl.DateTimeFormat('en-CA', {
  timeZone: IST_TIME_ZONE,
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
});

const SQLITE_UTC_RE = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?$/;
const ISO_TIMESTAMP_IN_TEXT_RE =
  /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})(?=$|[\s.,;:!?)'"\]])/g;

/**
 * Parse a timestamp value (ISO string, SQLite UTC string, epoch ms, or Date)
 * into a valid Date instance, returning null for missing or invalid inputs.
 */
export function toValidDate(value) {
  if (value === null || value === undefined || value === '') {
    return null;
  }
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return null;
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const normalized = SQLITE_UTC_RE.test(trimmed)
      ? `${trimmed.replace(' ', 'T')}Z`
      : trimmed;
    const d = new Date(normalized);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  return null;
}

/**
 * Return epoch milliseconds for safe chronological sorting, or 0 if invalid.
 */
export function getTimestampMs(value) {
  const date = toValidDate(value);
  return date ? date.getTime() : 0;
}

/**
 * Compare raw UTC timestamp against current time without altering stored precision.
 */
export function isFutureTimestamp(value, now = new Date()) {
  const target = toValidDate(value);
  const reference = toValidDate(now);
  if (!target || !reference) return false;
  return target.getTime() > reference.getTime();
}

/**
 * Format a timestamp in Indian Standard Time (Asia/Kolkata) as:
 * "13 Dec 2026, 3:17 PM"
 */
export function formatISTDateTime(value, fallback = '—') {
  const date = toValidDate(value);
  if (!date) return fallback;

  const parts = {};
  for (const part of istDateTimeFormatter.formatToParts(date)) {
    if (part.type !== 'literal') {
      parts[part.type] = part.value;
    }
  }

  if (!parts.day || !parts.month || !parts.year || !parts.hour || !parts.minute) {
    return fallback;
  }

  const dayPeriod = (parts.dayPeriod || '').trim().toUpperCase();
  return dayPeriod
    ? `${parts.day} ${parts.month} ${parts.year}, ${parts.hour}:${parts.minute} ${dayPeriod}`
    : `${parts.day} ${parts.month} ${parts.year}, ${parts.hour}:${parts.minute}`;
}

function getISTCalendarDayEpoch(date) {
  const [year, month, day] = istDayKeyFormatter.format(date).split('-').map(Number);
  return Date.UTC(year, month - 1, day);
}

function getISTCalendarDayDiff(earlierDate, laterDate) {
  const earlierEpoch = getISTCalendarDayEpoch(earlierDate);
  const laterEpoch = getISTCalendarDayEpoch(laterDate);
  return Math.round((laterEpoch - earlierEpoch) / 86_400_000);
}

/**
 * Format a relative time label ("Just now", "5 minutes ago", "2 hours ago",
 * "Yesterday", or future expiry countdowns like "in 10 minutes").
 * Returns fallback for missing, invalid, or older (>= 30 days) timestamps.
 */
export function formatRelativeTime(value, now = new Date(), fallback = '') {
  const target = toValidDate(value);
  const reference = toValidDate(now);
  if (!target || !reference) return fallback;

  const diffMs = reference.getTime() - target.getTime();

  if (diffMs >= 0) {
    const diffSec = Math.floor(diffMs / 1000);
    if (diffSec < 60) return 'Just now';

    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) {
      return diffMin === 1 ? '1 minute ago' : `${diffMin} minutes ago`;
    }

    const dayDiff = getISTCalendarDayDiff(target, reference);
    const diffHours = Math.floor(diffMin / 60);

    if (dayDiff === 0 || diffHours < 6) {
      return diffHours === 1 ? '1 hour ago' : `${diffHours} hours ago`;
    }
    if (dayDiff === 1) return 'Yesterday';
    if (dayDiff > 1 && dayDiff < 30) return `${dayDiff} days ago`;
    return fallback;
  }

  const remainingSec = Math.ceil(-diffMs / 1000);
  if (remainingSec < 60) return 'in < 1 minute';

  const remainingMin = Math.ceil(remainingSec / 60);
  if (remainingMin < 60) {
    return remainingMin === 1 ? 'in 1 minute' : `in ${remainingMin} minutes`;
  }

  const remainingHours = Math.floor(remainingMin / 60);
  if (remainingHours < 24) {
    return remainingHours === 1 ? 'in 1 hour' : `in ${remainingHours} hours`;
  }

  const dayDiff = Math.max(1, getISTCalendarDayDiff(reference, target));
  if (dayDiff === 1) return 'Tomorrow';
  return `in ${dayDiff} days`;
}

/**
 * Replace embedded ISO-8601 UTC/offset timestamps inside backend messages
 * (e.g. login lockout or IP restriction notices) with IST display strings.
 */
export function formatIsoTimestampsInText(text) {
  if (typeof text !== 'string' || !text) return text || '';
  return text.replace(ISO_TIMESTAMP_IN_TEXT_RE, (match) => {
    const formatted = formatISTDateTime(match, '');
    return formatted || match;
  });
}
