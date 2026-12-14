import test from 'node:test';
import assert from 'node:assert/strict';
import {
  IST_TIME_ZONE,
  toValidDate,
  getTimestampMs,
  isFutureTimestamp,
  formatISTDateTime,
  formatRelativeTime,
  formatIsoTimestampsInText,
} from '../src/utils/dateTime.js';

test('IST formatter converts UTC ISO timestamps accurately to Asia/Kolkata 12-hour format', () => {
  assert.equal(IST_TIME_ZONE, 'Asia/Kolkata');
  assert.equal(formatISTDateTime('2026-12-13T09:47:13.077Z'), '13 Dec 2026, 3:17 PM');
  assert.equal(formatISTDateTime('2026-12-12T18:30:00.000Z'), '13 Dec 2026, 12:00 AM');
  assert.equal(formatISTDateTime('2026-12-13T06:30:00.000Z'), '13 Dec 2026, 12:00 PM');
  assert.equal(formatISTDateTime('2026-01-01T00:05:00.000Z'), '1 Jan 2026, 5:35 AM');
  assert.equal(formatISTDateTime('2026-12-13 09:47:13'), '13 Dec 2026, 3:17 PM');
});

test('Gracefully handles invalid, empty, or missing timestamps', () => {
  assert.equal(toValidDate(null), null);
  assert.equal(toValidDate(undefined), null);
  assert.equal(toValidDate(''), null);
  assert.equal(toValidDate('not-a-date'), null);
  assert.equal(toValidDate(Number.NaN), null);

  assert.equal(formatISTDateTime(null), '—');
  assert.equal(formatISTDateTime(undefined, 'N/A'), 'N/A');
  assert.equal(formatISTDateTime('invalid-iso'), '—');
  assert.equal(formatRelativeTime(null), '');
  assert.equal(formatRelativeTime('invalid-iso'), '');
  assert.equal(getTimestampMs('invalid-iso'), 0);
});

test('Relative time produces Just now, minutes ago, hours ago, Yesterday, and future expiry strings', () => {
  const now = new Date('2026-12-13T09:47:13.077Z'); // 13 Dec 2026, 3:17 PM IST

  assert.equal(formatRelativeTime('2026-12-13T09:46:40.000Z', now), 'Just now');
  assert.equal(formatRelativeTime('2026-12-13T09:42:13.077Z', now), '5 minutes ago');
  assert.equal(formatRelativeTime('2026-12-13T07:47:13.077Z', now), '2 hours ago');
  assert.equal(formatRelativeTime('2026-12-12T09:47:13.077Z', now), 'Yesterday');

  // Future restriction expiry countdown
  assert.equal(formatRelativeTime('2026-12-13T10:02:13.077Z', now), 'in 15 minutes');
  assert.equal(formatRelativeTime('2026-12-13T11:47:13.077Z', now), 'in 2 hours');
});

test('Restriction expiry checks remain accurate on raw UTC timestamps', () => {
  const now = new Date('2026-12-13T09:47:13.077Z');
  assert.equal(isFutureTimestamp('2026-12-13T09:47:14.000Z', now), true);
  assert.equal(isFutureTimestamp('2026-12-13T09:47:13.077Z', now), false);
  assert.equal(isFutureTimestamp('2026-12-13T09:47:12.000Z', now), false);
  assert.equal(isFutureTimestamp(null, now), false);
  assert.equal(isFutureTimestamp('invalid', now), false);
});

test('formatIsoTimestampsInText converts login and IP restriction messages to IST', () => {
  const ipMsg = 'Source IP 203.0.113.99 is temporarily restricted until 2026-12-13T09:47:13.077Z';
  assert.equal(
    formatIsoTimestampsInText(ipMsg),
    'Source IP 203.0.113.99 is temporarily restricted until 13 Dec 2026, 3:17 PM'
  );

  const acctMsg =
    'Account is temporarily restricted until 2026-12-13T09:47:13.077Z by adaptive security policy after 5 failed login attempts. Contact an administrator.';
  assert.equal(
    formatIsoTimestampsInText(acctMsg),
    'Account is temporarily restricted until 13 Dec 2026, 3:17 PM by adaptive security policy after 5 failed login attempts. Contact an administrator.'
  );
});
