import { formatIsoTimestampsInText } from '../utils/dateTime';

const TOKEN_KEY = 'securex_ai_pro_token';

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export async function apiRequest(path, options = {}) {
  const token = getToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (token && !headers.Authorization && !headers.authorization) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`/api${path}`, {
    ...options,
    headers,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const rawError = data.error || `Request failed (${res.status})`;
    const err = new Error(formatIsoTimestampsInText(rawError));
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}
