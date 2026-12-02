const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  });

  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const detail =
      data && typeof data.detail === 'string'
        ? data.detail
        : data?.detail?.message || `Request failed with status ${response.status}`;
    throw new Error(detail);
  }

  return data;
}

export async function checkBackendHealth() {
  try {
    const data = await request('/api/health');
    return { ok: true, data };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Unable to reach backend',
    };
  }
}

export function getTrafficSummary() {
  return request('/api/traffic/summary');
}

export function generateTraffic(payload) {
  return request('/api/traffic/generate', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function analyzeAlerts(payload) {
  return request('/api/alerts/analyze', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function getAlerts(params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      search.set(key, String(value));
    }
  });
  const qs = search.toString();
  return request(`/api/alerts${qs ? `?${qs}` : ''}`);
}

export function getAlertsSummary() {
  return request('/api/alerts/summary');
}

export function getAlertDetail(alertId) {
  return request(`/api/alerts/${encodeURIComponent(alertId)}`);
}

export function updateAlertStatus(alertId, status) {
  return request(`/api/alerts/${encodeURIComponent(alertId)}/status`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
}

export function addAlertNote(alertId, noteText) {
  return request(`/api/alerts/${encodeURIComponent(alertId)}/notes`, {
    method: 'POST',
    body: JSON.stringify({ note_text: noteText }),
  });
}

export { API_BASE_URL };
