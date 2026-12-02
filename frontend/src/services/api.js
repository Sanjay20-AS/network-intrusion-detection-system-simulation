const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

/**
 * Check whether the FastAPI backend is reachable via /api/health.
 * @returns {Promise<{ok: boolean, data?: object, error?: string}>}
 */
export async function checkBackendHealth() {
  try {
    const response = await fetch(`${API_BASE_URL}/api/health`);
    if (!response.ok) {
      return {
        ok: false,
        error: `Backend responded with status ${response.status}`,
      };
    }
    const data = await response.json();
    return { ok: true, data };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Unable to reach backend',
    };
  }
}

export { API_BASE_URL };
