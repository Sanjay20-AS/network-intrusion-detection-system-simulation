import { useEffect, useState } from 'react';
import { API_BASE_URL, checkBackendHealth } from './services/api';

function App() {
  const [status, setStatus] = useState('checking');
  const [healthData, setHealthData] = useState(null);
  const [error, setError] = useState('');

  const runHealthCheck = async () => {
    setStatus('checking');
    setError('');
    const result = await checkBackendHealth();
    if (result.ok) {
      setStatus('connected');
      setHealthData(result.data);
    } else {
      setStatus('unreachable');
      setHealthData(null);
      setError(result.error || 'Connection failed');
    }
  };

  useEffect(() => {
    runHealthCheck();
  }, []);

  return (
    <main className="container">
      <section className="card">
        <h1>Network Intrusion Detection System Simulation</h1>
        <p className="subtitle">
          Phase 1: Project Initialization &amp; Environment Setup
        </p>

        <div className="status-box">
          <div className="status-row">
            <span className="label">Backend URL:</span>
            <code>{API_BASE_URL}</code>
          </div>
          <div className="status-row">
            <span className="label">Backend Status:</span>
            <span className={`badge badge-${status}`}>
              {status === 'checking' && 'Checking...'}
              {status === 'connected' && 'Connected'}
              {status === 'unreachable' && 'Unreachable'}
            </span>
          </div>

          {healthData && (
            <div className="details">
              <p>
                <strong>Service:</strong> {healthData.service}
              </p>
              <p>
                <strong>Version:</strong> {healthData.version}
              </p>
            </div>
          )}

          {error && <p className="error-text">{error}</p>}
        </div>

        <button type="button" onClick={runHealthCheck} className="refresh-btn">
          Re-check Connection
        </button>
      </section>
    </main>
  );
}

export default App;
