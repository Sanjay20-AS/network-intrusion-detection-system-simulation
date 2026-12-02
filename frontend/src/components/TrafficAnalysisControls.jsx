import { useState } from 'react';

export default function TrafficAnalysisControls({
  availableScenarios,
  onGenerateTraffic,
  onAnalyzeAlerts,
  busy,
  feedback,
  error,
}) {
  const [sampleSize, setSampleSize] = useState(60);
  const [seed, setSeed] = useState(42);
  const [enableMl, setEnableMl] = useState(false);
  const [selectedScenarios, setSelectedScenarios] = useState([]);

  const toggleScenario = (name) => {
    setSelectedScenarios((prev) =>
      prev.includes(name) ? prev.filter((s) => s !== name) : [...prev, name]
    );
  };

  return (
    <section className="panel" aria-label="Synthetic Traffic and Analysis">
      <h2>Synthetic Traffic &amp; IDS Analysis</h2>
      <p className="muted">
        Generate offline synthetic network flows and run rule-based, statistical, and optional ML detection.
      </p>

      <div className="controls-grid">
        <label>
          <span>Sample Size (1–1000)</span>
          <input
            type="number"
            min={1}
            max={1000}
            value={sampleSize}
            onChange={(e) => setSampleSize(Number(e.target.value))}
          />
        </label>

        <label>
          <span>Random Seed</span>
          <input
            type="number"
            value={seed}
            onChange={(e) => setSeed(Number(e.target.value))}
          />
        </label>

        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={enableMl}
            onChange={(e) => setEnableMl(e.target.checked)}
          />
          <span>Enable Optional Isolation Forest ML</span>
        </label>
      </div>

      {availableScenarios?.length > 0 && (
        <div className="scenarios-box">
          <strong>Scenarios (optional for traffic generation):</strong>
          <div className="scenario-chips">
            {availableScenarios.map((name) => (
              <label key={name} className="chip-label">
                <input
                  type="checkbox"
                  checked={selectedScenarios.includes(name)}
                  onChange={() => toggleScenario(name)}
                />
                <span>{name}</span>
              </label>
            ))}
          </div>
        </div>
      )}

      <div className="action-row">
        <button
          type="button"
          className="btn-secondary"
          disabled={busy}
          onClick={() =>
            onGenerateTraffic({
              num_records: sampleSize,
              seed,
              scenarios: selectedScenarios.length > 0 ? selectedScenarios : null,
            })
          }
        >
          {busy ? 'Working...' : 'Generate Synthetic Traffic'}
        </button>

        <button
          type="button"
          className="btn-primary"
          disabled={busy}
          onClick={() =>
            onAnalyzeAlerts({
              use_sample: true,
              sample_size: sampleSize,
              seed,
              enable_ml: enableMl,
            })
          }
        >
          {busy ? 'Analyzing...' : 'Run Alert Analysis'}
        </button>
      </div>

      {error && <p className="error-banner">{error}</p>}
      {feedback && <p className="success-banner">{feedback}</p>}
    </section>
  );
}
