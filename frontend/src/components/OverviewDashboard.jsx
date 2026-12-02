function DistributionChart({ title, counts }) {
  const entries = Object.entries(counts || {});
  const maxVal = Math.max(1, ...entries.map(([, v]) => v));

  return (
    <div className="panel">
      <h3>{title}</h3>
      {entries.length === 0 ? (
        <p className="muted">No data available yet. Run an analysis to populate.</p>
      ) : (
        <div className="chart-list">
          {entries.map(([label, value]) => (
            <div key={label} className="chart-row">
              <span className="chart-label">{label}</span>
              <div className="chart-bar-bg">
                <div
                  className="chart-bar-fill"
                  style={{ width: `${Math.round((value / maxVal) * 100)}%` }}
                />
              </div>
              <span className="chart-value">{value}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function OverviewDashboard({ summary, trafficSummary, loading }) {
  const sev = summary?.severity_counts || {};
  const st = summary?.status_counts || {};

  const cards = [
    { label: 'Total Alerts', value: summary?.total_alerts ?? 0 },
    { label: 'Critical', value: sev.Critical ?? 0, tone: 'critical' },
    { label: 'High', value: sev.High ?? 0, tone: 'high' },
    { label: 'Medium', value: sev.Medium ?? 0, tone: 'medium' },
    { label: 'Open', value: st.OPEN ?? 0 },
    { label: 'Investigating', value: st.INVESTIGATING ?? 0 },
    { label: 'Resolved', value: st.RESOLVED ?? 0 },
    { label: 'False Positive', value: st.FALSE_POSITIVE ?? 0 },
  ];

  return (
    <section aria-label="SOC Overview">
      <div className="kpi-grid">
        {cards.map((card) => (
          <div key={card.label} className={`kpi-card ${card.tone ? `kpi-${card.tone}` : ''}`}>
            <span className="kpi-label">{card.label}</span>
            <strong className="kpi-value">{loading ? '—' : card.value}</strong>
          </div>
        ))}
      </div>

      <div className="two-col-grid">
        <DistributionChart title="Alert Severity Distribution" counts={sev} />
        <DistributionChart title="Alert Status Distribution" counts={st} />
      </div>

      <div className="panel">
        <h3>Synthetic Traffic Overview</h3>
        {trafficSummary ? (
          <div className="traffic-meta">
            <p>
              <strong>Baseline Sample Flows:</strong> {trafficSummary.total_records} |{' '}
              <strong>Analysis Runs:</strong> {summary?.total_analysis_runs ?? 0}
            </p>
            <p>
              <strong>Protocols:</strong>{' '}
              {Object.entries(trafficSummary.protocol_distribution || {})
                .map(([k, v]) => `${k}: ${v}`)
                .join(', ')}
            </p>
          </div>
        ) : (
          <p className="muted">Traffic summary unavailable.</p>
        )}
      </div>
    </section>
  );
}
