export default function IncidentReportView({ alert, onBack }) {
  if (!alert) {
    return (
      <section className="panel">
        <h2>Incident Report</h2>
        <p className="muted">Select an alert from the Alerts tab to view or export an incident report.</p>
      </section>
    );
  }

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(alert, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `incident-${alert.alert_id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="panel printable-report" aria-label="Incident Report">
      <div className="panel-header no-print">
        <h2>Incident Report: {alert.alert_id}</h2>
        <div className="action-row">
          <button type="button" className="btn-secondary" onClick={onBack}>
            Back to Alerts
          </button>
          <button type="button" className="btn-secondary" onClick={handleExportJson}>
            Export JSON
          </button>
          <button type="button" className="btn-primary" onClick={() => window.print()}>
            Print Report
          </button>
        </div>
      </div>

      <div className="report-body">
        <h1>SOC Incident Report — {alert.title}</h1>
        <p className="muted">
          Educational IDS Simulation Report (Synthetic Offline Data)
        </p>

        <div className="detail-grid">
          <div><strong>Alert ID:</strong> {alert.alert_id}</div>
          <div><strong>Status:</strong> {alert.status}</div>
          <div><strong>Severity:</strong> {alert.severity}</div>
          <div><strong>Risk Score:</strong> {alert.risk_score}/100</div>
          <div><strong>Rule / Detector:</strong> {alert.rule_id} ({alert.detection_method})</div>
          <div><strong>Category:</strong> {alert.category}</div>
          <div><strong>Source IP:</strong> {alert.source_ip || '—'}</div>
          <div><strong>Destination IP:</strong> {alert.destination_ip || '—'}</div>
          <div><strong>Timestamp:</strong> {alert.timestamp || '—'}</div>
          <div><strong>Occurrences:</strong> {alert.occurrence_count}</div>
        </div>

        <h3>Detection Summary</h3>
        <p>{alert.description}</p>
        <p><strong>Score Explanation:</strong> {alert.score_explanation}</p>

        <h3>Recommended Defensive Action</h3>
        <p>{alert.recommended_action}</p>

        <h3>Evidence</h3>
        <pre>{JSON.stringify(alert.evidence, null, 2)}</pre>

        <h3>Investigation Notes</h3>
        {(alert.notes || []).length === 0 ? (
          <p className="muted">No investigation notes recorded.</p>
        ) : (
          <ul className="notes-list">
            {alert.notes.map((n) => (
              <li key={n.note_id}>
                <p>{n.note_text}</p>
                <small className="muted">{new Date(n.created_at).toLocaleString()}</small>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
