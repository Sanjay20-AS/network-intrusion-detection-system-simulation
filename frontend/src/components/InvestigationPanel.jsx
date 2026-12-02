import { useState } from 'react';

const STATUSES = ['OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];

export default function InvestigationPanel({
  alert,
  loading,
  onUpdateStatus,
  onAddNote,
  onOpenReport,
}) {
  const [noteText, setNoteText] = useState('');
  const [noteError, setNoteError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (loading) {
    return (
      <section className="panel">
        <p className="muted">Loading alert details...</p>
      </section>
    );
  }

  if (!alert) {
    return (
      <section className="panel">
        <p className="muted">Select an alert from the table to investigate.</p>
      </section>
    );
  }

  const handleNoteSubmit = async (e) => {
    e.preventDefault();
    const trimmed = noteText.trim();
    if (!trimmed) {
      setNoteError('Note text cannot be empty.');
      return;
    }
    setNoteError('');
    setSubmitting(true);
    try {
      await onAddNote(alert.alert_id, trimmed);
      setNoteText('');
    } catch (err) {
      setNoteError(err instanceof Error ? err.message : 'Failed to add note');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="panel" aria-label="Alert Investigation">
      <div className="panel-header">
        <div>
          <h2>{alert.title}</h2>
          <code>{alert.alert_id}</code>
        </div>
        <button type="button" className="btn-primary" onClick={() => onOpenReport(alert)}>
          View Incident Report
        </button>
      </div>

      <p>{alert.description}</p>

      <div className="detail-grid">
        <div><strong>Severity:</strong> {alert.severity}</div>
        <div><strong>Risk Score:</strong> {alert.risk_score}/100</div>
        <div><strong>Rule ID:</strong> {alert.rule_id}</div>
        <div><strong>Method:</strong> {alert.detection_method}</div>
        <div><strong>Source IP:</strong> {alert.source_ip || '—'}</div>
        <div><strong>Destination IP:</strong> {alert.destination_ip || '—'}</div>
        <div><strong>Occurrences:</strong> {alert.occurrence_count}</div>
        <div><strong>Timestamp:</strong> {alert.timestamp || '—'}</div>
      </div>

      <p className="muted"><strong>Score Explanation:</strong> {alert.score_explanation}</p>
      <p><strong>Recommended Action:</strong> {alert.recommended_action}</p>

      <div className="status-control">
        <label htmlFor="alert-status-select"><strong>Investigation Status:</strong></label>
        <select
          id="alert-status-select"
          value={alert.status}
          onChange={(e) => onUpdateStatus(alert.alert_id, e.target.value)}
        >
          {STATUSES.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
      </div>

      <div className="evidence-box">
        <h3>Evidence</h3>
        <pre>{JSON.stringify(alert.evidence, null, 2)}</pre>
      </div>

      <div className="notes-section">
        <h3>Investigation Notes ({(alert.notes || []).length})</h3>
        {(alert.notes || []).length === 0 ? (
          <p className="muted">No investigation notes yet.</p>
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

        <form onSubmit={handleNoteSubmit} className="note-form">
          <textarea
            aria-label="Investigation note"
            rows={3}
            placeholder="Add an investigation note..."
            value={noteText}
            onChange={(e) => setNoteText(e.target.value)}
          />
          {noteError && <p className="error-banner">{noteError}</p>}
          <button type="submit" className="btn-primary" disabled={submitting}>
            {submitting ? 'Saving...' : 'Add Note'}
          </button>
        </form>
      </div>
    </section>
  );
}
