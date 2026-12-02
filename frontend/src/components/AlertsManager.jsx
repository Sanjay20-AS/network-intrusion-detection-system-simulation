export default function AlertsManager({
  alertsData,
  filters,
  onFilterChange,
  onRefresh,
  onSelectAlert,
  selectedAlertId,
  loading,
  error,
}) {
  const alerts = alertsData?.alerts || [];
  const page = alertsData?.page || 1;
  const totalPages = alertsData?.total_pages || 0;

  return (
    <section className="panel" aria-label="Alerts Management">
      <div className="panel-header">
        <h2>Alerts ({alertsData?.total ?? 0})</h2>
        <button type="button" className="btn-secondary" onClick={onRefresh} disabled={loading}>
          Refresh
        </button>
      </div>

      <div className="filter-bar">
        <select
          aria-label="Filter by severity"
          value={filters.severity}
          onChange={(e) => onFilterChange({ severity: e.target.value, page: 1 })}
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Informational">Informational</option>
        </select>

        <select
          aria-label="Filter by status"
          value={filters.status}
          onChange={(e) => onFilterChange({ status: e.target.value, page: 1 })}
        >
          <option value="">All Statuses</option>
          <option value="OPEN">OPEN</option>
          <option value="INVESTIGATING">INVESTIGATING</option>
          <option value="RESOLVED">RESOLVED</option>
          <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
        </select>

        <input
          type="text"
          aria-label="Filter by category"
          placeholder="Category (e.g. reconnaissance)"
          value={filters.category}
          onChange={(e) => onFilterChange({ category: e.target.value, page: 1 })}
        />

        <input
          type="text"
          aria-label="Filter by source IP"
          placeholder="Source IP (e.g. 192.168.1.10)"
          value={filters.source_ip}
          onChange={(e) => onFilterChange({ source_ip: e.target.value, page: 1 })}
        />
      </div>

      {error && <p className="error-banner">{error}</p>}
      {loading && <p className="muted">Loading alerts...</p>}

      {!loading && alerts.length === 0 ? (
        <p className="muted">No alerts match the current filters.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Alert ID</th>
                <th>Title</th>
                <th>Severity</th>
                <th>Risk</th>
                <th>Method</th>
                <th>Source IP</th>
                <th>Dest IP</th>
                <th>Status</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr
                  key={alert.alert_id}
                  className={selectedAlertId === alert.alert_id ? 'selected-row' : ''}
                  onClick={() => onSelectAlert(alert.alert_id)}
                >
                  <td>
                    <button
                      type="button"
                      className="btn-link"
                      aria-label={`Investigate alert ${alert.alert_id}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectAlert(alert.alert_id);
                      }}
                    >
                      <code>{alert.alert_id}</code>
                    </button>
                  </td>
                  <td>{alert.title}</td>
                  <td>
                    <span className={`pill sev-${alert.severity.toLowerCase()}`}>
                      {alert.severity}
                    </span>
                  </td>
                  <td>{alert.risk_score}</td>
                  <td>{alert.detection_method}</td>
                  <td>{alert.source_ip || '—'}</td>
                  <td>{alert.destination_ip || '—'}</td>
                  <td>
                    <span className={`pill status-${alert.status.toLowerCase()}`}>
                      {alert.status}
                    </span>
                  </td>
                  <td>{alert.updated_at ? new Date(alert.updated_at).toLocaleString() : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {totalPages > 1 && (
        <div className="pagination">
          <button
            type="button"
            className="btn-secondary"
            disabled={page <= 1 || loading}
            onClick={() => onFilterChange({ page: page - 1 })}
          >
            Previous
          </button>
          <span>
            Page {page} of {totalPages}
          </span>
          <button
            type="button"
            className="btn-secondary"
            disabled={page >= totalPages || loading}
            onClick={() => onFilterChange({ page: page + 1 })}
          >
            Next
          </button>
        </div>
      )}
    </section>
  );
}
