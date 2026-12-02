import { useCallback, useEffect, useState } from 'react';
import AlertsManager from './components/AlertsManager';
import IncidentReportView from './components/IncidentReportView';
import InvestigationPanel from './components/InvestigationPanel';
import OverviewDashboard from './components/OverviewDashboard';
import TrafficAnalysisControls from './components/TrafficAnalysisControls';
import {
  addAlertNote,
  analyzeAlerts,
  checkBackendHealth,
  generateTraffic,
  getAlertDetail,
  getAlerts,
  getAlertsSummary,
  getTrafficSummary,
  updateAlertStatus,
} from './services/api';

const NAV_ITEMS = [
  { id: 'overview', label: 'Dashboard' },
  { id: 'alerts', label: 'Alerts' },
  { id: 'traffic', label: 'Traffic & Analysis' },
  { id: 'report', label: 'Incident Report' },
];

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [backendStatus, setBackendStatus] = useState('checking');
  const [summary, setSummary] = useState(null);
  const [trafficSummary, setTrafficSummary] = useState(null);
  const [alertsData, setAlertsData] = useState(null);
  const [filters, setFilters] = useState({
    severity: '',
    status: '',
    category: '',
    source_ip: '',
    page: 1,
    page_size: 10,
  });
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [loadingAlerts, setLoadingAlerts] = useState(false);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [alertsError, setAlertsError] = useState('');
  const [analysisBusy, setAnalysisBusy] = useState(false);
  const [analysisFeedback, setAnalysisFeedback] = useState('');
  const [analysisError, setAnalysisError] = useState('');

  const loadOverview = useCallback(async () => {
    const [health, sum, traf] = await Promise.all([
      checkBackendHealth(),
      getAlertsSummary().catch(() => null),
      getTrafficSummary().catch(() => null),
    ]);
    setBackendStatus(health.ok ? 'connected' : 'unreachable');
    if (sum) setSummary(sum);
    if (traf) setTrafficSummary(traf);
  }, []);

  const loadAlerts = useCallback(async () => {
    setLoadingAlerts(true);
    setAlertsError('');
    try {
      const data = await getAlerts(filters);
      setAlertsData(data);
    } catch (err) {
      setAlertsError(err instanceof Error ? err.message : 'Failed to load alerts');
    } finally {
      setLoadingAlerts(false);
    }
  }, [filters]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleSelectAlert = async (alertId) => {
    setLoadingDetail(true);
    try {
      const detail = await getAlertDetail(alertId);
      setSelectedAlert(detail);
    } catch (err) {
      setAlertsError(err instanceof Error ? err.message : 'Failed to load alert detail');
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleUpdateStatus = async (alertId, newStatus) => {
    try {
      const updated = await updateAlertStatus(alertId, newStatus);
      setSelectedAlert(updated);
      await Promise.all([loadAlerts(), loadOverview()]);
    } catch (err) {
      setAlertsError(err instanceof Error ? err.message : 'Failed to update status');
    }
  };

  const handleAddNote = async (alertId, noteText) => {
    await addAlertNote(alertId, noteText);
    const updated = await getAlertDetail(alertId);
    setSelectedAlert(updated);
    await loadAlerts();
  };

  const handleGenerateTraffic = async (payload) => {
    setAnalysisBusy(true);
    setAnalysisError('');
    setAnalysisFeedback('');
    try {
      const res = await generateTraffic(payload);
      setAnalysisFeedback(`Generated ${res.count} synthetic flows (seed=${res.seed}).`);
    } catch (err) {
      setAnalysisError(err instanceof Error ? err.message : 'Traffic generation failed');
    } finally {
      setAnalysisBusy(false);
    }
  };

  const handleAnalyzeAlerts = async (payload) => {
    setAnalysisBusy(true);
    setAnalysisError('');
    setAnalysisFeedback('');
    try {
      const res = await analyzeAlerts(payload);
      setAnalysisFeedback(
        `Analyzed ${res.total_flows_analyzed} flows; generated ${res.total_alerts} alerts (ML: ${res.ml_status?.status}).`
      );
      await Promise.all([loadOverview(), loadAlerts()]);
    } catch (err) {
      setAnalysisError(err instanceof Error ? err.message : 'Alert analysis failed');
    } finally {
      setAnalysisBusy(false);
    }
  };

  return (
    <div className="soc-shell">
      <aside className="sidebar no-print">
        <div className="brand">
          <h1>IDS SOC</h1>
          <span className={`conn-pill conn-${backendStatus}`}>
            {backendStatus === 'connected' ? 'API Connected' : backendStatus === 'checking' ? 'Checking...' : 'API Unreachable'}
          </span>
        </div>
        <nav aria-label="Primary">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-btn ${activeTab === item.id ? 'active' : ''}`}
              onClick={() => setActiveTab(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </aside>

      <main className="main-content">
        {activeTab === 'overview' && (
          <OverviewDashboard
            summary={summary}
            trafficSummary={trafficSummary}
            loading={!summary && backendStatus === 'checking'}
          />
        )}

        {activeTab === 'alerts' && (
          <div className="alerts-layout">
            <AlertsManager
              alertsData={alertsData}
              filters={filters}
              onFilterChange={(patch) => setFilters((prev) => ({ ...prev, ...patch }))}
              onRefresh={loadAlerts}
              onSelectAlert={handleSelectAlert}
              selectedAlertId={selectedAlert?.alert_id}
              loading={loadingAlerts}
              error={alertsError}
            />
            <InvestigationPanel
              alert={selectedAlert}
              loading={loadingDetail}
              onUpdateStatus={handleUpdateStatus}
              onAddNote={handleAddNote}
              onOpenReport={(a) => {
                setSelectedAlert(a);
                setActiveTab('report');
              }}
            />
          </div>
        )}

        {activeTab === 'traffic' && (
          <TrafficAnalysisControls
            availableScenarios={trafficSummary?.available_scenarios || []}
            onGenerateTraffic={handleGenerateTraffic}
            onAnalyzeAlerts={handleAnalyzeAlerts}
            busy={analysisBusy}
            feedback={analysisFeedback}
            error={analysisError}
          />
        )}

        {activeTab === 'report' && (
          <IncidentReportView
            alert={selectedAlert}
            onBack={() => setActiveTab('alerts')}
          />
        )}
      </main>
    </div>
  );
}
