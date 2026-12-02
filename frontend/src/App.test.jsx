import '@testing-library/jest-dom/vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { vi } from 'vitest';
import App from './App';
import * as api from './services/api';

vi.mock('./services/api');

const mockAlert = {
  alert_id: 'ALT-1234567890ab',
  title: 'Port-Scan-Like Activity',
  description: 'Source 192.168.1.10 targeted 6 distinct ports.',
  rule_id: 'RULE-001',
  category: 'reconnaissance',
  severity: 'High',
  risk_score: 75,
  score_explanation: "Assigned simulation risk score 75/100 from rule_id 'RULE-001'.",
  detection_method: 'rule_based',
  source_ip: '192.168.1.10',
  destination_ip: null,
  timestamp: '2026-01-01T12:00:00+00:00',
  evidence: { distinct_destination_ports: 6 },
  recommended_action: 'Review firewall logs.',
  status: 'OPEN',
  occurrence_count: 1,
  updated_at: '2026-01-01T12:00:00+00:00',
  notes: [],
};

beforeEach(() => {
  vi.resetAllMocks();
  api.checkBackendHealth.mockResolvedValue({ ok: true, data: { status: 'ok' } });
  api.getAlertsSummary.mockResolvedValue({
    total_alerts: 1,
    total_analysis_runs: 1,
    severity_counts: { High: 1 },
    status_counts: { OPEN: 1 },
  });
  api.getTrafficSummary.mockResolvedValue({
    total_records: 50,
    available_scenarios: ['normal_browsing', 'port_scan'],
    protocol_distribution: { TCP: 30, DNS: 20 },
  });
  api.getAlerts.mockResolvedValue({
    alerts: [mockAlert],
    total: 1,
    page: 1,
    page_size: 10,
    total_pages: 1,
  });
  api.getAlertDetail.mockResolvedValue(mockAlert);
  api.updateAlertStatus.mockResolvedValue({ ...mockAlert, status: 'RESOLVED' });
  api.addAlertNote.mockResolvedValue({ note_id: 'NOTE-1', note_text: 'Checked' });
  api.analyzeAlerts.mockResolvedValue({
    total_flows_analyzed: 60,
    total_alerts: 1,
    ml_status: { status: 'disabled' },
  });
});

test('renders SOC dashboard overview and navigates to alerts & investigation', async () => {
  render(<App />);

  await waitFor(() => {
    expect(screen.getByText('API Connected')).toBeInTheDocument();
  });
  expect(screen.getByText('Alert Severity Distribution')).toBeInTheDocument();

  fireEvent.click(screen.getByRole('button', { name: 'Alerts' }));
  await waitFor(() => {
    expect(screen.getByText('ALT-1234567890ab')).toBeInTheDocument();
  });

  fireEvent.click(screen.getByText('ALT-1234567890ab'));
  await waitFor(() => {
    expect(screen.getByText('Recommended Action:')).toBeInTheDocument();
  });

  fireEvent.click(screen.getByRole('button', { name: 'View Incident Report' }));
  expect(screen.getByText(/SOC Incident Report/)).toBeInTheDocument();
});

test('runs synthetic alert analysis from Traffic & Analysis tab', async () => {
  render(<App />);
  fireEvent.click(screen.getByRole('button', { name: 'Traffic & Analysis' }));
  fireEvent.click(screen.getByRole('button', { name: 'Run Alert Analysis' }));

  await waitFor(() => {
    expect(screen.getByText(/Analyzed 60 flows; generated 1 alerts/)).toBeInTheDocument();
  });
});
