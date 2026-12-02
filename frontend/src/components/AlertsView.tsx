import React, { useState, useEffect } from 'react';
import { Alert } from '../types';
import { fetchAlerts, updateAlertStatus } from '../api';
import { Search, Filter, ShieldAlert, CheckCircle, RefreshCw, X, ChevronRight, MessageSquare, AlertCircle } from 'lucide-react';

interface AlertsViewProps {
  selectedAlertModal: Alert | null;
  onCloseModal: () => void;
  onSelectAlert: (alert: Alert) => void;
}

export const AlertsView: React.FC<AlertsViewProps> = ({
  selectedAlertModal,
  onCloseModal,
  onSelectAlert
}) => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [notesInput, setNotesInput] = useState('');
  const [updating, setUpdating] = useState(false);

  const loadAlerts = async () => {
    setLoading(true);
    try {
      const data = await fetchAlerts({
        skip: 0,
        limit: 50,
        severity: severityFilter || undefined,
        status: statusFilter || undefined,
        search: search || undefined
      });
      setAlerts(data.alerts);
      setTotal(data.total);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAlerts();
  }, [severityFilter, statusFilter]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    loadAlerts();
  };

  const handleUpdateStatus = async (newStatus: string) => {
    if (!selectedAlertModal) return;
    setUpdating(true);
    try {
      const updated = await updateAlertStatus(selectedAlertModal.id, newStatus, notesInput);
      onSelectAlert(updated);
      loadAlerts();
    } catch (err) {
      alert('Failed to update alert: ensure admin/analyst credentials are valid');
    } finally {
      setUpdating(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      
      {/* Header & Filters */}
      <div className="glass-panel" style={{ padding: '16px 20px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc' }}>Security Alert Management</h2>
            <div style={{ fontSize: '12px', color: '#64748b' }}>
              Correlated threat signals, behavioral anomalies, and forensic triage ({total} total alerts)
            </div>
          </div>

          <form onSubmit={handleSearchSubmit} style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <div style={{ position: 'relative' }}>
              <input
                type="text"
                placeholder="Search IP, title, rule..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="input-control"
                style={{ width: '220px', paddingLeft: '30px' }}
              />
              <Search size={14} color="#64748b" style={{ position: 'absolute', left: '10px', top: '10px' }} />
            </div>

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="input-control"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFORMATIONAL">Informational</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="input-control"
            >
              <option value="">All Review Statuses</option>
              <option value="NEW">New</option>
              <option value="INVESTIGATING">Investigating</option>
              <option value="RESOLVED">Resolved</option>
              <option value="FALSE_POSITIVE">False Positive</option>
            </select>

            <button type="button" onClick={loadAlerts} className="btn btn-secondary" style={{ padding: '8px 12px' }}>
              <RefreshCw size={13} className={loading ? 'pulse-beacon' : ''} />
            </button>
          </form>
        </div>
      </div>

      {/* Alerts Table */}
      <div className="table-container glass-panel">
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Timestamp</th>
              <th>Severity</th>
              <th>Threat Type</th>
              <th>Title</th>
              <th>Source → Destination</th>
              <th>Score</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {alerts.length === 0 ? (
              <tr>
                <td colSpan={9} style={{ textAlign: 'center', color: '#64748b', padding: '36px' }}>
                  {loading ? 'Fetching security alerts...' : 'No alerts matching the selected filter criteria.'}
                </td>
              </tr>
            ) : (
              alerts.map((alert) => (
                <tr key={alert.id} style={{ cursor: 'pointer' }} onClick={() => onSelectAlert(alert)}>
                  <td className="font-mono" style={{ color: '#64748b' }}>#{alert.id}</td>
                  <td style={{ color: '#94a3b8', fontSize: '12px' }}>
                    {new Date(alert.timestamp).toLocaleString()}
                  </td>
                  <td>
                    <span className={`badge badge-${alert.severity.toLowerCase()}`}>
                      {alert.severity}
                    </span>
                  </td>
                  <td>
                    <span className="badge badge-info" style={{ fontSize: '10px' }}>
                      {alert.threat_type}
                    </span>
                  </td>
                  <td style={{ fontWeight: 600, color: '#f8fafc' }}>
                    {alert.title}
                  </td>
                  <td className="font-mono" style={{ fontSize: '12px' }}>
                    {alert.source_ip} → {alert.destination_ip}:{alert.destination_port || ''}
                  </td>
                  <td className="font-mono" style={{ color: alert.anomaly_score > 0.6 ? '#f87171' : '#fbbf24' }}>
                    {alert.anomaly_score.toFixed(3)}
                  </td>
                  <td>
                    <span className={`badge badge-status-${alert.status.toLowerCase()}`}>
                      {alert.status}
                    </span>
                  </td>
                  <td>
                    <button
                      onClick={(e) => { e.stopPropagation(); onSelectAlert(alert); }}
                      className="btn btn-secondary"
                      style={{ padding: '3px 8px', fontSize: '11px' }}
                    >
                      Investigate <ChevronRight size={12} />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Forensic Triage & Explainability Modal */}
      {selectedAlertModal && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(8px)',
          display: 'flex', justifyContent: 'center', alignItems: 'center',
          zIndex: 1000, padding: '20px'
        }}>
          <div className="glass-panel" style={{
            width: '100%', maxWidth: '850px', maxHeight: '90vh',
            overflowY: 'auto', padding: '28px', background: '#0e1422', border: '1px solid #1e293b'
          }}>
            {/* Modal Header */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '20px' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span className={`badge badge-${selectedAlertModal.severity.toLowerCase()}`}>
                    {selectedAlertModal.severity}
                  </span>
                  <span className={`badge badge-status-${selectedAlertModal.status.toLowerCase()}`}>
                    {selectedAlertModal.status}
                  </span>
                  <span style={{ fontSize: '12px', color: '#64748b' }}>Alert #{selectedAlertModal.id}</span>
                </div>
                <h2 style={{ fontSize: '20px', fontWeight: 700, marginTop: '8px', color: '#f8fafc' }}>
                  {selectedAlertModal.title}
                </h2>
              </div>
              <button onClick={onCloseModal} className="btn btn-secondary" style={{ padding: '6px' }}>
                <X size={18} />
              </button>
            </div>

            {/* Network Coordinates */}
            <div style={{
              display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
              gap: '12px', background: '#111827', padding: '14px', borderRadius: '8px', marginBottom: '20px'
            }}>
              <div>
                <div style={{ fontSize: '11px', color: '#64748b' }}>SOURCE ENDPOINT</div>
                <div className="font-mono" style={{ fontSize: '14px', fontWeight: 600, color: '#38bdf8' }}>
                  {selectedAlertModal.source_ip}:{selectedAlertModal.source_port || 'N/A'}
                </div>
              </div>
              <div>
                <div style={{ fontSize: '11px', color: '#64748b' }}>DESTINATION ENDPOINT</div>
                <div className="font-mono" style={{ fontSize: '14px', fontWeight: 600, color: '#f8fafc' }}>
                  {selectedAlertModal.destination_ip}:{selectedAlertModal.destination_port || 'N/A'}
                </div>
              </div>
              <div>
                <div style={{ fontSize: '11px', color: '#64748b' }}>PROTOCOL / MODEL</div>
                <div style={{ fontSize: '13px', fontWeight: 600, color: '#10b981' }}>
                  {selectedAlertModal.protocol} ({selectedAlertModal.model_name || 'Hybrid Engine'})
                </div>
              </div>
              <div>
                <div style={{ fontSize: '11px', color: '#64748b' }}>ANOMALY SCORE</div>
                <div className="font-mono" style={{ fontSize: '14px', fontWeight: 700, color: '#f43f5e' }}>
                  {selectedAlertModal.anomaly_score.toFixed(4)}
                </div>
              </div>
            </div>

            {/* Explainability Section */}
            <div style={{ marginBottom: '24px' }}>
              <h3 style={{ fontSize: '14px', fontWeight: 600, color: '#38bdf8', marginBottom: '10px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <AlertCircle size={16} /> Forensic Attribution & Explainability
              </h3>

              <div style={{ background: '#131b2e', padding: '16px', borderRadius: '8px', border: '1px solid #1e293b' }}>
                <div style={{ fontSize: '13px', color: '#e2e8f0', lineHeight: 1.5, marginBottom: '14px' }}>
                  {selectedAlertModal.explanation?.summary || selectedAlertModal.description}
                </div>

                {/* Evidence List */}
                {selectedAlertModal.explanation?.evidence && selectedAlertModal.explanation.evidence.length > 0 && (
                  <div style={{ marginBottom: '14px' }}>
                    <div style={{ fontSize: '12px', fontWeight: 600, color: '#94a3b8', marginBottom: '6px' }}>EVIDENCE & BASELINE DEVIATIONS:</div>
                    <ul style={{ paddingLeft: '18px', fontSize: '12px', color: '#cbd5e1', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      {selectedAlertModal.explanation.evidence.map((ev, i) => (
                        <li key={i}>{ev}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Top Contributing Feature Deviations */}
                {selectedAlertModal.explanation?.top_contributors && selectedAlertModal.explanation.top_contributors.length > 0 && (
                  <div style={{ marginBottom: '14px' }}>
                    <div style={{ fontSize: '12px', fontWeight: 600, color: '#94a3b8', marginBottom: '6px' }}>ANOMALOUS FEATURE ATTRIBUTION:</div>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '8px' }}>
                      {selectedAlertModal.explanation.top_contributors.map((tc, idx) => (
                        <div key={idx} style={{ background: '#0b0f19', padding: '8px 12px', borderRadius: '6px', border: '1px solid #1e293b' }}>
                          <div style={{ fontSize: '11px', color: '#38bdf8', fontWeight: 600 }}>{tc.feature}</div>
                          <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '2px' }}>
                            Observed: <span className="font-mono" style={{ color: '#f8fafc' }}>{tc.observed_value}</span>
                          </div>
                          {tc.deviation_ratio && (
                            <div style={{ fontSize: '10px', color: '#f43f5e', marginTop: '2px' }}>
                              Deviated {tc.deviation_ratio}x from baseline
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Recommended Analyst Action */}
                {selectedAlertModal.explanation?.recommended_action && (
                  <div style={{
                    background: 'rgba(14, 165, 233, 0.1)', border: '1px solid rgba(14, 165, 233, 0.3)',
                    padding: '12px', borderRadius: '6px', fontSize: '12px', color: '#bae6fd'
                  }}>
                    <strong style={{ color: '#38bdf8' }}>Analyst Recommendation: </strong>
                    {selectedAlertModal.explanation.recommended_action}
                  </div>
                )}
              </div>
            </div>

            {/* Analyst Review & Notes Workflow */}
            <div style={{ background: '#111827', padding: '16px', borderRadius: '8px', border: '1px solid #1e293b' }}>
              <h3 style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc', marginBottom: '10px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <MessageSquare size={15} /> Analyst Triage Actions & Notes
              </h3>

              <textarea
                rows={3}
                placeholder="Enter investigation notes, threat intelligence correlation, or resolution justification..."
                value={notesInput || selectedAlertModal.analyst_notes || ''}
                onChange={(e) => setNotesInput(e.target.value)}
                className="input-control"
                style={{ width: '100%', marginBottom: '12px', resize: 'vertical' }}
              />

              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                <button
                  disabled={updating}
                  onClick={() => handleUpdateStatus('INVESTIGATING')}
                  className="btn btn-secondary"
                  style={{ color: '#fde68a' }}
                >
                  Mark Investigating
                </button>
                <button
                  disabled={updating}
                  onClick={() => handleUpdateStatus('FALSE_POSITIVE')}
                  className="btn btn-secondary"
                  style={{ color: '#94a3b8' }}
                >
                  Mark False Positive
                </button>
                <button
                  disabled={updating}
                  onClick={() => handleUpdateStatus('RESOLVED')}
                  className="btn btn-primary"
                >
                  <CheckCircle size={14} /> Resolve Alert
                </button>
              </div>
            </div>

          </div>
        </div>
      )}

    </div>
  );
};
