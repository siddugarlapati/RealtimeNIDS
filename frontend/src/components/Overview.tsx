import React from 'react';
import { StatsData, Alert, NetworkEvent } from '../types';
import { Activity, AlertTriangle, ShieldCheck, Clock, ArrowUpRight, Zap, Server, CheckCircle2 } from 'lucide-react';

interface OverviewProps {
  stats: StatsData | null;
  liveEvents: NetworkEvent[];
  onSelectAlert: (alert: Alert) => void;
  onNavigateTab: (tab: string) => void;
}

export const Overview: React.FC<OverviewProps> = ({
  stats,
  liveEvents,
  onSelectAlert,
  onNavigateTab
}) => {
  if (!stats) {
    return (
      <div style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
        <Activity size={32} className="pulse-beacon" style={{ margin: '0 auto 12px' }} />
        <div>Connecting to AI-IDS detection supervisor...</div>
      </div>
    );
  }

  const anomalyRate = stats.total_events > 0
    ? ((stats.total_anomalies / stats.total_events) * 100).toFixed(1)
    : '0.0';

  const severityEntries = [
    { label: 'Critical', count: stats.severity_counts.CRITICAL, color: '#f43f5e', bg: 'rgba(244, 63, 94, 0.15)' },
    { label: 'High', count: stats.severity_counts.HIGH, color: '#f59e0b', bg: 'rgba(245, 158, 11, 0.15)' },
    { label: 'Medium', count: stats.severity_counts.MEDIUM, color: '#eab308', bg: 'rgba(234, 179, 8, 0.15)' },
    { label: 'Low', count: stats.severity_counts.LOW, color: '#06b6d4', bg: 'rgba(6, 182, 212, 0.15)' },
    { label: 'Info', count: stats.severity_counts.INFORMATIONAL, color: '#94a3b8', bg: 'rgba(148, 163, 184, 0.15)' },
  ];

  const totalSeverities = severityEntries.reduce((sum, item) => sum + item.count, 0) || 1;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      
      {/* KPI Metric Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '16px' }}>
        
        {/* Total Events */}
        <div className="glass-card" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: '#94a3b8', fontSize: '13px' }}>
            <span>Telemetry Ingestion</span>
            <Activity size={18} color="#0284c7" />
          </div>
          <div style={{ fontSize: '32px', fontWeight: 700, marginTop: '10px', color: '#f8fafc', fontFamily: 'monospace' }}>
            {stats.total_events.toLocaleString()}
          </div>
          <div style={{ fontSize: '12px', color: '#10b981', marginTop: '6px', display: 'flex', alignItems: 'center', gap: '4px' }}>
            <Zap size={13} /> Streaming actively (Mode: {stats.pipeline_health.telemetry_mode})
          </div>
        </div>

        {/* Anomalies Detected */}
        <div className="glass-card" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: '#94a3b8', fontSize: '13px' }}>
            <span>Anomalies Flagged</span>
            <AlertTriangle size={18} color="#f59e0b" />
          </div>
          <div style={{ fontSize: '32px', fontWeight: 700, marginTop: '10px', color: '#fbbf24', fontFamily: 'monospace' }}>
            {stats.total_anomalies.toLocaleString()}
          </div>
          <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '6px' }}>
            {anomalyRate}% of overall network flows
          </div>
        </div>

        {/* Unreviewed Alerts */}
        <div className="glass-card" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: '#94a3b8', fontSize: '13px' }}>
            <span>Pending Triage</span>
            <ShieldCheck size={18} color="#f43f5e" />
          </div>
          <div style={{ fontSize: '32px', fontWeight: 700, marginTop: '10px', color: stats.unreviewed_alerts > 0 ? '#f43f5e' : '#10b981', fontFamily: 'monospace' }}>
            {stats.unreviewed_alerts.toLocaleString()}
          </div>
          <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '6px' }}>
            {stats.total_alerts} durable security alerts generated
          </div>
        </div>

        {/* Pipeline Latency */}
        <div className="glass-card" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: '#94a3b8', fontSize: '13px' }}>
            <span>Inference Latency</span>
            <Clock size={18} color="#10b981" />
          </div>
          <div style={{ fontSize: '32px', fontWeight: 700, marginTop: '10px', color: '#34d399', fontFamily: 'monospace' }}>
            {stats.pipeline_health.last_latency_ms} <span style={{ fontSize: '16px' }}>ms</span>
          </div>
          <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '6px' }}>
            Avg: {stats.pipeline_health.average_latency_ms}ms (Zero queue drop)
          </div>
        </div>

      </div>

      {/* Row 2: Threat Severity Breakdown + Pipeline Health */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))', gap: '16px' }}>
        
        {/* Severity Breakdown */}
        <div className="glass-panel" style={{ padding: '22px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
            <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#f8fafc' }}>Threat Severity Distribution</h3>
            <span style={{ fontSize: '12px', color: '#64748b' }}>Post-Correlated Security Events</span>
          </div>

          <div style={{ display: 'flex', gap: '8px', height: '14px', borderRadius: '7px', overflow: 'hidden', background: '#1e293b', marginBottom: '20px' }}>
            {severityEntries.map((item) => (
              item.count > 0 && (
                <div
                  key={item.label}
                  style={{
                    width: `${(item.count / totalSeverities) * 100}%`,
                    backgroundColor: item.color,
                    transition: 'width 0.4s ease'
                  }}
                  title={`${item.label}: ${item.count}`}
                />
              )
            ))}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '12px' }}>
            {severityEntries.map((item) => (
              <div
                key={item.label}
                style={{
                  background: item.bg,
                  border: `1px solid ${item.color}40`,
                  borderRadius: '8px',
                  padding: '10px',
                  textAlign: 'center'
                }}
              >
                <div style={{ fontSize: '11px', fontWeight: 600, color: item.color, textTransform: 'uppercase' }}>
                  {item.label}
                </div>
                <div style={{ fontSize: '20px', fontWeight: 700, color: '#f8fafc', marginTop: '4px', fontFamily: 'monospace' }}>
                  {item.count}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Pipeline Health Supervision */}
        <div className="glass-panel" style={{ padding: '22px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
            <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#f8fafc' }}>Ingestion & Model Health</h3>
            <span className="badge badge-low" style={{ background: 'rgba(16, 185, 129, 0.15)', color: '#34d399' }}>
              SUPERVISED
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '13px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', paddingBottom: '8px', borderBottom: '1px solid var(--border-subtle)' }}>
              <span style={{ color: '#94a3b8' }}>Active Telemetry Source</span>
              <span style={{ color: '#f8fafc', fontWeight: 500 }}>
                {stats.pipeline_health.telemetry_mode === 'zeek' ? 'Zeek conn.log (JSON Tailer)' : 'Synthetic Flow Streamer (Mode A)'}
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', paddingBottom: '8px', borderBottom: '1px solid var(--border-subtle)' }}>
              <span style={{ color: '#94a3b8' }}>Anomaly Model Engine</span>
              <span style={{ color: '#38bdf8', fontWeight: 600, textTransform: 'capitalize' }}>
                {stats.pipeline_health.active_model.replace('_', ' ')} (Schema v2.0)
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', paddingBottom: '8px', borderBottom: '1px solid var(--border-subtle)' }}>
              <span style={{ color: '#94a3b8' }}>Ingestion Queue Capacity</span>
              <span style={{ color: '#f8fafc', fontFamily: 'monospace' }}>
                {stats.pipeline_health.queue_size} / 5,000 slots
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: '#94a3b8' }}>Collector Heartbeat</span>
              <span style={{ color: '#10b981', display: 'flex', alignItems: 'center', gap: '4px', fontWeight: 500 }}>
                <CheckCircle2 size={14} /> Normal (Zero Disconnections)
              </span>
            </div>
          </div>
        </div>

      </div>

      {/* Row 3: Live Incoming Flows & Recent Detections */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(450px, 1fr))', gap: '16px' }}>
        
        {/* Real-time Streaming Flow Feed */}
        <div className="glass-panel" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <div className="pulse-beacon" style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#06b6d4' }} />
              <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#f8fafc' }}>Live Network Telemetry Stream</h3>
            </div>
            <button
              onClick={() => onNavigateTab('events')}
              className="btn btn-secondary"
              style={{ padding: '3px 8px', fontSize: '11px' }}
            >
              Full Explorer <ArrowUpRight size={12} />
            </button>
          </div>

          <div className="table-container" style={{ maxHeight: '280px', overflowY: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source → Dest</th>
                  <th>Proto</th>
                  <th>Bytes</th>
                  <th>Score</th>
                  <th>Flag</th>
                </tr>
              </thead>
              <tbody>
                {liveEvents.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ textAlign: 'center', color: '#64748b', padding: '24px' }}>
                      Waiting for real-time telemetry packets...
                    </td>
                  </tr>
                ) : (
                  liveEvents.slice(0, 8).map((ev) => (
                    <tr key={ev.id || Math.random()} style={{ background: ev.is_anomaly ? 'rgba(244, 63, 94, 0.08)' : 'transparent' }}>
                      <td style={{ color: '#94a3b8', fontSize: '11px' }}>
                        {new Date(Number(ev.timestamp) * 1000 || Date.now()).toLocaleTimeString()}
                      </td>
                      <td className="font-mono" style={{ fontSize: '12px' }}>
                        {ev.source_ip} → {ev.destination_ip}
                      </td>
                      <td>
                        <span className="badge badge-info" style={{ fontSize: '10px' }}>{ev.protocol}</span>
                      </td>
                      <td className="font-mono">{Math.round(ev.flow_bytes).toLocaleString()} B</td>
                      <td className="font-mono" style={{ color: ev.is_anomaly ? '#f87171' : '#34d399' }}>
                        {ev.anomaly_score.toFixed(3)}
                      </td>
                      <td>
                        {ev.is_anomaly ? (
                          <span className="badge badge-critical" style={{ fontSize: '10px' }}>ANOMALY</span>
                        ) : (
                          <span className="badge badge-low" style={{ fontSize: '10px' }}>BENIGN</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Security Alerts Queue */}
        <div className="glass-panel" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#f8fafc' }}>Recent Detection Alerts</h3>
            <button
              onClick={() => onNavigateTab('alerts')}
              className="btn btn-secondary"
              style={{ padding: '3px 8px', fontSize: '11px' }}
            >
              All Alerts <ArrowUpRight size={12} />
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', maxHeight: '280px', overflowY: 'auto' }}>
            {stats.recent_alerts.length === 0 ? (
              <div style={{ textAlign: 'center', color: '#64748b', padding: '30px' }}>
                No threats detected yet. Network traffic baseline normal.
              </div>
            ) : (
              stats.recent_alerts.slice(0, 6).map((alert) => (
                <div
                  key={alert.id}
                  onClick={() => onSelectAlert(alert)}
                  className="glass-card"
                  style={{
                    padding: '12px 14px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '12px'
                  }}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span className={`badge badge-${alert.severity.toLowerCase()}`}>
                        {alert.severity}
                      </span>
                      <span style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc' }}>
                        {alert.title}
                      </span>
                    </div>
                    <div style={{ fontSize: '12px', color: '#94a3b8', fontFamily: 'monospace' }}>
                      {alert.source_ip} → {alert.destination_ip} ({alert.protocol})
                    </div>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '4px' }}>
                    <span className={`badge badge-status-${alert.status.toLowerCase()}`}>
                      {alert.status}
                    </span>
                    <span style={{ fontSize: '11px', color: '#64748b' }}>
                      Score: {alert.anomaly_score.toFixed(2)}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

      </div>

    </div>
  );
};
