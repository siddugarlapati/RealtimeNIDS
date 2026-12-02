import React, { useState, useEffect } from 'react';
import { NetworkEvent } from '../types';
import { fetchEvents } from '../api';
import { Search, Filter, Database, RefreshCw, ChevronLeft, ChevronRight, Eye } from 'lucide-react';

export const EventExplorer: React.FC = () => {
  const [events, setEvents] = useState<NetworkEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [skip, setSkip] = useState(0);
  const limit = 25;
  const [loading, setLoading] = useState(false);
  const [ipQuery, setIpQuery] = useState('');
  const [protocol, setProtocol] = useState('');
  const [onlyAnomalies, setOnlyAnomalies] = useState(false);
  const [inspectedEvent, setInspectedEvent] = useState<NetworkEvent | null>(null);

  const loadEvents = async () => {
    setLoading(true);
    try {
      const data = await fetchEvents({
        skip,
        limit,
        only_anomalies: onlyAnomalies,
        protocol: protocol || undefined,
        ip_query: ipQuery || undefined
      });
      setEvents(data.events);
      setTotal(data.total);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadEvents();
  }, [skip, protocol, onlyAnomalies]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setSkip(0);
    loadEvents();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      
      {/* Controls & Filter Bar */}
      <div className="glass-panel" style={{ padding: '16px 20px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc' }}>Flow Telemetry Explorer</h2>
            <div style={{ fontSize: '12px', color: '#64748b' }}>
              Raw bidirectional flow records persisted in PostgreSQL ({total.toLocaleString()} total flows)
            </div>
          </div>

          <form onSubmit={handleSearch} style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            <div style={{ position: 'relative' }}>
              <input
                type="text"
                placeholder="Search IP address..."
                value={ipQuery}
                onChange={(e) => setIpQuery(e.target.value)}
                className="input-control"
                style={{ width: '200px', paddingLeft: '30px' }}
              />
              <Search size={14} color="#64748b" style={{ position: 'absolute', left: '10px', top: '10px' }} />
            </div>

            <select
              value={protocol}
              onChange={(e) => { setProtocol(e.target.value); setSkip(0); }}
              className="input-control"
            >
              <option value="">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
            </select>

            <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: '#94a3b8', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={onlyAnomalies}
                onChange={(e) => { setOnlyAnomalies(e.target.checked); setSkip(0); }}
                style={{ accentColor: '#0ea5e9' }}
              />
              Anomalous Flows Only
            </label>

            <button type="submit" className="btn btn-primary" style={{ padding: '7px 12px' }}>
              Apply
            </button>
            <button type="button" onClick={loadEvents} className="btn btn-secondary" style={{ padding: '7px 10px' }}>
              <RefreshCw size={13} className={loading ? 'pulse-beacon' : ''} />
            </button>
          </form>
        </div>
      </div>

      {/* Main Flow Table */}
      <div className="table-container glass-panel">
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Timestamp</th>
              <th>Source → Destination</th>
              <th>Proto</th>
              <th>Duration</th>
              <th>Flow Bytes</th>
              <th>Packet Rate</th>
              <th>Byte Rate</th>
              <th>Anomaly Score</th>
              <th>Verdict</th>
              <th>Inspect</th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 ? (
              <tr>
                <td colSpan={11} style={{ textAlign: 'center', color: '#64748b', padding: '36px' }}>
                  {loading ? 'Querying flow records...' : 'No flows match the current query.'}
                </td>
              </tr>
            ) : (
              events.map((ev) => (
                <tr key={ev.id} style={{ background: ev.is_anomaly ? 'rgba(244, 63, 94, 0.05)' : 'transparent' }}>
                  <td className="font-mono" style={{ color: '#64748b' }}>#{ev.id}</td>
                  <td style={{ color: '#94a3b8', fontSize: '12px' }}>
                    {new Date(ev.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="font-mono" style={{ fontSize: '12px' }}>
                    {ev.source_ip}:{ev.source_port || ''} → {ev.destination_ip}:{ev.destination_port || ''}
                  </td>
                  <td>
                    <span className="badge badge-info" style={{ fontSize: '10px' }}>{ev.protocol}</span>
                  </td>
                  <td className="font-mono">{ev.flow_duration.toFixed(3)}s</td>
                  <td className="font-mono">{Math.round(ev.flow_bytes).toLocaleString()} B</td>
                  <td className="font-mono">{ev.flow_packet_rate.toFixed(1)} pkt/s</td>
                  <td className="font-mono">{(ev.flow_byte_rate / 1024).toFixed(1)} KB/s</td>
                  <td className="font-mono" style={{ color: ev.is_anomaly ? '#f87171' : '#34d399', fontWeight: 600 }}>
                    {ev.anomaly_score.toFixed(3)}
                  </td>
                  <td>
                    {ev.is_anomaly ? (
                      <span className="badge badge-critical" style={{ fontSize: '10px' }}>ANOMALOUS</span>
                    ) : (
                      <span className="badge badge-low" style={{ fontSize: '10px' }}>BENIGN</span>
                    )}
                  </td>
                  <td>
                    <button
                      onClick={() => setInspectedEvent(ev)}
                      className="btn btn-secondary"
                      style={{ padding: '3px 8px', fontSize: '11px' }}
                    >
                      <Eye size={12} /> Features
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>

        {/* Pagination Bar */}
        <div style={{
          display: 'flex', justifyContent: 'space-between', alignItems: 'center',
          padding: '12px 18px', borderTop: '1px solid var(--border-subtle)', background: 'var(--bg-sidebar)'
        }}>
          <div style={{ fontSize: '12px', color: '#64748b' }}>
            Showing {events.length > 0 ? skip + 1 : 0} to {Math.min(skip + limit, total)} of {total.toLocaleString()} flows
          </div>
          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              disabled={skip === 0}
              onClick={() => setSkip(Math.max(0, skip - limit))}
              className="btn btn-secondary"
              style={{ padding: '4px 10px', fontSize: '11px' }}
            >
              <ChevronLeft size={13} /> Prev
            </button>
            <button
              disabled={skip + limit >= total}
              onClick={() => setSkip(skip + limit)}
              className="btn btn-secondary"
              style={{ padding: '4px 10px', fontSize: '11px' }}
            >
              Next <ChevronRight size={13} />
            </button>
          </div>
        </div>
      </div>

      {/* Feature Inspector Modal */}
      {inspectedEvent && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(8px)',
          display: 'flex', justifyContent: 'center', alignItems: 'center',
          zIndex: 1000, padding: '20px'
        }}>
          <div className="glass-panel" style={{
            width: '100%', maxWidth: '650px', padding: '24px', background: '#0e1422'
          }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <div>
                <h3 style={{ fontSize: '16px', fontWeight: 700, color: '#f8fafc' }}>
                  Flow #{inspectedEvent.id} Feature Vector
                </h3>
                <div style={{ fontSize: '12px', color: '#64748b' }}>
                  Canonical 10-Feature Normalized Schema (v2.0)
                </div>
              </div>
              <button onClick={() => setInspectedEvent(null)} className="btn btn-secondary" style={{ padding: '5px' }}>
                Close
              </button>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '10px' }}>
              {[
                { label: 'Flow Duration', value: `${inspectedEvent.flow_duration.toFixed(6)} s` },
                { label: 'Flow Bytes', value: `${inspectedEvent.flow_bytes.toLocaleString()} bytes` },
                { label: 'Flow Byte Rate', value: `${inspectedEvent.flow_byte_rate.toFixed(2)} B/s` },
                { label: 'Flow Packet Rate', value: `${inspectedEvent.flow_packet_rate.toFixed(2)} pkt/s` },
                { label: 'Avg Packet Size', value: `${inspectedEvent.pkt_size_avg.toFixed(2)} bytes` },
                { label: 'Down / Up Ratio', value: inspectedEvent.down_up_ratio.toFixed(4) },
                { label: 'Anomaly Score', value: inspectedEvent.anomaly_score.toFixed(4) },
                { label: 'Active Model', value: inspectedEvent.model_name || 'N/A' },
              ].map((item, idx) => (
                <div key={idx} style={{ background: '#111827', padding: '10px 14px', borderRadius: '6px', border: '1px solid #1e293b' }}>
                  <div style={{ fontSize: '11px', color: '#64748b' }}>{item.label}</div>
                  <div className="font-mono" style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc', marginTop: '2px' }}>
                    {item.value}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

    </div>
  );
};
