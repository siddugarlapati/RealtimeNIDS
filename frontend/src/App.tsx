import React, { useState, useEffect, useRef } from 'react';
import { StatsData, Alert, NetworkEvent } from './types';
import { fetchStats } from './api';
import { Navbar } from './components/Navbar';
import { Overview } from './components/Overview';
import { AlertsView } from './components/AlertsView';
import { EventExplorer } from './components/EventExplorer';
import { ModelManagement } from './components/ModelManagement';
import { EvaluationReports } from './components/EvaluationReports';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<string>('overview');
  const [stats, setStats] = useState<StatsData | null>(null);
  const [wsConnected, setWsConnected] = useState<boolean>(false);
  const [liveEvents, setLiveEvents] = useState<NetworkEvent[]>([]);
  const [selectedAlertModal, setSelectedAlertModal] = useState<Alert | null>(null);

  const wsRef = useRef<WebSocket | null>(null);

  // Poll stats every 5s as a durable fallback alongside WebSockets
  const refreshStats = async () => {
    try {
      const data = await fetchStats();
      setStats(data);
    } catch (e) {
      console.error('Error fetching statistics:', e);
    }
  };

  useEffect(() => {
    refreshStats();
    const interval = setInterval(refreshStats, 5000);
    return () => clearInterval(interval);
  }, []);

  // WebSocket Live Ingestion Connection
  useEffect(() => {
    let ws: WebSocket;
    let reconnectTimeout: any;

    const connectWs = () => {
      const wsProtocol = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsHost = typeof window !== 'undefined' ? window.location.host : 'localhost:8001';
      const wsUrl = (import.meta as any).env?.VITE_WS_URL || `${wsProtocol}//${wsHost}/ws/telemetry`;
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        setWsConnected(true);
      };

      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data);
          if (payload.type === 'TELEMETRY_EVENT') {
            if (payload.event) {
              setLiveEvents((prev) => [payload.event, ...prev.slice(0, 49)]);
            }
            if (payload.stats) {
              setStats((prev) => prev ? {
                ...prev,
                total_events: payload.stats.events_processed,
                total_anomalies: payload.stats.anomalies_detected,
                total_alerts: payload.stats.alerts_generated,
                pipeline_health: {
                  ...prev.pipeline_health,
                  last_latency_ms: payload.stats.latency_ms
                }
              } : prev);
            }
          }
        } catch (err) {
          console.error('Error processing websocket message', err);
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        reconnectTimeout = setTimeout(connectWs, 3000);
      };

      ws.onerror = () => {
        setWsConnected(false);
        ws.close();
      };

      wsRef.current = ws;
    };

    connectWs();

    return () => {
      clearTimeout(reconnectTimeout);
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, []);

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      
      {/* Top Application Header */}
      <Navbar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        wsConnected={wsConnected}
        unreviewedCount={stats?.unreviewed_alerts || 0}
        activeModel={stats?.pipeline_health?.active_model || 'isolation_forest'}
        latencyMs={stats?.pipeline_health?.last_latency_ms || 0}
        telemetryMode={stats?.pipeline_health?.telemetry_mode || 'sample'}
      />

      {/* Main Content Body */}
      <main style={{ flex: 1, padding: '0 16px 24px', maxWidth: '1600px', width: '100%', margin: '0 auto' }}>
        {activeTab === 'overview' && (
          <Overview
            stats={stats}
            liveEvents={liveEvents}
            onSelectAlert={(a) => setSelectedAlertModal(a)}
            onNavigateTab={(tab) => setActiveTab(tab)}
          />
        )}

        {activeTab === 'alerts' && (
          <AlertsView
            selectedAlertModal={selectedAlertModal}
            onCloseModal={() => setSelectedAlertModal(null)}
            onSelectAlert={(a) => setSelectedAlertModal(a)}
          />
        )}

        {activeTab === 'events' && <EventExplorer />}

        {activeTab === 'models' && (
          <ModelManagement onModelSwitched={refreshStats} />
        )}

        {activeTab === 'evaluations' && <EvaluationReports />}
      </main>

      {/* Footer */}
      <footer style={{
        textAlign: 'center', padding: '16px', fontSize: '11px', color: '#64748b',
        borderTop: '1px solid var(--border-subtle)', background: 'var(--bg-main)'
      }}>
        RealTimeNIDS AI Anomaly-Based Intrusion Detection System &bull; Production Release &bull; Zeek Flow Telemetry &bull; Hybrid AI (Isolation Forest &amp; PyTorch Autoencoders)
      </footer>

    </div>
  );
};
export default App;
