import React, { useState } from 'react';
import { Shield, Activity, Bell, Database, Cpu, BarChart2, Play, Square, CheckCircle, AlertTriangle } from 'lucide-react';
import { startReplay, stopReplay, loginAdmin } from '../api';

interface NavbarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  wsConnected: boolean;
  unreviewedCount: number;
  activeModel: string;
  latencyMs: number;
  telemetryMode: string;
}

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  setActiveTab,
  wsConnected,
  unreviewedCount,
  activeModel,
  latencyMs,
  telemetryMode
}) => {
  const [isReplaying, setIsReplaying] = useState(false);
  const [replaySpeed, setReplaySpeed] = useState(2);
  const [loginMsg, setLoginMsg] = useState('');

  const handleToggleReplay = async () => {
    if (isReplaying) {
      await stopReplay();
      setIsReplaying(false);
    } else {
      await startReplay(replaySpeed, 300);
      setIsReplaying(true);
    }
  };

  const handleAdminAuth = async () => {
    try {
      await loginAdmin();
      setLoginMsg('Authenticated');
      setTimeout(() => setLoginMsg(''), 2500);
    } catch {
      setLoginMsg('Auth Failed');
    }
  };

  const navItems = [
    { id: 'overview', label: 'Security Overview', icon: Activity },
    { id: 'alerts', label: 'Alerts', icon: Bell, badge: unreviewedCount > 0 ? unreviewedCount : undefined },
    { id: 'events', label: 'Flow Explorer', icon: Database },
    { id: 'models', label: 'Model Governance', icon: Cpu },
    { id: 'evaluations', label: 'Benchmarks & Reports', icon: BarChart2 },
  ];

  return (
    <header className="glass-panel" style={{ margin: '12px 16px', padding: '12px 20px' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '16px' }}>
        
        {/* Brand / Logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{
            width: '38px', height: '38px', borderRadius: '10px',
            background: 'linear-gradient(135deg, #0ea5e9, #0284c7)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            boxShadow: '0 0 16px rgba(14, 165, 233, 0.4)'
          }}>
            <Shield size={22} color="#ffffff" />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span style={{ fontWeight: 700, fontSize: '16px', letterSpacing: '0.02em', color: '#f8fafc' }}>RealTimeNIDS</span>
              <span className="badge badge-low" style={{ fontSize: '10px' }}>AI-IDS v2.0</span>
            </div>
            <div style={{ fontSize: '11px', color: '#64748b' }}>Hybrid Anomaly & Signature Security Engine</div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className="btn"
                style={{
                  background: isActive ? 'rgba(14, 165, 233, 0.15)' : 'transparent',
                  color: isActive ? '#38bdf8' : '#94a3b8',
                  border: isActive ? '1px solid rgba(14, 165, 233, 0.4)' : '1px solid transparent',
                  padding: '7px 14px',
                  fontWeight: isActive ? 600 : 500,
                  position: 'relative'
                }}
              >
                <Icon size={16} />
                <span>{item.label}</span>
                {item.badge !== undefined && (
                  <span style={{
                    marginLeft: '4px', padding: '1px 6px', borderRadius: '10px',
                    fontSize: '10px', fontWeight: 700,
                    background: '#f43f5e', color: '#ffffff'
                  }}>
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Live Status Indicators & Replay Control */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          
          {/* Replay Widget */}
          <div style={{
            display: 'flex', alignItems: 'center', gap: '6px',
            background: 'var(--bg-sidebar)', padding: '4px 8px', borderRadius: '8px',
            border: '1px solid var(--border-subtle)'
          }}>
            <button
              onClick={handleToggleReplay}
              className={`btn ${isReplaying ? 'btn-danger' : 'btn-primary'}`}
              style={{ padding: '4px 10px', fontSize: '12px' }}
              title="Replay offline flow events"
            >
              {isReplaying ? <Square size={13} /> : <Play size={13} />}
              <span>{isReplaying ? 'Stop Replay' : 'Replay Flows'}</span>
            </button>
            <select
              value={replaySpeed}
              onChange={(e) => setReplaySpeed(Number(e.target.value))}
              className="input-control"
              style={{ padding: '3px 6px', fontSize: '11px', height: '28px' }}
              disabled={isReplaying}
            >
              <option value={1}>1x Speed</option>
              <option value={2}>2x Speed</option>
              <option value={5}>5x Burst</option>
            </select>
          </div>

          {/* Model & Latency Telemetry */}
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', fontSize: '11px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span style={{ color: '#64748b' }}>Model:</span>
              <span style={{ color: '#38bdf8', fontWeight: 600, textTransform: 'capitalize' }}>
                {activeModel.replace('_', ' ')}
              </span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span style={{ color: '#64748b' }}>Latency:</span>
              <span style={{ color: '#10b981', fontFamily: 'monospace' }}>{latencyMs}ms</span>
            </div>
          </div>

          {/* WebSocket Pulse Indicator */}
          <div style={{
            display: 'flex', alignItems: 'center', gap: '6px',
            padding: '5px 10px', borderRadius: '8px',
            background: wsConnected ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.1)',
            border: `1px solid ${wsConnected ? 'rgba(16, 185, 129, 0.3)' : 'rgba(239, 68, 68, 0.3)'}`
          }}>
            <div
              className={wsConnected ? 'pulse-beacon' : ''}
              style={{
                width: '8px', height: '8px', borderRadius: '50%',
                background: wsConnected ? '#10b981' : '#ef4444',
                boxShadow: wsConnected ? '0 0 8px #10b981' : '0 0 8px #ef4444'
              }}
            />
            <span style={{ fontSize: '11px', fontWeight: 600, color: wsConnected ? '#34d399' : '#f87171' }}>
              {wsConnected ? 'LIVE FEED' : 'DISCONNECTED'}
            </span>
          </div>

          {/* Admin Auth Button */}
          <button
            onClick={handleAdminAuth}
            className="btn btn-secondary"
            style={{ padding: '4px 10px', fontSize: '11px' }}
            title="Authenticate as Admin"
          >
            {loginMsg || 'Admin Auth'}
          </button>

        </div>

      </div>
    </header>
  );
};
