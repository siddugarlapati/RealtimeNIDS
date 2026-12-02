import React, { useState, useEffect } from 'react';
import { ModelsStatus } from '../types';
import { fetchModelsStatus, activateModel } from '../api';
import { Cpu, CheckCircle, Shield, Sliders, RefreshCw, Layers, ArrowRight } from 'lucide-react';

interface ModelManagementProps {
  onModelSwitched: () => void;
}

export const ModelManagement: React.FC<ModelManagementProps> = ({ onModelSwitched }) => {
  const [modelStatus, setModelStatus] = useState<ModelsStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [switching, setSwitching] = useState<string | null>(null);

  const loadStatus = async () => {
    setLoading(true);
    try {
      const data = await fetchModelsStatus();
      setModelStatus(data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const handleActivate = async (modelId: string) => {
    setSwitching(modelId);
    try {
      await activateModel(modelId);
      await loadStatus();
      onModelSwitched();
    } catch (err: any) {
      alert(err.message || 'Model activation failed');
    } finally {
      setSwitching(null);
    }
  };

  if (!modelStatus) {
    return (
      <div style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
        <Cpu size={32} className="pulse-beacon" style={{ margin: '0 auto 12px' }} />
        <div>Querying model supervisor...</div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      
      {/* Header Banner */}
      <div className="glass-panel" style={{ padding: '20px 24px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span className="badge badge-low">ACTIVE ARCHITECTURE</span>
              <span style={{ fontSize: '12px', color: '#64748b' }}>Schema {modelStatus.schema_version}</span>
            </div>
            <h2 style={{ fontSize: '22px', fontWeight: 700, color: '#f8fafc', marginTop: '6px', textTransform: 'capitalize' }}>
              {modelStatus.active_model.replace('_', ' ')} Anomaly Detector
            </h2>
            <div style={{ fontSize: '13px', color: '#94a3b8', marginTop: '4px' }}>
              Unsupervised baseline trained exclusively on benign traffic with calibrated quantile thresholding
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div style={{
              background: '#0b0f19', padding: '10px 16px', borderRadius: '8px',
              border: '1px solid #1e293b', textAlign: 'right'
            }}>
              <div style={{ fontSize: '11px', color: '#64748b' }}>CALIBRATED THRESHOLD</div>
              <div className="font-mono" style={{ fontSize: '16px', fontWeight: 700, color: '#38bdf8' }}>
                {modelStatus.threshold !== undefined ? modelStatus.threshold.toFixed(4) : 'N/A'}
              </div>
            </div>

            <button onClick={loadStatus} className="btn btn-secondary">
              <RefreshCw size={13} className={loading ? 'pulse-beacon' : ''} /> Refresh
            </button>
          </div>
        </div>
      </div>

      {/* Model Cards Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '16px' }}>
        {modelStatus.available_models.map((m) => {
          const isActive = m.is_active;
          return (
            <div
              key={m.id}
              className="glass-panel"
              style={{
                padding: '24px',
                border: isActive ? '1px solid #0284c7' : '1px solid var(--border-subtle)',
                background: isActive ? 'rgba(2, 132, 199, 0.05)' : 'var(--bg-card)',
                position: 'relative'
              }}
            >
              {isActive && (
                <div style={{
                  position: 'absolute', top: '16px', right: '16px',
                  display: 'flex', alignItems: 'center', gap: '4px',
                  color: '#38bdf8', fontSize: '11px', fontWeight: 600
                }}>
                  <CheckCircle size={14} /> ACTIVE INFERENCE
                </div>
              )}

              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '12px' }}>
                <div style={{
                  width: '36px', height: '36px', borderRadius: '8px',
                  background: m.id === 'autoencoder' ? 'rgba(99, 102, 241, 0.2)' : 'rgba(14, 165, 233, 0.2)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center'
                }}>
                  <Cpu size={18} color={m.id === 'autoencoder' ? '#818cf8' : '#38bdf8'} />
                </div>
                <div>
                  <h3 style={{ fontSize: '16px', fontWeight: 700, color: '#f8fafc' }}>{m.name}</h3>
                  <span style={{ fontSize: '11px', color: '#64748b' }}>{m.algorithm}</span>
                </div>
              </div>

              <p style={{ fontSize: '13px', color: '#94a3b8', lineHeight: 1.5, marginBottom: '20px' }}>
                {m.description}
              </p>

              <div style={{
                display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '10px',
                background: '#0b0f19', padding: '12px', borderRadius: '8px', marginBottom: '20px',
                border: '1px solid #1e293b', fontSize: '12px'
              }}>
                <div>
                  <div style={{ color: '#64748b', fontSize: '11px' }}>THRESHOLD METRIC</div>
                  <div style={{ fontWeight: 600, color: '#f8fafc', marginTop: '2px' }}>
                    {m.id === 'autoencoder' ? 'Reconstruction MSE' : 'Negative Score Samples'}
                  </div>
                </div>
                <div>
                  <div style={{ color: '#64748b', fontSize: '11px' }}>DECISION BOUND</div>
                  <div className="font-mono" style={{ fontWeight: 600, color: '#38bdf8', marginTop: '2px' }}>
                    {m.threshold !== undefined ? m.threshold.toFixed(4) : '0.5000'}
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ fontSize: '11px', color: '#64748b' }}>
                  Target: 10 Bidirectional Flow Features
                </div>

                {isActive ? (
                  <span className="badge badge-low" style={{ padding: '6px 12px' }}>
                    SERVING LIVE
                  </span>
                ) : (
                  <button
                    disabled={switching !== null}
                    onClick={() => handleActivate(m.id)}
                    className="btn btn-primary"
                    style={{ padding: '6px 14px', fontSize: '12px' }}
                  >
                    {switching === m.id ? 'Activating...' : 'Activate Model'} <ArrowRight size={13} />
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Feature Specification Card */}
      <div className="glass-panel" style={{ padding: '20px' }}>
        <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#f8fafc', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Layers size={16} color="#0ea5e9" /> Strict 10-Feature Input Dimension Contract
        </h3>
        <p style={{ fontSize: '12px', color: '#94a3b8', marginBottom: '14px' }}>
          To prevent target leakage and ensure zero distribution drift between training and inference, both models accept identical ordered inputs:
        </p>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
          {[
            'flow_duration (s)',
            'fwd_bytes',
            'bwd_bytes',
            'flow_bytes',
            'flow_byte_rate (B/s)',
            'flow_packet_rate (pkt/s)',
            'pkt_size_avg (B/pkt)',
            'down_up_ratio',
            'fwd_pkt_rate (pkt/s)',
            'bwd_pkt_rate (pkt/s)',
          ].map((feat, i) => (
            <span key={i} className="font-mono" style={{
              background: '#111827', border: '1px solid #1e293b',
              padding: '4px 10px', borderRadius: '6px', fontSize: '11px', color: '#38bdf8'
            }}>
              {feat}
            </span>
          ))}
        </div>
      </div>

    </div>
  );
};
