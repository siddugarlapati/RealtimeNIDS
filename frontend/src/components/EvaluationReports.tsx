import React, { useState, useEffect } from 'react';
import { ComparativeEvaluation } from '../types';
import { runBenchmarkEvaluation } from '../api';
import { BarChart2, CheckCircle, Play, Download, Zap, Shield, Cpu, RefreshCw } from 'lucide-react';

export const EvaluationReports: React.FC = () => {
  const [evalData, setEvalData] = useState<ComparativeEvaluation | null>(null);
  const [loading, setLoading] = useState(false);

  const runEvaluation = async () => {
    setLoading(true);
    try {
      const data = await runBenchmarkEvaluation();
      setEvalData(data);
    } catch (e) {
      console.error(e);
      alert('Failed to run benchmark evaluation');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runEvaluation();
  }, []);

  const handleExport = () => {
    if (!evalData) return;
    const blob = new Blob([JSON.stringify(evalData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai_ids_benchmark_report_${Date.now()}.json`;
    a.click();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      
      {/* Header Banner */}
      <div className="glass-panel" style={{ padding: '20px 24px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span className="badge badge-low">EMPIRICAL BENCHMARK</span>
              <span style={{ fontSize: '12px', color: '#64748b' }}>CIC-IDS2017 Held-out Benchmark Split</span>
            </div>
            <h2 style={{ fontSize: '22px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
              Model Comparison & Evaluation Metrics
            </h2>
            <div style={{ fontSize: '13px', color: '#94a3b8', marginTop: '4px' }}>
              Comparing Calibrated Isolation Forest vs. PyTorch Deep Autoencoder on identical held-out test traffic
            </div>
          </div>

          <div style={{ display: 'flex', gap: '10px' }}>
            <button
              onClick={handleExport}
              disabled={!evalData}
              className="btn btn-secondary"
            >
              <Download size={14} /> Export JSON Report
            </button>
            <button
              onClick={runEvaluation}
              disabled={loading}
              className="btn btn-primary"
            >
              <Play size={14} /> {loading ? 'Running Benchmark...' : 'Run Benchmark'}
            </button>
          </div>
        </div>
      </div>

      {loading && !evalData ? (
        <div style={{ padding: '60px', textAlign: 'center', color: '#94a3b8' }}>
          <RefreshCw size={32} className="pulse-beacon" style={{ margin: '0 auto 12px' }} />
          <div>Evaluating anomaly models against test dataset...</div>
        </div>
      ) : evalData ? (
        <>
          {/* Comparative Highlights */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '14px' }}>
            <div className="glass-card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '11px', color: '#64748b' }}>HIGHER F1 SCORE</div>
              <div style={{ fontSize: '20px', fontWeight: 700, color: '#38bdf8', marginTop: '6px' }}>
                {evalData.comparison.higher_f1}
              </div>
              <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
                Best balanced detection accuracy on attack patterns
              </div>
            </div>

            <div className="glass-card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '11px', color: '#64748b' }}>LOWER FALSE POSITIVE RATE</div>
              <div style={{ fontSize: '20px', fontWeight: 700, color: '#10b981', marginTop: '6px' }}>
                {evalData.comparison.lower_fpr}
              </div>
              <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
                Minimizes alert fatigue on benign business traffic
              </div>
            </div>

            <div className="glass-card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '11px', color: '#64748b' }}>FASTEST DETECTION LATENCY</div>
              <div style={{ fontSize: '20px', fontWeight: 700, color: '#a78bfa', marginTop: '6px' }}>
                {evalData.comparison.faster_latency}
              </div>
              <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
                Microseconds per flow inference latency
              </div>
            </div>
          </div>

          {/* Model Comparison Metrics Side-by-Side Table */}
          <div className="glass-panel" style={{ padding: '20px' }}>
            <h3 style={{ fontSize: '16px', fontWeight: 600, color: '#f8fafc', marginBottom: '14px' }}>
              Side-by-Side Performance Metrics
            </h3>

            <div className="table-container">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Evaluation Metric</th>
                    <th>Isolation Forest (Tree Partitioning)</th>
                    <th>Deep Autoencoder (Reconstruction MSE)</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    { label: 'Precision', k: 'precision', pct: true },
                    { label: 'Recall (Detection Rate)', k: 'recall', pct: true },
                    { label: 'F1 Score', k: 'f1_score', pct: false },
                    { label: 'False Positive Rate (FPR)', k: 'false_positive_rate', pct: true },
                    { label: 'False Negative Rate (FNR)', k: 'false_negative_rate', pct: true },
                    { label: 'Inference Latency', k: 'inference_latency_us', unit: 'µs/flow' },
                    { label: 'Total Samples Evaluated', k: 'total_samples', int: true },
                  ].map((row, idx) => {
                    const ifVal = (evalData.models.isolation_forest as any)[row.k];
                    const aeVal = (evalData.models.autoencoder as any)[row.k];
                    return (
                      <tr key={idx}>
                        <td style={{ fontWeight: 600, color: '#f8fafc' }}>{row.label}</td>
                        <td className="font-mono" style={{ fontSize: '14px', color: '#38bdf8' }}>
                          {row.pct ? `${(ifVal * 100).toFixed(2)}%` : row.unit ? `${ifVal} ${row.unit}` : row.int ? ifVal : ifVal.toFixed(4)}
                        </td>
                        <td className="font-mono" style={{ fontSize: '14px', color: '#818cf8' }}>
                          {row.pct ? `${(aeVal * 100).toFixed(2)}%` : row.unit ? `${aeVal} ${row.unit}` : row.int ? aeVal : aeVal.toFixed(4)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Confusion Matrices */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '16px' }}>
            
            {/* Isolation Forest Confusion Matrix */}
            <div className="glass-panel" style={{ padding: '20px' }}>
              <h4 style={{ fontSize: '15px', fontWeight: 600, color: '#38bdf8', marginBottom: '12px' }}>
                Isolation Forest Confusion Matrix
              </h4>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '10px' }}>
                <div style={{ background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.3)', padding: '14px', borderRadius: '8px', textAlign: 'center' }}>
                  <div style={{ fontSize: '11px', color: '#86efac' }}>TRUE NEGATIVES (BENIGN)</div>
                  <div className="font-mono" style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
                    {evalData.models.isolation_forest.confusion_matrix.tn.toLocaleString()}
                  </div>
                </div>
                <div style={{ background: 'rgba(239, 68, 68, 0.1)', border: '1px solid rgba(239, 68, 68, 0.3)', padding: '14px', borderRadius: '8px', textAlign: 'center' }}>
                  <div style={{ fontSize: '11px', color: '#fca5a5' }}>FALSE POSITIVES (FALSE ALERTS)</div>
                  <div className="font-mono" style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
                    {evalData.models.isolation_forest.confusion_matrix.fp.toLocaleString()}
                  </div>
                </div>
                <div style={{ background: 'rgba(245, 158, 11, 0.1)', border: '1px solid rgba(245, 158, 11, 0.3)', padding: '14px', borderRadius: '8px', textAlign: 'center' }}>
                  <div style={{ fontSize: '11px', color: '#fde68a' }}>FALSE NEGATIVES (MISSED)</div>
                  <div className="font-mono" style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
                    {evalData.models.isolation_forest.confusion_matrix.fn.toLocaleString()}
                  </div>
                </div>
                <div style={{ background: 'rgba(14, 165, 233, 0.1)', border: '1px solid rgba(14, 165, 233, 0.3)', padding: '14px', borderRadius: '8px', textAlign: 'center' }}>
                  <div style={{ fontSize: '11px', color: '#7dd3fc' }}>TRUE POSITIVES (DETECTED)</div>
                  <div className="font-mono" style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
                    {evalData.models.isolation_forest.confusion_matrix.tp.toLocaleString()}
                  </div>
                </div>
              </div>
            </div>

            {/* Deep Autoencoder Confusion Matrix */}
            <div className="glass-panel" style={{ padding: '20px' }}>
              <h4 style={{ fontSize: '15px', fontWeight: 600, color: '#818cf8', marginBottom: '12px' }}>
                Deep Autoencoder Confusion Matrix
              </h4>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '10px' }}>
                <div style={{ background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.3)', padding: '14px', borderRadius: '8px', textAlign: 'center' }}>
                  <div style={{ fontSize: '11px', color: '#86efac' }}>TRUE NEGATIVES (BENIGN)</div>
                  <div className="font-mono" style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
                    {evalData.models.autoencoder.confusion_matrix.tn.toLocaleString()}
                  </div>
                </div>
                <div style={{ background: 'rgba(239, 68, 68, 0.1)', border: '1px solid rgba(239, 68, 68, 0.3)', padding: '14px', borderRadius: '8px', textAlign: 'center' }}>
                  <div style={{ fontSize: '11px', color: '#fca5a5' }}>FALSE POSITIVES (FALSE ALERTS)</div>
                  <div className="font-mono" style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
                    {evalData.models.autoencoder.confusion_matrix.fp.toLocaleString()}
                  </div>
                </div>
                <div style={{ background: 'rgba(245, 158, 11, 0.1)', border: '1px solid rgba(245, 158, 11, 0.3)', padding: '14px', borderRadius: '8px', textAlign: 'center' }}>
                  <div style={{ fontSize: '11px', color: '#fde68a' }}>FALSE NEGATIVES (MISSED)</div>
                  <div className="font-mono" style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
                    {evalData.models.autoencoder.confusion_matrix.fn.toLocaleString()}
                  </div>
                </div>
                <div style={{ background: 'rgba(14, 165, 233, 0.1)', border: '1px solid rgba(14, 165, 233, 0.3)', padding: '14px', borderRadius: '8px', textAlign: 'center' }}>
                  <div style={{ fontSize: '11px', color: '#7dd3fc' }}>TRUE POSITIVES (DETECTED)</div>
                  <div className="font-mono" style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc', marginTop: '6px' }}>
                    {evalData.models.autoencoder.confusion_matrix.tp.toLocaleString()}
                  </div>
                </div>
              </div>
            </div>

          </div>
        </>
      ) : null}

    </div>
  );
};
