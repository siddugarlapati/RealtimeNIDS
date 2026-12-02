export interface StatsData {
  total_events: number;
  total_anomalies: number;
  total_alerts: number;
  unreviewed_alerts: number;
  severity_counts: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
    INFORMATIONAL: number;
  };
  pipeline_health: {
    is_running: boolean;
    telemetry_mode: string;
    events_processed: number;
    anomalies_detected: number;
    alerts_generated: number;
    dropped_events: number;
    queue_size: number;
    average_latency_ms: number;
    last_latency_ms: number;
    active_model: string;
    zeek_collector_healthy: boolean;
  };
  recent_alerts: Alert[];
}

export interface Alert {
  id: number;
  alert_uuid: string;
  event_id?: number;
  timestamp: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  threat_type: string;
  title: string;
  description: string;
  source_ip: string;
  destination_ip: string;
  source_port?: number;
  destination_port?: number;
  protocol: string;
  anomaly_score: number;
  confidence: number;
  model_name?: string;
  model_version?: string;
  explanation?: {
    summary?: string;
    evidence?: string[];
    top_contributors?: Array<{
      feature: string;
      deviation_ratio?: number;
      reconstruction_error?: number;
      observed_value: number;
      baseline_median?: number;
    }>;
    signature_matches?: Array<{
      rule_name: string;
      description: string;
      rule_severity: string;
    }>;
    anomaly_hypothesis?: string;
    recommended_action?: string;
  };
  status: 'NEW' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';
  analyst_notes?: string;
  reviewed_by?: string;
  reviewed_at?: string;
}

export interface NetworkEvent {
  id: number;
  event_uuid: string;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  source_port?: number;
  destination_port?: number;
  protocol: string;
  service?: string;
  conn_state?: string;
  flow_duration: number;
  flow_bytes: number;
  flow_byte_rate: number;
  flow_packet_rate: number;
  pkt_size_avg: number;
  down_up_ratio: number;
  is_anomaly: boolean;
  anomaly_score: number;
  model_name?: string;
}

export interface ModelInfo {
  id: string;
  name: string;
  type: string;
  algorithm: string;
  is_active: boolean;
  description: string;
  threshold?: number;
}

export interface ModelsStatus {
  active_model: string;
  is_fitted: boolean;
  schema_version: string;
  threshold?: number;
  available_models: ModelInfo[];
}

export interface EvaluationResult {
  model_name: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  false_negative_rate: number;
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  confusion_matrix: {
    tn: number;
    fp: number;
    fn: number;
    tp: number;
  };
  total_samples: number;
  inference_latency_us: number;
  evaluated_at: number;
}

export interface ComparativeEvaluation {
  dataset_name: string;
  evaluation_timestamp: number;
  sample_count: number;
  models: {
    isolation_forest: EvaluationResult;
    autoencoder: EvaluationResult;
  };
  comparison: {
    higher_f1: string;
    lower_fpr: string;
    faster_latency: string;
  };
}
