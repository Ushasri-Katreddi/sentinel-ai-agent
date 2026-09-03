export interface Threat {
  id: number;

  // ==============================
  // EVENT TIMESTAMP
  // ==============================

  // Time when the original security event occurred
  timestamp: string;

  // Time when Sentinel actually detected/processed the threat
  detected_at: string;

  // ==============================
  // ORIGINAL SECURITY EVENT
  // ==============================

  source_ip: string;

  destination_ip: string | null;

  username: string | null;

  event: string | null;

  failed_attempts: number | null;

  country: string | null;

  device: string | null;

  // ==============================
  // FINAL THREAT RESULT
  // ==============================

  score: number;

  severity: string;

  attack: string;

  confidence: number;

  recommendation: string;

  // ==============================
  // RULE-BASED ANALYSIS
  // ==============================

  score_breakdown: Record<string, number> | null;

  // ==============================
  // IOC ANALYSIS
  // ==============================

  malicious_ip: boolean;

  abuse_score: number | null;

  ioc_country: string | null;

  isp: string | null;

  intelligence_source: string | null;

  // ==============================
  // MACHINE LEARNING ANALYSIS
  // ==============================

  ml_prediction: string | null;

  ml_attack_probability: number | null;

  ml_confidence: number | null;

  ml_model_version: string | null;

  ml_result_source: string | null;
}