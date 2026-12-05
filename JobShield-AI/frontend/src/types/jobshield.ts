export type RiskCategory = "Low Risk" | "Medium Risk" | "High Risk";
export type PredictionLabel = "Legitimate" | "Fraudulent";
export type DriftSeverity = "None" | "Low" | "Moderate" | "Critical";

export interface ModelIndicator {
  feature: string;
  label: string;
  value: string;
  log_odds_contribution: number;
  direction: string;
}

export interface MLPredictionResult {
  prediction: PredictionLabel;
  fraud_probability: number;
  legitimate_probability: number;
  risk_category: RiskCategory;
  threshold: number;
  model_version: string;
  input_completeness: number;
  warnings: string[];
  model_indicators: ModelIndicator[];
  input_signals: string[];
  explanation_method: string | null;
  disclaimer: string;
}

export interface AgentStepTrace {
  agent: string;
  status: "completed" | "fallback" | "skipped" | "error";
  summary: string;
  duration_ms: number;
  metadata?: Record<string, unknown>;
}

export interface FormFieldInfo {
  label: string;
  field_type: string;
  required: boolean;
  placeholder?: string | null;
  options: string[];
}

export interface PaymentIndicatorFinding {
  indicator_type: string;
  label: string;
  amount_text?: string | null;
  amount_value?: number | null;
  currency?: string | null;
  evidence: string;
  step_number: number;
}

export interface SensitiveDataFinding {
  category: string;
  label: string;
  severity: "low" | "medium" | "high" | "critical";
  reason: string;
  evidence: string;
  step_number: number;
}

export interface FormWalkStep {
  step_number: number;
  page_url?: string | null;
  page_title?: string | null;
  page_summary: string;
  fields_detected: string[];
  field_details: FormFieldInfo[];
  payment_indicators: string[];
  sensitive_requests: string[];
  trap_detected: boolean;
  status_state: "green" | "yellow" | "red" | "gray";
  risk_severity: "none" | "low" | "medium" | "high" | "critical";
  risk_type?: string | null;
  risk_details?: string | null;
  evidence_text?: string | null;
  amount_text?: string | null;
  action_taken?: string | null;
  inspected: boolean;
}

export interface FormWalkResult {
  enabled: boolean;
  completed: boolean;
  status: "completed" | "ats_read_only" | "blocked" | "unsupported" | "incomplete" | "disabled" | "error";
  status_reason?: string | null;
  ats_protected: boolean;
  ats_domain?: string | null;
  steps_visited: number;
  hidden_fee_found: boolean;
  payment_required: boolean;
  registration_fee?: string | null;
  registration_fee_amount?: number | null;
  fake_certificate_offer: boolean;
  sensitive_data_requested: boolean;
  sensitive_data_findings: SensitiveDataFinding[];
  payment_indicators: PaymentIndicatorFinding[];
  screenshot_base64?: string | null;
  screenshot_mime_type?: string | null;
  screenshot_step?: number | null;
  reached_final_submit: boolean;
  external_redirects: string[];
  warnings: string[];
  form_walk_trace: FormWalkStep[];
}

export interface AnalysisResponse {
  listing_id: string | null;
  snapshot_id: string | null;
  title: string;
  company_name: string | null;
  source_type: string;
  source_url: string | null;
  raw_text_preview: string;
  extracted_features: Record<string, unknown>;
  ml_result: MLPredictionResult;
  form_walk?: FormWalkResult | null;
  agent_trace: AgentStepTrace[];
  extraction_provider: string;
  created_at?: string | null;
}

export interface FieldChange {
  field: string;
  label: string;
  baseline_value: unknown;
  new_value: unknown;
  severity: "info" | "warning" | "critical";
  note: string;
}

export interface DriftReport {
  listing_id: string;
  baseline_fraud_prob: number;
  new_fraud_prob: number;
  prob_delta: number;
  baseline_risk_category: string;
  new_risk_category: string;
  bait_and_switch_detected: boolean;
  drift_severity: DriftSeverity;
  changed_fields: FieldChange[];
  drift_reasons: string[];
  summary: string;
  recommended_actions: string[];
}

export interface FollowUpResponse {
  follow_up_id: string | null;
  listing_id: string;
  channel: string;
  drift_report: DriftReport;
  followup_features: Record<string, unknown>;
  followup_ml_result: MLPredictionResult;
  agent_trace: AgentStepTrace[];
  created_at?: string | null;
}

export interface ListingSummary {
  id: string;
  title: string;
  company_name: string | null;
  source_type: string;
  source_url: string | null;
  fraud_probability: number;
  risk_category: RiskCategory;
  prediction: PredictionLabel;
  created_at: string | null;
  updated_at: string | null;
  follow_up_count: number;
  bait_and_switch_flagged: boolean;
}

export interface ListingDetail extends ListingSummary {
  raw_text: string | null;
  extracted_features: Record<string, unknown>;
  ml_result: MLPredictionResult;
  agent_trace: AgentStepTrace[];
  follow_ups: Array<{
    id: string;
    channel: string;
    follow_up_text: string;
    baseline_fraud_prob: number;
    new_fraud_prob: number;
    prob_delta: number;
    bait_and_switch_detected: boolean;
    drift_severity: DriftSeverity;
    changed_fields: FieldChange[];
    drift_reasons: string[];
    summary: string;
    created_at: string | null;
  }>;
  reports: Array<{
    id: string;
    report_type: string;
    reporter_note: string;
    created_at: string | null;
  }>;
}

export interface HealthResponse {
  status: string;
  ml_engine: {
    version?: string;
    threshold?: number;
    model_name?: string;
  };
  database: {
    backend: string;
    supabase_configured: boolean;
  };
  providers: {
    gemini_configured: boolean;
    groq_configured: boolean;
    tavily_configured: boolean;
  };
}

export interface ForensicReport {
  document_type: string;
  visual_anomalies: string[];
  pii_harvesting_flags: string[];
  payment_trap_flags: string[];
  extracted_text: string;
  forensic_verdict: "Clean" | "Suspicious" | "High-Risk Fraud";
  confidence_notes: string;
}

export interface ForensicAnalysisResponse {
  listing_id: string | null;
  snapshot_id: string | null;
  filename: string;
  mime_type: string;
  title: string;
  company_name: string | null;
  forensic_report: ForensicReport;
  extracted_features: Record<string, unknown>;
  ml_result: MLPredictionResult;
  drift_report: DriftReport | null;
  agent_trace: AgentStepTrace[];
  extraction_provider: string;
}

export interface BatchRowResult {
  row_index: number;
  title: string;
  company: string;
  prediction: PredictionLabel;
  risk_category: RiskCategory;
  fraud_probability: number;
  top_red_flags: string[];
}

export interface BatchAnalysisResponse {
  mode: "structured" | "raw_posting";
  total_rows: intLike;
  high_risk_count: number;
  medium_risk_count: number;
  low_risk_count: number;
  avg_fraud_probability: number;
  processing_time_ms: number;
  ml_inference_ms: number;
  rows: BatchRowResult[];
}

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  headline: string;
  location: string;
  target_roles: string[];
  skills: string[];
  created_at?: string | null;
  updated_at?: string | null;
}

export interface UserStats {
  total_scans: number;
  high_risk_count: number;
  follow_up_count: number;
  has_resume: boolean;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: UserProfile;
}

export interface ProfileMeResponse {
  user: UserProfile;
  stats: UserStats;
}

export interface ParsedResumeProfile {
  summary: string;
  skills: string[];
  preferred_roles: string[];
  experience_level: string;
  education: string;
  preferred_locations: string[];
  search_queries: string[];
}

export interface ResumeRecord {
  id: string;
  user_id: string;
  filename: string;
  raw_text_preview: string;
  raw_text: string;
  parsed_profile: ParsedResumeProfile;
  extraction_provider: string;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface RecommendedJob {
  title: string;
  company: string;
  location: string;
  work_mode: string;
  url: string;
  source_domain: string;
  match_score: number;
  matching_skills: string[];
  missing_skills: string[];
  match_reason: string;
  snippet: string;
}

export interface JobRecommendationsResponse {
  recommendation_id?: string | null;
  search_queries: string[];
  provider: string;
  jobs: RecommendedJob[];
  created_at?: string | null;
}

type intLike = number;
