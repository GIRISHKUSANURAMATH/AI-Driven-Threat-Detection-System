// Response shapes of the FastAPI backend (/api/v1). Keep in step with
// backend/threat_api/schemas and api/v1/*.py.

export type Role = 'viewer' | 'analyst' | 'admin'

export interface TokenResponse {
  access_token: string
  token_type: 'bearer'
  expires_in: number
  must_change_password: boolean
}

export interface Me {
  id: number
  username: string
  role: Role
  must_change_password: boolean
  last_login_at: string | null
  password_changed_at: string | null
  created_at: string
}

export interface ApiErrorBody {
  error: { code: string; message: string; request_id?: string | null; details?: unknown }
}

export type RunStatus = 'pending' | 'running' | 'completed' | 'failed'
export type Verdict = 'attack' | 'suspicious' | 'benign'
export type Band = 'low' | 'medium' | 'high'
export type AlertStatus = 'new' | 'investigating' | 'resolved'
export type Disposition = 'true_positive' | 'false_positive' | 'benign' | 'inconclusive'

export interface Run {
  id: string
  source: 'upload'
  status: RunStatus
  error_code: string | null
  filename: string
  file_sha256: string
  file_bytes: number
  allow_duplicate: boolean
  rows_received: number
  rows_scored: number
  rows_rejected: number
  rejection_summary: Record<string, unknown> | null
  has_ground_truth: boolean
  labelled_summary: Record<string, unknown> | null
  model_version: string
  attack_threshold: number
  anomaly_threshold_percentile: number
  attack_count: number | null
  suspicious_count: number | null
  benign_count: number | null
  category_counts: Record<string, number> | null
  created_by: number
  created_at: string
  started_at: string | null
  finished_at: string | null
  duration_ms: number | null
  alerts_generated: boolean
  alert_count: number | null
  alert_overflow_count: number | null
  alert_eligible_flows: number | null
}

export interface Page<T> {
  items: T[]
  page: number
  page_size: number
  total: number
}

export interface FlowRecord {
  run_id: string
  row_number: number
  flow_id: string | null
  verdict: Verdict
  predicted_category: string
  category_reliability: 'normal' | 'low' | 'unknown'
  attack_score: number
  category_confidence: number
  anomaly_percentile: number
  is_anomalous: boolean
  notes: string[] | null
  proto: string
  service: string
  state: string
  dur: number
  spkts: number
  dpkts: number
  sbytes: number
  dbytes: number
  ground_truth_category: string | null
  ground_truth_label: number | null
}

export interface Alert {
  id: number
  run_id: string
  policy_id: number
  rank: number
  band: Band
  is_overflow: boolean
  verdict: 'attack'
  predicted_category: string | null
  proto: string | null
  service: string | null
  state: string | null
  member_count: number
  max_score: number
  min_score: number
  top_row_number: number
  high_volume: boolean
  status: AlertStatus
  disposition: Disposition | null
  assignee_id: number | null
  row_version: number
  event_count: number
  created_at: string
  updated_at: string
}

export interface AlertPage {
  items: Alert[]
  next_before_id: number | null
}

export interface RunAlerts {
  run_id: string
  alerts_generated: boolean
  alert_policy_id: number | null
  alert_count: number
  alert_overflow_count: number
  alert_eligible_flows: number | null
  items: Alert[]
}

export interface AlertEvent {
  seq: number
  actor_id: number
  actor_username: string | null
  action: string
  from_status: string
  to_status: string
  assignee_id: number | null
  /** The assigned account's username, on assign events. */
  assignee_username?: string | null
  disposition: string | null
  note: string | null
  row_version: number
  occurred_at: string
}

export interface Member {
  row_number: number
  flow_id: string | null
  verdict: 'attack'
  predicted_category: string
  category_reliability: string
  attack_score: number
  category_confidence: number
  anomaly_percentile: number
  is_anomalous: boolean
  notes: string[] | null
  proto: string
  service: string
  state: string
  dur: number
  [key: string]: unknown
}

export interface MemberPage {
  alert_id: number
  items: Member[]
  next_after_score: number | null
  next_after_row: number | null
}

export type WorkflowAction = 'acknowledge' | 'assign' | 'unassign' | 'resolve' | 'reopen' | 'note'

export interface ActionRequest {
  action: WorkflowAction
  row_version: number
  assignee_id?: number
  disposition?: Disposition
  note?: string
}

export interface ActionResult {
  changed: boolean
  alert: Alert
}

export interface AssignableUser {
  id: number
  username: string
  role: 'analyst' | 'admin'
}

export interface RecentRun {
  id: string
  filename: string
  status: RunStatus
  created_at: string
  finished_at: string | null
  rows_scored: number
  attack_count: number | null
  suspicious_count: number | null
  benign_count: number | null
  alert_count: number | null
  alerts_generated: boolean
  model_version: string
}

export interface Summary {
  generated_at: string
  runs_total: number
  runs_by_status: Record<string, number>
  flows_scored: number
  verdicts: Record<Verdict, number>
  /** Completed runs with no alerts: they finished before alerting existed (never backfilled). */
  runs_without_alerts: number
  attack_verdicts_without_alerts: number
  /** Flows of alerted runs that met the alert policy (attack verdict, score >= alert_min_score). */
  alert_eligible_flows: number
  alert_min_score: number
  alerts_total: number
  alerts_by_band: Record<Band, number>
  alerts_by_status: Record<AlertStatus, number>
  alerts_open: number
  alerts_open_assigned_to_me: number
  alerts_high_volume: number
  alert_categories: Record<string, number>
  timeline: { day: string; alerts: number; attack_flows: number; runs_completed: number }[]
  recent_runs: RecentRun[]
}

export interface ModelStatus {
  status: string
  version: string | null
  problem: string | null
  message: string | null
}

export interface ModelSummary {
  version: string
  metadata_status: 'ok' | 'unreadable' | 'version_mismatch'
  created_at_utc: string | null
  selected_model: string | null
  data_source: string | null
  test_macro_f1: number | null
  is_active: boolean
  is_loaded: boolean
}

export interface ModelList {
  active_version: string | null
  model: ModelStatus
  items: ModelSummary[]
}

export interface BinaryMetrics {
  threshold: number | null
  precision: number | null
  recall: number | null
  false_positive_rate: number | null
  false_negative_rate: number | null
  f1?: number | null
  accuracy?: number | null
  roc_auc?: number | null
}

export interface CategoryReliability {
  validation_precision: number | null
  validation_recall: number | null
  validation_support: number | null
  reliability: 'normal' | 'low' | 'unknown'
}

export interface CategoryTestMetrics {
  precision: number | null
  recall: number | null
  f1: number | null
  support: number | null
}

export interface Evaluation {
  source: string
  reliability_rule: string
  validation_macro_f1: number | null
  test_macro_f1: number | null
  test_accuracy: number | null
  test_binary_at_threshold: BinaryMetrics
  categories: Record<string, CategoryReliability>
  test_categories: Record<string, CategoryTestMetrics>
  test_confusion_matrix: { labels: string[]; rows_true_cols_predicted: number[][] } | null
}

export interface ModelDetail {
  summary: ModelSummary
  details: {
    selection_rule: string | null
    attack_threshold: number | null
    anomaly_threshold_percentile: number | null
    class_names: string[]
    input_features: string[]
    model_input_column_count: number | null
    features_dropped_by_selection: string[]
    excluded_features: string[]
    training_rows: { train_fit_rows?: number | null; validation_rows?: number | null; test_rows?: number | null }
  }
  evaluation: Evaluation | null
}

export interface Readiness {
  status: 'ready' | 'not_ready'
  database: 'ok' | 'error'
  model: ModelStatus
  model_checks: { name: string; passed: boolean; detail: string }[]
  storage: 'ok' | 'degraded' | 'refused' | 'unknown'
  storage_blocked: string[]
  storage_pending: string[]
  alert_policy: 'ok' | 'mismatch' | 'unknown'
}

export interface AuditEntry {
  id: number
  occurred_at: string
  user_id: number | null
  username_snapshot: string | null
  action: string
  target_type: string | null
  target_id: string | null
  outcome: string
  request_id: string | null
  client_ip: string | null
  details: Record<string, unknown> | null
}

export interface AuditPage {
  items: AuditEntry[]
  next_before_id: number | null
}

export interface Account {
  id: number
  username: string
  role: Role
  is_active: boolean
  must_change_password: boolean
  locked_until: string | null
  last_login_at: string | null
  created_at: string
}
