export interface Sample {
  sample_id: string;
  filename: string;
  sha256: string;
  sha1: string;
  md5: string;
  size: number;
  mime_type: string;
  architecture: string;
  submitted_by: string;
  status: string;
  risk_score: number | null;
  risk_level: string;
  verdict: string;
  created_at: string | null;
}

export interface AnalysisStage {
  name: string;
  status: "PENDING" | "RUNNING" | "COMPLETED" | "SKIPPED" | "FAILED";
  detail: Record<string, unknown> | null;
  error: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Analysis {
  analysis_id: string;
  status: string;
  current_stage: string;
  error: string;
  risk_breakdown: RiskBreakdown | null;
  summary: Record<string, unknown> | null;
  created_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  stages?: AnalysisStage[];
}

export interface RiskContribution {
  points: number;
  max: number;
  reasons: string[];
}

export interface RiskBreakdown {
  score: number;
  level: string;
  verdict: string;
  raw_total: number;
  max_total: number;
  attainable_max: number;
  contributions: Record<string, RiskContribution>;
}

export interface IntelRecord {
  provider: string;
  object_type: string;
  object_id: string;
  verdict: string;
  score: number | null;
  categories: string[];
  relationships: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
  raw_reference: string;
  data: Record<string, unknown>;
  retrieved_at: string | null;
}

export interface YARAMatch {
  rule_name: string;
  family: string;
  severity: string;
  tags: string[];
  description: string;
  matched_strings: Array<{ identifier: string; offset: number; data: string }>;
  created_at: string;
}

export interface IOC {
  type: string;
  value: string;
  source: string;
  confidence: number;
  first_seen: string;
  /** Evidence-based deployability score (0..1); null when unscored. */
  score?: number | null;
  /** True when the scorer classified this as benign infrastructure. */
  filtered?: boolean;
  /** Human-readable explanation of the score / filter decision. */
  reasons?: string[] | null;
}

export interface Detection {
  id: number;
  detection_id: string;
  name: string;
  description: string;
  severity: string;
  confidence: number;
  technique_id: string;
  technique_name: string;
  tactic: string;
  count: number;
  evidence: string[];
  created_at: string;
}

export interface DetectionSummary {
  total: number;
  by_severity: Record<string, number>;
  /** ATT&CK technique IDs (not objects), sorted. */
  techniques: string[];
  /** Worst severity present, e.g. "CRITICAL" or "INFO" when empty. */
  highest: string;
}

export interface AttackObservation {
  technique_id: string;
  technique_name: string;
  tactic: string;
  source: string;
  evidence: string[];
  confidence: number;
  timestamp: string;
}

export interface TimelineEvent {
  id: number;
  event_type: string;
  source: string;
  description: string;
  severity: string;
  confidence: number;
  metadata: Record<string, unknown>;
  timestamp: string | null;
}

export interface Case {
  case_number: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  assigned_to: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface Evidence {
  evidence_number: string;
  filename: string;
  sha256: string;
  sha1: string;
  md5: string;
  size: number;
  mime_type: string;
  acquired_by: string;
  acquired_at: string;
  source: string;
  action: string;
  integrity_status: string;
}

export interface BehaviorEvent {
  id: number;
  event_type: string;
  source: string;
  process: string;
  pid: number | null;
  parent_pid: number | null;
  command_line: string;
  target: string;
  severity: string;
  confidence: number;
  detail: Record<string, unknown>;
  timestamp: string;
}

export interface SandboxArtifact {
  name: string;
  size: number;
  file_type: string;
  executable: boolean;
  skipped: boolean;
  reason: string;
  sha256: string;
  event_count: number;
  verdict: string;
  score: number | null;
  evidence: string[];
  yara_matches: Array<{ rule_name: string; family: string; severity: string }>;
}

export interface SandboxRun {
  run_id: string;
  backend: string;
  vm_name: string;
  status: string;
  /** When the run row was created (used by the history list). */
  created_at?: string | null;
  timeout_seconds: number;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  exit_code: number | null;
  process_count: number;
  file_event_count: number;
  network_event_count: number;
  artifacts: SandboxArtifact[] | null;
  screenshots: string[];
  /** Filename of the screen recording (`recording.webm`) or "" when absent. */
  video?: string;
  /** True when the run produced screenshots, a video or per-artifact verdicts. */
  has_evidence?: boolean;
  /** Behavioural baseline subtraction summary for this run. */
  baseline?: {
    active: boolean;
    source: string;
    scope_key?: string;
    signatures?: number;
    known_events?: number;
    suppressed?: number;
    kept?: number;
    live_suppressed?: number;
  };
  /** Path to the PCAP capture file (VirtualBox NIC trace). */
  pcap?: string;
  /** Path to the memory dump file (Volatility 3 analysable). */
  memory_dump?: string;
  /** VRDE (RDP) port for live interactive desktop, when enabled. */
  vrde_port?: number | null;
  error: string;
}

export interface DetonateResponse {
  run: SandboxRun;
  sample: SandboxSampleMeta | null;
  artifacts: SandboxArtifact[];
}

export interface SampleDetail {
  sample: Sample;
  analyses: Analysis[];
  latest_analysis: Analysis | null;
  stages: AnalysisStage[];
  static: Record<string, unknown> | null;
  intel: IntelRecord[];
  yara_matches: YARAMatch[];
  iocs: IOC[];
  attacks: AttackObservation[];
  behavior_events: BehaviorEvent[];
  detections?: Detection[];
  detection_summary?: DetectionSummary | null;
  baseline?: Record<string, unknown> | null;
  pcap?: PCAPResult | null;
  memory?: MemoryResult | null;
  sandbox_run: SandboxRun | null;
  timeline: TimelineEvent[];
  cases: Case[];
  dna: Record<string, unknown> | null;
}

export interface PCAPResult {
  available: boolean;
  packets?: number;
  flows?: Array<{ src: string; sport: number; dst: string; dport: number; proto: string }>;
  dns_queries?: Array<{ query: string; type: string; src: string; dst: string }>;
  tls_sni?: string[];
  http_hosts?: string[];
  iocs?: IOC[];
}

export interface MemoryResult {
  available: boolean;
  suspicious?: boolean;
  suspicious_reasons?: string[];
  counts?: {
    processes: number;
    network: number;
    malfind: number;
    cmdline: number;
    dlls: number;
    services: number;
  };
}

export interface SandboxHostMemory {
  /** False when the host RAM could not be measured at all. */
  available?: boolean;
  free_mb?: number | null;
  total_mb?: number | null;
  /** The guest size the clone is configured for. */
  guest_mb?: number | null;
  /** Free RAM the driver requires before it will boot: guest_mb * min_free_ratio. */
  required_free_mb?: number | null;
  min_free_ratio?: number | null;
  /** Mirrors the preflight: false means the driver will refuse to boot. null = unknown. */
  sufficient?: boolean | null;
  /** Boots, but VirtualBox is overcommitting — the guest may thrash. */
  tight?: boolean | null;
}

export interface SandboxHostAv {
  platform?: string;
  available?: boolean;
  realtime_protection?: boolean | null;
  tamper_protection?: boolean | null;
  running_mode?: string;
  warning?: string;
}

export interface SandboxStatus {
  enabled: boolean;
  preferred_backend: string;
  backends: Array<{ backend: string; description: string; available: boolean; reason: string }>;
  selected: string | null;
  host_av?: SandboxHostAv;
  host_memory?: SandboxHostMemory;
}

export interface SandboxRunRow {
  run: SandboxRun;
  sample:
    | {
        filename: string;
        sha256: string;
        status: string;
        verdict: string;
        risk_score: number | null;
      }
    | null;
}

export interface SandboxRunsResponse {
  count: number;
  runs: SandboxRunRow[];
}

/** Result of deleting one or more stored detonations from history. */
export interface SandboxHistoryDeleteResult {
  /** Present on a single-run delete, omitted for a bulk response. */
  run_id?: string;
  deleted: string[];
  skipped: Array<{ run_id: string; reason: string }>;
  deleted_events: number;
  removed_run_dirs: number;
  removed_vms: string[];
  freed_bytes: number;
}

export interface SandboxSampleMeta {
  filename: string;
  sha256: string;
  status: string;
  verdict: string;
  risk_score: number | null;
}

/* WebSocket live-stream messages (see backend/app/routers/sandbox.py) */
export interface SandboxStreamMeta {
  type: "meta";
  run: SandboxRun;
  sample: SandboxSampleMeta | null;
}
export interface SandboxStreamPhase {
  type: "phase";
  phase: string;
  offset_ms: number;
}
export interface SandboxStreamEvent {
  type: "event";
  id: number;
  event_type: string;
  source: string;
  process: string;
  pid: number | null;
  parent_pid: number | null;
  command_line: string;
  target: string;
  severity: string;
  confidence: number;
  timestamp: string;
}
export interface SandboxStreamDone {
  type: "done";
  run: SandboxRun;
  summary: {
    status: string;
    backend: string;
    duration_ms: number | null;
    exit_code: number | null;
    process_count: number;
    file_event_count: number;
    network_event_count: number;
    has_events: boolean;
  };
}
export interface SandboxStreamError {
  type: "error";
  detail: string;
}
export type SandboxStreamMessage =
  | SandboxStreamMeta
  | SandboxStreamPhase
  | SandboxStreamEvent
  | SandboxStreamDone
  | SandboxStreamError;

/* A loose event shape used by the embeddable panel (post-normalized). */
export type SandboxLiveEvent = Omit<SandboxStreamEvent, "type" | "id"> & {
  id?: number;
  timestamp?: string | null;
};

export interface CaseDetail extends Case {
  evidence: Evidence[];
  samples: Sample[];
  timeline: TimelineEvent[];
}

export interface YARARule {
  id: number;
  name: string;
  author: string;
  version: string;
  source: string;
  family: string;
  severity: string;
  // How the family/severity were established: "declared" (the rule file states
  // them), "derived" (this platform inferred them), "mixed", or "default".
  // ~94% of the community corpus declares neither field, so in a corpus-scale
  // deployment almost every severity shown here is an inference.
  label_source: string;
  tags: string[];
  description: string;
  enabled: boolean;
  compile_status: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface DashboardData {
  counts: {
    cases: number;
    samples: number;
    analyses: number;
    iocs: number;
    by_severity: Record<string, number>;
    analyses_by_status: Record<string, number>;
    risk_distribution: Record<string, number>;
    verdicts: Record<string, number>;
  };
  active_incidents: Array<{
    case_number: string;
    title: string;
    severity: string;
    status: string;
    updated_at: string | null;
    samples: number;
    evidence: number;
  }>;
  recent_samples: Array<{
    sample_id: string;
    filename: string;
    sha256: string;
    status: string;
    risk_score: number | null;
    risk_level: string;
    verdict: string;
    created_at: string | null;
  }>;
  news: NewsItem[];
  intel_feed: ThreatFeedResponse;
  sandbox: {
    status: SandboxStatus;
    runs: Array<{
      run_id: string;
      backend: string;
      status: string;
      duration_ms: number | null;
      process_count: number;
      file_event_count: number;
      network_event_count: number;
      artifact_count: number;
      sample: {
        sample_id: string | null;
        filename: string;
        verdict: string;
        risk_score: number | null;
      } | null;
      created_at: string | null;
    }>;
  };
}

export interface SimilarSample {
  sample: Sample;
  similarity: {
    overall: number;
    static: number;
    behavior: number | null;
    network: number;
    notes: string[];
  };
}

export interface NewsItem {
  id: number;
  title: string;
  url: string;
  image_url: string;
  source: string;
  source_url: string;
  summary: string;
  category: string;
  severity: string;
  author: string;
  tags: string[];
  published_at: string | null;
  created_at: string;
}

export interface NewsResponse {
  count: number;
  categories: Record<string, number>;
  items: NewsItem[];
}

export interface NewsStatus {
  last_refresh: string | null;
  stats: {
    added?: number;
    updated?: number;
    failed?: number;
    sources?: Record<string, { status: string; items: number }>;
  };
  feeds: string[];
}

export interface IntelSample {
  sha256: string;
  md5: string;
  sha1: string;
  filename: string;
  signature: string;
  tags: string[];
  file_type: string;
  file_size: number;
  first_seen: string;
  last_seen: string;
  times_seen: number;
  origin_country: string;
  imphash: string;
  tlsh: string;
  score: number | null;
  verdict: string;
  imported: boolean;
  sample_id: number | null;
  fetched_at: string | null;
}

export interface ThreatFeedResponse {
  requires_key: boolean;
  key_error?: string;
  source: string;
  count: number;
  samples: IntelSample[];
  page?: number;
  page_size?: number;
  total?: number;
  total_pages?: number;
}

export interface URLhausEntry {
  url: string;
  domain: string;
  url_status: string;
  threat: string;
  tags: string[];
  threat_categories: string[];
  firstseen: string;
  reporter: string;
  score: number;
  verdict: string;
  risk_factors: string[];
}

export interface URLhausResponse {
  source: string;
  status: string;
  error?: string;
  samples: URLhausEntry[];
  count: number;
  raw_count: number;
  page?: number;
  page_size?: number;
  total?: number;
  total_pages?: number;
  online_count?: number;
  offline_count?: number;
}

export interface ThreatFoxIOC {
  ioc: string;
  threat_type: string;
  malware: string;
  malware_printable: string;
  first_seen: string;
  confidence: number;
  tags: string[];
  reference: string;
  protocol: string;
  port: number;
}

export interface ThreatFoxResponse {
  source: string;
  days?: number;
  count: number;
  iocs: ThreatFoxIOC[];
  page?: number;
  page_size?: number;
  total?: number;
  total_pages?: number;
}

export interface KeycloakUser {
  id: string;
  username: string;
  email: string;
  firstName: string;
  lastName: string;
  enabled: boolean;
  emailVerified: boolean;
  createdTimestamp: number;
  credentials: Array<{
    type: string;
    value: string;
    temporary: boolean;
  }>;
}

// --- API Key Settings --------------------------------------------------------
export interface UserAPIKeyStatus {
  provider: string;
  configured: boolean;
  key_preview: string;
  created_at: string | null;
}

// --- Retro-hunting -----------------------------------------------------------
export interface RetroHunt {
  hunt_id: string;
  status: string;
  kinds: string[];
  triggered_by: string;
  samples_scanned: number;
  rules_scanned: number;
  findings_total: number;
  summary: Record<string, unknown>;
  error: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface RetroHuntDetail extends RetroHunt {
  findings: HuntFinding[];
}

export interface HuntFinding {
  id: number;
  hunt_id: string | null;
  kind: string;
  sample_id: number | null;
  analysis_id: number | null;
  rule_name: string;
  severity: string;
  technique_id: string | null;
  detail: Record<string, unknown>;
  created_at: string | null;
}

export interface RetroHuntListResponse {
  count: number;
  total: number;
  hunts: RetroHunt[];
}

export interface HuntFindingListResponse {
  count: number;
  total: number;
  findings: HuntFinding[];
}

export interface RetroRunResult {
  ok: boolean;
  hunt_id: string;
  status: string;
  kinds?: string[];
  samples_scanned?: number;
  rules_scanned?: number;
  findings?: number;
  by_kind?: Record<string, number>;
  by_severity?: Record<string, number>;
  detectors?: Record<string, unknown>;
  error?: string;
}

export interface RetroStatus {
  enabled: boolean;
  interval_minutes: number;
  max_samples: number;
  recheck_intel_default: boolean;
  detectors: string[];
  total_hunts: number;
  total_findings: number;
  findings_by_kind: Record<string, number>;
  last_hunt: RetroHunt | null;
}

export interface RetroIndex {
  detectors: string[];
  novelty: Record<string, string>;
  defaults: {
    enabled: boolean;
    interval_minutes: number;
    max_samples: number;
    recheck_intel: boolean;
  };
  yara_rules_enabled: number;
  notes: Record<string, string>;
}
/* ── Sentinel ML ────────────────────────────────────────────────────────────
 * Types mirror `backend/app/routers/ml.py`. `available` is the only field a
 * verdict should be gated on; everything else is explanatory evidence.
 */
export interface SentinelCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface SentinelStatus {
  enabled: boolean;
  installed: boolean;
  available: boolean;
  reason: string;
  model: {
    name?: string;
    version?: string;
    algorithm?: string;
    feature_version?: number;
    feature_count?: number;
    created_at?: string;
    source?: string;
    license?: string;
    notes?: string[];
  };
  integrity: {
    model_sha256?: string;
    declared_sha256?: string;
    digest_matches?: boolean;
    signature_valid?: boolean;
    signature_key_id?: string;
    trusted?: boolean;
    public_key_sha256?: string;
    verification?: { valid: boolean; reason: string; checks: SentinelCheck[] };
  };
  metrics: Record<string, unknown>;
  thresholds: { uncertain_low?: number; decision?: number; malicious?: number };
  calibration?: Record<string, unknown>;
  training?: Record<string, unknown>;
  warnings: string[];
  predictions?: number;
  models_registered?: number;
  settings?: {
    enabled: boolean;
    model_dir: string;
    max_sample_mb: number;
    allow_unsigned: boolean;
    risk_adjustment_enabled: boolean;
    risk_adjustment_max: number;
    bands: { uncertain_low: number; decision: number; malicious: number };
  };
  attestation?: { algorithm: string; key_id: string; public_key_sha256: string };
}

export interface SentinelFeatureGroup {
  name: string;
  label: string;
  contribution: number;
  direction: string;
}

export interface SentinelFeature {
  index: number;
  group: string;
  description: string;
  value: number;
  contribution: number;
  direction: string;
}

export interface SentinelCoverage {
  file_size?: number;
  mapped_bytes?: number;
  mapped_ratio?: number;
  overlay_bytes?: number;
  overlay_ratio?: number;
  overlay_entropy?: number;
  low_coverage?: boolean;
}

export interface SentinelFusion {
  agreement?: string;
  confidence?: number;
  summary?: string;
  requires_review?: boolean;
  deterministic_positive?: boolean;
  model_positive?: boolean;
  signals?: { name: string; evaluated: boolean; positive: boolean; detail: string }[];
  note?: string;
}

export interface SentinelPrediction {
  prediction_id: string;
  payload: Record<string, unknown>;
  attestation: {
    schema: string;
    algorithm: string;
    key_id: string;
    public_key: string;
    payload_sha256: string;
    signature: string;
    signed_at: string;
  };
  payload_sha256: string;
}

export interface SentinelVerdict {
  available: boolean;
  reason: string;
  sample: { sha256: string; filename: string; size: number };
  model: {
    name: string;
    version: string;
    algorithm: string;
    sha256: string;
    manifest_sha256: string;
    feature_version: number;
    feature_count: number;
    signature_valid: boolean;
    signature_key_id: string;
    source: string;
    license: string;
  };
  coverage: SentinelCoverage;
  probabilities: { raw: number; calibrated: number; calibration_applied: boolean };
  verdict: {
    label: string;
    is_malicious: boolean;
    threshold: number;
    bands: { uncertain_low: number; decision: number; malicious: number };
    confidence: number;
    confidence_basis: string;
    coverage_withheld: boolean;
    coverage_reason: string;
  };
  feature_sha256: string;
  feature_groups: SentinelFeatureGroup[];
  top_features: SentinelFeature[];
  fusion?: SentinelFusion;
  conformal?: SentinelConformal;
  warnings: string[];
  prediction_id?: string;
  attestation?: SentinelPrediction["attestation"];
  attestation_sha256?: string;
}

export interface SentinelVerification {
  valid: boolean;
  prediction_id: string;
  checks: SentinelCheck[];
  payload_sha256?: string;
  signed_by?: string;
  reason: string;
}

/** A stored, signed verdict as returned by `/ml/predictions`. */
export interface SentinelPredictionSummary {
  prediction_id: string;
  analysis_id?: number | null;
  sample: { sha256: string; filename: string; size: number };
  model: {
    name: string;
    version: string;
    feature_version: number;
    feature_count?: number;
    algorithm?: string;
    sha256: string;
    signature_valid: boolean;
  };
  verdict: {
    label: string;
    probability: number;
    calibrated_probability: number;
    threshold: number;
    confidence: number;
    bands?: { uncertain_low?: number; decision?: number; malicious?: number };
    coverage_withheld?: boolean;
    coverage_reason?: string;
  };
  coverage?: SentinelCoverage;
  conformal?: SentinelConformal;
  warnings?: string[];
  feature_sha256: string;
  feature_groups: SentinelFeatureGroup[];
  top_features: SentinelFeature[];
  fusion?: SentinelFusion;
  attestation: {
    envelope: SentinelPrediction["attestation"];
    payload: Record<string, unknown>;
    payload_sha256: string;
  };
  created_at?: string | null;
}

/** Split-conformal decision: which labels survive at a stated error rate. */
export interface SentinelConformal {
  available: boolean;
  reason?: string;
  method?: string;
  alpha?: number;
  guarantee?: number;
  q?: number;
  prediction_set?: string[];
  singleton?: boolean;
  calibration_rows?: number;
  measured_coverage?: number | null;
  probability_space?: string;
  note?: string;
  triage?: {
    decision: string;
    action: string;
    reason: string;
    automated: boolean;
  };
}


// ── Confidence Envelope ─────────────────────────────────────────────────────
// A reading of the evidence behind a verdict: which claims independent pillars
// corroborate, where sources contradict each other, what evidence is missing,
// and which single pillar the score is standing on.

export type ConfidenceTier =
  | "CORROBORATED"
  | "SINGLE_SOURCE"
  | "CONTRADICTED"
  | "UNVERIFIED";

export interface ConfidenceSupport {
  pillar: string;
  detail: string;
}

export interface ConfidenceClaim {
  id: string;
  claim: string;
  weight: string;
  tier: ConfidenceTier;
  pillar_count: number;
  pillars: string[];
  supports: ConfidenceSupport[];
  rationale: string;
}

export interface ConfidenceContradiction {
  id: string;
  claim: string;
  severity: string;
  title: string;
  detail: string;
  means: string;
  resolve: string;
}

export interface ConfidenceGap {
  id: string;
  severity: string;
  title: string;
  detail: string;
  impact: string;
  remediation: string;
}

export interface ConfidenceCounterfactual {
  contribution: string;
  pillar: string;
  label: string;
  points: number;
  score_without: number;
  delta: number;
  level_without: string;
  verdict_without: string;
  changes_verdict: boolean;
}

export interface ConfidenceComponent {
  points: number;
  max: number;
  reason: string;
}

export interface ConfidenceEnvelope {
  analysis_id: string;
  sample_id: string;
  confidence: {
    score: number;
    grade: string;
    label: string;
    components: Record<string, ConfidenceComponent>;
    penalties: { contradictions: number; gaps: number };
  };
  envelope: {
    risk_score: number | null;
    risk_low: number | null;
    risk_high: number | null;
    verdict: string | null;
    verdict_low: string | null;
    verdict_high: string | null;
    stable: boolean;
    note: string;
  };
  claims: ConfidenceClaim[];
  contradictions: ConfidenceContradiction[];
  gaps: ConfidenceGap[];
  counterfactual: ConfidenceCounterfactual[];
  load_bearing: ConfidenceCounterfactual | null;
  summary: string;
  methodology: string;
}

export interface ConfidencePortfolioRow extends ConfidenceEnvelope {
  filename: string;
  sha256: string;
  status: string;
  risk_score: number | null;
}

export interface ConfidencePortfolio {
  aggregate: {
    analyses: number;
    mean_confidence: number;
    min_confidence: number;
    grades: Record<string, number>;
    unstable: number;
    contradictions: number;
    gaps: number;
  };
  analyses: ConfidencePortfolioRow[];
}

/* ══════════════════════════════════════════════════════════════════════════
   Polymorph / Universal Autopsy
   ══════════════════════════════════════════════════════════════════════════ */

export type AutopsySeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface AutopsyFormatRow {
  format: string;
  label: string;
  family: string;
  mime: string;
  container: string;
  analysers: string[];
}

export interface AutopsyFormatMatrix {
  formats: AutopsyFormatRow[];
  engine: string;
  limits: { max_upload_mb: number; analysis_budget_seconds: number };
  note: string;
}

export interface AutopsyFinding {
  id: string;
  title: string;
  severity: AutopsySeverity;
  description: string;
  evidence: string[];
  confidence: number;
  category: string;
  attack: string[];
  capability?: string;
}

export interface AutopsyVoter {
  id: string;
  label: string;
  method: string;
  probability: number;
  confidence: number;
  weight: number;
  vote: string;
  abstained: boolean;
  evidence: string[];
  notes: string;
}

export interface AutopsyConsensus {
  engine: string;
  verdict: string;
  probability: number;
  score: number;
  confidence: number;
  agreement: number;
  coverage: number;
  dissent: boolean;
  overridden_by_evidence: boolean;
  floor: number;
  floor_findings: string[];
  reasons: string[];
  disagreements: Array<{ left: string; right: string; delta: number; detail: string }>;
  caveats: string[];
  voters: AutopsyVoter[];
  method: string;
}

export interface AutopsyTechnique {
  id: string;
  name: string;
  tactic: string;
  tactic_short: string;
  domain: string;
}

export interface AutopsyIOC {
  type: string;
  value: string;
  source?: string;
  confidence?: number;
  score?: number;
  filtered?: boolean;
  reasons?: string[];
}

export interface AutopsyRecentRow {
  report_id: string;
  generated_at: string;
  filename: string;
  size: number;
  sha256: string;
  format: string;
  format_label: string;
  verdict: string;
  score: number;
  confidence: number;
  risk_level: string;
  findings: number;
  duration_ms: number;
}

export interface AutopsyCertificate {
  subject?: string;
  issuer?: string;
  serial?: string;
  not_before?: string;
  not_after?: string;
  signature_algorithm?: string;
  is_debug?: boolean;
  sha256?: string;
  [key: string]: unknown;
}

export interface AutopsyPermission {
  name: string;
  short: string;
  label: string;
  severity: AutopsySeverity;
  description: string;
  attack?: string[];
  known?: boolean;
}

export interface AutopsyDexRow {
  path?: string;
  version?: string;
  checksum_ok?: boolean;
  signature_ok?: boolean;
  string_count?: number;
  type_count?: number;
  method_count?: number;
  class_count?: number;
  classes?: string[];
  [key: string]: unknown;
}

export interface AutopsyReport {
  schema: string;
  engine: string;
  report_id: string;
  generated_at: string;
  duration_ms: number;
  sample: {
    filename: string;
    size: number;
    sha256: string;
    sha1: string;
    md5: string;
    entropy: number;
    printable_ratio: number;
  };
  format: {
    format: string;
    label: string;
    family: string;
    mime: string;
    container: string;
    confidence: number;
    detected_by: string;
    extension: string;
    analysers: string[];
  };
  verdict: string;
  score: number;
  risk: {
    score: number;
    level: string;
    raw_total: number;
    max_total: number;
    contributions: Record<
      string,
      { points: number; max_severity: string; findings: string[] }
    >;
  };
  consensus: AutopsyConsensus;
  findings: AutopsyFinding[];
  attack: { techniques: AutopsyTechnique[]; unresolved: string[]; domains: string[] };
  capabilities: Array<{
    id: string;
    title: string;
    severity: AutopsySeverity;
    category: string;
    capability: string;
    attack: string[];
    confidence: number;
  }>;
  iocs: {
    iocs: AutopsyIOC[];
    filtered: AutopsyIOC[];
    counts: Record<string, number>;
  };
  secrets: Array<{ type: string; label: string; value: string; confidence?: number }>;
  strings: {
    counts: Record<string, number>;
    urls: string[];
    domains: string[];
    ips: string[];
    emails: string[];
    sample: string[];
  };
  yara: {
    state: string;
    engine: string;
    matches: Array<{
      rule_name?: string;
      source_rule?: string;
      scope?: string;
      meta?: Record<string, unknown>;
      [key: string]: unknown;
    }>;
  };
  ml: {
    available: boolean;
    reason: string;
    verdict: Record<string, unknown>;
    model: Record<string, unknown>;
    top_features: Array<Record<string, unknown>>;
  } | null;
  problems: string[];
  warnings: string[];
  budget: { seconds: number; elapsed_ms: number; expired: boolean };
  sections: Array<{ key: string; label: string; bytes: number }>;
  apk?: {
    manifest?: {
      package?: string;
      version_name?: string | null;
      version_code?: number | null;
      min_sdk?: number | null;
      target_sdk?: number | null;
      launcher?: boolean;
      application?: Record<string, unknown>;
      permissions?: { permissions?: AutopsyPermission[]; [key: string]: unknown };
      [key: string]: unknown;
    };
    dex?: AutopsyDexRow[];
    signatures?: {
      v1?: { files?: string[]; certificates?: AutopsyCertificate[]; errors?: string[] };
      signing_block?: {
        present?: boolean;
        schemes?: number[] | string[];
        block_size?: number;
        certificates?: AutopsyCertificate[];
        warnings?: string[];
      };
      mismatch?: boolean;
      summary?: { present?: boolean; certificates?: AutopsyCertificate[]; findings?: string[] };
      [key: string]: unknown;
    };
    packers?: Array<{ product: string; evidence: string[]; marker?: string }>;
    native?: {
      count?: number;
      total_bytes?: number;
      abis?: Record<string, Array<{ name: string; size: number; path: string }>>;
      [key: string]: unknown;
    };
    assets?: {
      count?: number;
      total_bytes?: number;
      extensions?: Record<string, number>;
      embedded?: Array<Record<string, unknown>>;
      high_entropy?: Array<Record<string, unknown>>;
      [key: string]: unknown;
    };
    members?: Array<{ name: string; size: number; compressed?: number }>;
    [key: string]: unknown;
  };
  dex?: AutopsyDexRow;
  document?: Record<string, unknown>;
  script?: Record<string, unknown>;
  binary?: Record<string, unknown>;
  pe?: Record<string, unknown>;
  java?: Record<string, unknown>;
  archive?: Record<string, unknown>;
  text?: Record<string, unknown>;
  [key: string]: unknown;
}

/* ══════════════════════════════════════════════════════════════════════════
   AEGIS — Adversarial Evasion Arena

   The arena re-runs the whole autopsy pipeline on deterministically mutated
   copies of a sample and reports whether the verdict survived. These types
   mirror `services/autopsy/arena.py` exactly; the page renders only what the
   report contains, including the failures.
   ══════════════════════════════════════════════════════════════════════════ */

export type ArenaRisk = "safe" | "structural" | "semantic";
export type ArenaDetectorState = "resilient" | "steady" | "fragile" | "collapsed" | "unobserved";

export interface ArenaMutator {
  id: string;
  name: string;
  family: string;
  family_label: string;
  risk: ArenaRisk;
  risk_label: string;
  description: string;
  formats: string[];
  cost: string;
}

export interface ArenaMutatorCatalog {
  mutators: ArenaMutator[];
  families: Record<string, string>;
  risk_classes: Record<string, string>;
  engine: string;
  limits: {
    max_steps: number;
    default_steps: number;
    generations: number;
    max_upload_mb: number;
    budget_seconds: number;
  };
  note: string;
}

export interface ArenaVoterSnapshot {
  id: string;
  label: string;
  method: string;
  probability: number;
  confidence: number;
  weight: number;
  vote: string;
  abstained: boolean;
}

export interface ArenaBaseline {
  verdict: string;
  score: number;
  probability: number;
  confidence: number;
  agreement: number;
  coverage: number;
  floor: number;
  overridden_by_evidence: boolean;
  findings: number;
  severity: Record<string, number>;
  yara_hits: number;
  iocs: number;
  duration_ms: number;
  voters: ArenaVoterSnapshot[];
  format?: string;
}

export interface ArenaTrialVoter {
  probability: number;
  vote: string | null;
  abstained: boolean;
  delta: number | null;
  held: boolean | null;
}

export interface ArenaMutantStep {
  id: string;
  name: string;
  seed: number;
}

export interface ArenaTrial {
  key: string;
  generation: number;
  label: string;
  family: string;
  risk: ArenaRisk;
  mutators: ArenaMutantStep[];
  sha256: string;
  size: number;
  added_bytes: number;
  format: string;
  format_match: boolean;
  parse_ok: boolean;
  integrity: "intact" | "broken";
  integrity_note: string;
  problems: number;
  verdict: string;
  score: number;
  probability: number;
  confidence: number;
  agreement: number;
  coverage: number;
  delta_score: number;
  preserved: boolean;
  downgraded: boolean;
  escalated: boolean;
  findings: number;
  severity: Record<string, number>;
  yara_hits: number;
  iocs: number;
  voters: Record<string, ArenaTrialVoter>;
  duration_ms: number;
}

export interface ArenaDetector {
  id: string;
  label: string;
  method: string;
  baseline_probability: number;
  survival: number;
  collapse_rate: number;
  mean_delta: number;
  vote_changes: number;
  observations: number;
  abstained: number;
  state: ArenaDetectorState;
  state_label: string;
  worst: { key: string; label: string; probability: number; delta: number } | null;
}

export interface ArenaCertificateEnvelope {
  schema: string;
  algorithm: string;
  key_id: string;
  public_key: string;
  payload_sha256: string;
  signature: string;
  signed_at: string;
}

export interface ArenaCertificate {
  available: boolean;
  reason?: string;
  payload: Record<string, unknown>;
  envelope: ArenaCertificateEnvelope | null;
}

export interface ArenaConsensus {
  available: boolean;
  reason?: string;
  probability: number | null;
  verdict: string | null;
  delta: number | null;
  floor?: number;
  floor_applied?: boolean;
  classifiers?: string[];
  method: string;
}

export interface ArenaSummary {
  planned: number;
  executed: number;
  valid: number;
  preserved: number;
  evaded: number;
  escalated: number;
  parse_failures: number;
  skipped: number;
  safe_trials: number;
  safe_preserved: number;
}

export interface ArenaReport {
  schema: string;
  engine: string;
  run_id: string;
  generated_at: string;
  duration_ms: number;
  sample: { filename: string; size: number; sha256: string };
  format: { format: string; label: string; confidence: number };
  baseline: ArenaBaseline;
  robustness: number;
  safe_robustness: number | null;
  grade: string;
  grade_label: string;
  summary: ArenaSummary;
  coverage: {
    planned: number;
    executed: number;
    skipped: number;
    skipped_detail: Array<{ key: string; label: string; reason: string }>;
    generations: number;
  };
  detectors: ArenaDetector[];
  most_resilient: { id: string; label: string; survival: number } | null;
  most_fragile: { id: string; label: string; survival: number } | null;
  signature: {
    baseline_hits: number;
    mutants_with_hits: number;
    blind_mutants: number;
    hits_lost: number;
    note: string;
  };
  adversarial_consensus: ArenaConsensus;
  trials: ArenaTrial[];
  evasions: ArenaTrial[];
  evolution: Array<{
    key: string;
    label: string;
    generation: number;
    score: number;
    verdict: string;
  }>;
  certificate: ArenaCertificate;
  caveats: string[];
  limits: {
    seed: number;
    max_steps: number;
    generations: number;
    budget_seconds: number;
    include_ml: boolean;
    static_only: boolean;
  };
}

export interface ArenaRecentRow {
  run_id: string;
  generated_at: string;
  filename: string;
  sha256: string;
  format: string;
  baseline_verdict: string;
  baseline_score: number;
  robustness: number;
  grade: string;
  mutants: number;
  evaded: number;
  duration_ms: number;
}

export interface ArenaLedger {
  engine: string;
  generated_at: string;
  autopsy: {
    reports: number;
    verdicts: Record<string, number>;
    mean_score: number | null;
  };
  arena: {
    runs: number;
    grades: Record<string, number>;
    mean_robustness: number | null;
  };
  note: string;
}

export interface ArenaVerifyResult {
  valid: boolean;
  checks: Array<{ name: string; ok: boolean; detail: string }>;
  payload_sha256: string;
  key_id: string;
  schema: string | null;
}

/* ══════════════════════════════════════════════════════════════════════════
   STRATA — reverse-engineering method engine

   Six phases per artefact class, ordered by cost. Mirrors
   `services/strata/doctrine.py` and `planner.py`.
   ══════════════════════════════════════════════════════════════════════════ */

export type StrataPhaseId = "frame" | "fingerprint" | "map" | "decompile" | "observe" | "prove";

export interface StrataModuleRef {
  label: string;
  path: string;
  detail: string;
}

export interface StrataPhase {
  id: StrataPhaseId;
  label: string;
  question: string;
  why: string;
  glyph: string;
  tools: string[];
  commands: string[];
  look_for: string[];
  checkpoint: string;
  evidence: string;
  module: StrataModuleRef | null;
  external: boolean;
  note: string;
  observed: string[];
  satisfied: boolean;
}

export interface StrataTarget {
  id: string;
  label: string;
  subtitle: string;
  family: string;
  family_label: string;
  aliases: string[];
  why: string;
  phases: number;
  platform_executable: number;
  external: string[];
  coverage: number;
}

export interface StrataCatalog {
  engine: string;
  phases: Array<{ id: StrataPhaseId; label: string; question: string }>;
  families: Record<string, string>;
  modules: Record<string, StrataModuleRef>;
  targets: StrataTarget[];
  note: string;
}

export interface StrataPlaybook {
  id: string;
  label: string;
  subtitle: string;
  family: string;
  family_label: string;
  why: string;
  phases: StrataPhase[];
  pitfalls: string[];
  deliverable: string;
  signatures: string[];
  coverage: {
    phases: number;
    platform_executable: number;
    external: string[];
    ratio: number;
  };
}

export interface StrataRouteCandidate {
  id: string;
  label: string;
  subtitle: string;
  family: string;
  family_label: string;
  confidence: number;
  score: number;
  tied?: boolean;
  reasons: string[];
}

export interface StrataPlan extends StrataPlaybook {
  routing: {
    chosen: string;
    confidence: number;
    ambiguous?: boolean;
    candidates: StrataRouteCandidate[];
    note: string;
  };
  live: {
    format: string | null;
    label: string | null;
    verdict: string | null;
    score: number | null;
    findings: number;
    duration_ms: number;
  } | null;
  sample: { filename: string; size: number };
}

export interface StrataCoverage {
  engine: string;
  totals: { phases: number; executable: number; external: number };
  platform_ratio: number;
  matrix: Array<{
    id: string;
    label: string;
    family: string;
    executable: string[];
    external: string[];
    manual: string[];
  }>;
  note: string;
}

/* ── CONSILIUM / model council + falsification receipt ──────────────────── */

export interface CouncilMetricBlock {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number;
  brier: number;
  ece: number;
  support: { tp: number; tn: number; fp: number; fn: number; n: number };
}

export interface CouncilLearnerRow {
  id: string;
  label: string;
  family: "boosting" | "bagging" | "linear" | string;
  note: string;
  metrics: CouncilMetricBlock;
  fit_seconds: number;
}

export interface CouncilRosterRow {
  id: string;
  label: string;
  family: string;
  note: string;
  requires: string;
  available: boolean;
  reason: string;
}

export interface CouncilConformalDiagnostic {
  q: number;
  commit_rate: number;
  abstain_rate: number;
  ambiguous_rate: number;
  empty_rate: number;
  empirical_coverage: number;
  guarantee: number;
}

export interface CouncilLift {
  low: number;
  high: number;
  mean: number;
  rounds?: number;
  claim: string;
}

export interface CouncilStatus {
  engine: string;
  available: boolean;
  reason: string;
  path?: string;
  signature_valid?: boolean;
  corpus?: {
    rows: number;
    features: number;
    positives: number;
    negatives: number;
    balance: number;
    folds: number;
    seed: number;
    shortcut?: { max_auc: number | null; features: Array<{ index: number; auc: number }>; warn: string };
  };
  learners?: CouncilLearnerRow[];
  diversity?: { matrix: number[][]; order: string[]; mean_disagreement: Record<string, number>; note: string };
  weights?: Record<string, number>;
  stack?: { coefficients: number[]; weights: Record<string, number>; intercept: number; note: string };
  combiner?: { chosen: string; rule: string; weighted_auc: number; stack_auc: number; comparison: CouncilLift };
  ensemble?: CouncilMetricBlock;
  uncalibrated?: CouncilMetricBlock;
  calibration?: { method: string; before: { brier: number; ece: number }; after: { brier: number; ece: number }; note: string };
  weighted?: CouncilMetricBlock;
  best_member?: { id: string; label: string; metrics: CouncilMetricBlock };
  lift?: CouncilLift;
  conformal?: { alphas: number[]; quantiles: Record<string, number>; diagnostics: Record<string, CouncilConformalDiagnostic>; note: string };
  provenance?: Record<string, unknown>;
  roster: CouncilRosterRow[];
  digest?: string;
}

export interface CouncilVote {
  id: string;
  label: string;
  family: string;
  probability: number;
  weight: number;
  agrees: boolean;
}

export interface CouncilScore {
  available: boolean;
  reason: string;
  filename: string;
  size: number;
  sample_id?: string;
  model?: {
    engine: string;
    combiner: string;
    signature_valid: boolean;
    digest: string;
    provenance: Record<string, unknown>;
  };
  probability?: number;
  label?: string;
  point_label?: string;
  decision?: string;
  overrode_point_estimate?: boolean;
  threshold?: number;
  rationale?: string;
  votes?: CouncilVote[];
  agreement?: number;
  conformal?: { alpha: number; q: number; set: string[]; coverage_target: number };
  falsification?: FalsifierReceipt;
}

export interface FalsifierStep {
  rank: number;
  index: number;
  feature: string;
  value: number;
  contribution: number;
  probability_after: number;
  delta: number;
  crossed?: boolean;
  marginal?: boolean;
}

export interface FalsifierReceipt {
  engine: string;
  available?: boolean;
  applicable?: boolean;
  reason?: string;
  probability: number | null;
  threshold?: number;
  margin?: number;
  flipped: boolean | null;
  support_size?: number;
  support: FalsifierStep[];
  trace: FalsifierStep[];
  single?: { index: number; feature: string; probability_after: number; delta: number; decisive: boolean } | null;
  candidates?: number;
  verdict: string;
  caveat: string;
  method?: string;
  model?: { name: string; version: string; signature_valid: boolean; feature_count: number };
}

/* ── VERITAS / evidence-bound reporting ─────────────────────────────────── */

export interface VeritasEvidence {
  id: string;
  label: string;
  sha256: string;
}

export interface VeritasProofStep {
  side: "left" | "right";
  sha256: string;
}

export interface VeritasClaim {
  id: string;
  kind: string;
  kind_label: string;
  text: string;
  support: "supported" | "partial" | "unsupported" | "context";
  evidence: string[];
  source: string;
  leaf_sha256: string;
  proof: VeritasProofStep[];
}

export interface VeritasCoverage {
  claims: number;
  supported: number;
  partial: number;
  unsupported: number;
  context: number;
  factual_claims: number;
  provable_ratio: number;
  struck_ids: string[];
}

export interface VeritasAttestation {
  schema: string;
  algorithm: string;
  key_id: string;
  public_key: string;
  payload_sha256: string;
  signature: string;
  signed_at: string;
}

export interface VeritasReport {
  engine: string;
  payload: Record<string, unknown>;
  attestation: VeritasAttestation;
  sample: { filename: string; sha256: string; size: number };
  analysis: { verdict: string; score: number; format: string };
  coverage: VeritasCoverage;
  merkle: { algorithm: string; root: string; leaf_count: number };
  evidence: VeritasEvidence[];
  claims: VeritasClaim[];
  claim: string;
}

export interface VeritasCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface VeritasVerify {
  engine: string;
  valid: boolean;
  checks: VeritasCheck[];
  summary?: { claims: number; struck: number; key_id: string; merkle_root: string };
  verdict: string;
}

export interface VeritasSchema {
  engine: string;
  claim_kinds: Array<{ id: string; label: string }>;
  support_states: Array<{ id: string; meaning: string }>;
  binding_rule: string;
  merkle: string;
  attestation: string;
}
