export const API_BASE = (
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"
).replace(/\/+$/, "");

export type AppType =
  | "auto"
  | "web"
  | "api"
  | "fullstack"
  | "mobile"
  | "desktop"
  | "cli"
  | "infra"
  | "library";

export type ScanProfile = "auto" | "full" | "static_only" | "dast_only" | "dast_deep";

export interface AppContext {
  uses_external_cdn?: boolean;
  uses_microphone?: boolean;
  uses_websockets?: boolean;
  notes?: string | null;
  primary_app_type?: string;
  detected_app_types?: string[];
  detected_languages?: string[];
  detected_frameworks?: string[];
  file_count_scanned?: number;
}

export interface ProjectSummary {
  id: string;
  name: string;
  app_type: AppType;
  target_url: string | null;
  repo_local_path: string | null;
  is_verified: boolean;
  app_context: AppContext;
  created_at: string;
  last_scan_id: string | null;
  last_scan_status: string | null;
  last_security_score: number | null;
  last_scan_at: string | null;
}

export interface CreatedProject {
  id: string;
  name: string;
  app_type: AppType;
  target_url: string | null;
  repo_local_path: string | null;
  verify_token: string;
  is_verified: boolean;
  app_context: AppContext;
  created_at: string;
}

export interface ScanListItem {
  id: string;
  project_id: string;
  project_name: string;
  app_type: string;
  profile: ScanProfile;
  status: string;
  security_score: number | null;
  coverage_warnings: CoverageWarning[];
  created_at: string;
  finished_at: string | null;
}

export interface CoverageWarning {
  stage?: string;
  type?: string;
  path?: string;
  language?: string | null;
  message?: string;
  informational?: boolean;
}

export interface ProtectionLayer {
  target_type: string;
  layer_name_ar: string;
  immediate_shield_ar: string;
  config_or_rule_snippet?: string | null;
  code_fix_strategy_ar: string;
  verification_check_ar: string;
}

export interface AiExplanation {
  title_ar?: string;
  risk_summary_ar?: string;
  likely_false_positive_reason_ar?: string | null;
  manual_fix_steps_ar?: string[];
  caution_note_ar?: string | null;
}

export interface FindingItem {
  id: string;
  fingerprint: string;
  source_tool: string;
  category: string;
  language: string | null;
  rule_id: string;
  title: string;
  location: string;
  original_severity: string;
  adjusted_severity: string;
  triage_status: string;
  cwe_list: string[];
  metadata_json: Record<string, unknown>;
  lesson_slug: string | null;
  ai_explanation_json: AiExplanation | null;
  protection_layer_json: ProtectionLayer | null;
}

export interface AiReport {
  executive_summary_ar: string;
  coverage_notice_ar?: string | null;
  overall_protection_strategy_ar: string;
  priority_order: string[];
  confidence: "high" | "medium" | "low";
}

export interface ScanDetail {
  id: string;
  project_id: string;
  project_name: string;
  app_type: string;
  target_url: string | null;
  repo_local_path: string | null;
  app_context: AppContext;
  profile: ScanProfile;
  status: string;
  security_score: number | null;
  coverage_warnings: CoverageWarning[];
  stats_json: Record<string, unknown>;
  summary_json: {
    tools_executed?: string[];
    severity_counts?: Record<string, number>;
    triage_counts?: Record<string, number>;
    total_findings?: number;
  } | null;
  ai_report_json: AiReport | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  findings: FindingItem[];
}

export interface LessonItem {
  slug: string;
  title_ar: string;
  summary_ar: string;
  duration_minutes: number;
  match_keys: string[];
  applies_to: string[];
  markdown_body?: string;
}

export type RemediationStatus = "queued" | "running" | "completed" | "partial" | "failed";
export type RemediationProvider = "openrouter" | "gemini" | "ollama" | "dry-run";

export interface RemediationCounts {
  total_findings?: number;
  auto_fix_findings?: number;
  dependency_policy_findings?: number;
  manual_only_findings?: number;
  skipped_findings?: number;
  file_batches?: number;
  unreadable_files?: number;
  ready_to_apply_files?: number;
}

export interface RemediationSkippedItem {
  fingerprint?: string;
  reason?: string;
}

export interface RemediationFileResult {
  file_path: string;
  language?: string;
  route?: string;
  status: string;
  summary?: string;
  confidence?: string;
  hunks_applied?: number;
  findings_before?: number;
  findings_after?: number;
  syntax_tool?: string | null;
  security_tool?: string | null;
  attempts?: number;
  has_diff?: boolean;
  skipped_fingerprints?: RemediationSkippedItem[];
  review_warnings?: string[];
  notes?: string[];
  error?: string | null;
}

export interface RemediationManualItem {
  reason?: string;
  file_path?: string;
  rule_id?: string;
  source_tool?: string;
  location?: string;
}

export interface RemediationReport {
  provider?: string;
  counts?: RemediationCounts;
  file_results?: RemediationFileResult[];
  manual_only_items?: RemediationManualItem[];
}

export interface RemediationSummary {
  id: string;
  scan_id: string;
  project_id: string;
  status: RemediationStatus;
  provider: RemediationProvider;
  only_files: string[];
  max_retries: number;
  max_batches: number | null;
  include_dependencies: boolean;
  attempts: number;
  patch_available: boolean;
  counts_json: RemediationCounts;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface RemediationDetail extends RemediationSummary {
  report_json: RemediationReport | null;
}

export interface RemediationCreateInput {
  provider?: RemediationProvider | null;
  only_files?: string[];
  max_retries?: number;
  max_batches?: number | null;
  include_dependencies?: boolean;
}

async function requestText(path: string): Promise<string> {
  const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const txt = await res.text();
      if (txt) {
        try {
          const parsed = JSON.parse(txt);
          if (parsed?.detail) detail = String(parsed.detail);
        } catch {
          detail = txt.slice(0, 300);
        }
      }
    } catch {
      // ignore body read error
    }
    throw new Error(detail);
  }
  return await res.text();
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    cache: "no-store",
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data?.detail) detail = String(data.detail);
    } catch {
      // ignore json parse error
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const api = {
  listProjects: () => requestJson<ProjectSummary[]>("/api/projects"),
  createProject: (body: {
    name: string;
    app_type: AppType;
    target_url?: string | null;
    repo_local_path?: string | null;
    app_context: {
      uses_external_cdn: boolean;
      uses_microphone: boolean;
      uses_websockets: boolean;
      notes?: string | null;
    };
  }) =>
    requestJson<CreatedProject>("/api/projects", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  verifyProject: (id: string) =>
    requestJson<{ project_id: string; is_verified: boolean; method: string; detail: string }>(
      `/api/projects/${id}/verify`,
      { method: "POST" }
    ),
  listScans: () => requestJson<ScanListItem[]>("/api/scans"),
  createScan: (projectId: string, profile: ScanProfile) =>
    requestJson<{ scan_id: string; status: string; profile: string }>("/api/scans", {
      method: "POST",
      body: JSON.stringify({ project_id: projectId, profile }),
    }),
  getScan: (id: string) => requestJson<ScanDetail>(`/api/scans/${id}`),
  analyzeScan: (id: string) =>
    requestJson<{ scan_id: string; ai_report: AiReport; findings_updated: number }>(
      `/api/scans/${id}/analyze`,
      { method: "POST" }
    ),
  listLessons: () => requestJson<LessonItem[]>("/api/lessons"),
  getLesson: (slug: string) => requestJson<LessonItem>(`/api/lessons/${slug}`),
  summaryUrl: (id: string) => `${API_BASE}/api/scans/${id}/summary`,
  listScanRemediations: (scanId: string) =>
    requestJson<RemediationSummary[]>(`/api/scans/${scanId}/remediations`),
  createRemediation: (scanId: string, body: RemediationCreateInput) =>
    requestJson<{ remediation_id: string; scan_id: string; status: string; provider: string; created_at: string }>(
      `/api/scans/${scanId}/remediations`,
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),
  getRemediation: (remediationId: string) =>
    requestJson<RemediationDetail>(`/api/remediations/${remediationId}`),
  getRemediationPatchText: (remediationId: string) =>
    requestText(`/api/remediations/${remediationId}/patch?inline=true`),
  remediationPatchUrl: (remediationId: string, inline = false) =>
    `${API_BASE}/api/remediations/${remediationId}/patch${inline ? "?inline=true" : ""}`,
  remediationReportUrl: (remediationId: string) =>
    `${API_BASE}/api/remediations/${remediationId}/report`,
};

export const STATUS_LABELS: Record<string, string> = {
  queued: "في الانتظار",
  running: "جارٍ الفحص",
  completed: "مكتمل",
  incomplete: "ناقص (تحذير تغطية)",
  target_unreachable: "الهدف غير متاح",
  failed: "فشل",
};

export const APP_TYPE_LABELS: Record<string, string> = {
  auto: "كشف تلقائي",
  web: "موقع ويب",
  api: "واجهة API",
  fullstack: "نظام متكامل",
  mobile: "تطبيق هاتف",
  desktop: "سطح مكتب",
  cli: "أداة CLI",
  infra: "بنية تحتية",
  library: "مكتبة برمجية",
};

export const SEVERITY_LABELS: Record<string, string> = {
  critical: "حرجة",
  high: "عالية",
  medium: "متوسطة",
  low: "منخفضة",
  info: "معلومة",
};

export const TRIAGE_LABELS: Record<string, string> = {
  action_required: "يتطلب إجراء",
  action_required_infra: "بنية تحتية",
  secret_review_required: "مراجعة سر",
  high_priority_review: "أولوية عالية",
  code_review: "مراجعة كود",
  dependency_review: "مراجعة مكتبة",
  likely_false_positive: "إيجابية كاذبة محتملة",
  expected_on_local_http: "متوقع محلياً (HTTP)",
};

export function scoreTone(score: number | null | undefined): string {
  if (score === null || score === undefined) return "muted";
  if (score >= 85) return "good";
  if (score >= 60) return "warn";
  return "bad";
}