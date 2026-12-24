"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  Clock,
  Download,
  Layers,
  RefreshCw,
  Shield,
  Sparkles,
} from "lucide-react";
import {
  APP_TYPE_LABELS,
  SEVERITY_LABELS,
  STATUS_LABELS,
  TRIAGE_LABELS,
  api,
  scoreTone,
  type ScanDetail,
} from "@/lib/api";
import RemediationPanel from "@/components/RemediationPanel";

type ScanProgress = {
  tools_executed?: string[];
  percent?: number;
  stage?: string;
  stage_label?: string;
  dast_percent?: number;
  requests?: number;
  total_requests?: number;
  rps?: number;
  errors?: number;
};

type AnalysisMeta = {
  language?: string;
  provider?: string;
  model?: string;
  elapsed_sec?: number;
  total_findings?: number;
  findings_included?: number;
  omitted_findings?: number;
  detail_max_findings?: number;
};

type ScanExtra = {
  created_at?: string;
  started_at?: string | null;
  finished_at?: string | null;
  stats_json?: {
    tools_executed?: string[];
    elapsed_sec?: number;
    ai_status?: string;
    ai_error?: string;
    ai_analyzed_count?: number;
    ai_total_count?: number;
    progress?: ScanProgress;
  };
  summary_json?: {
    total_findings?: number;
    findings_included?: number;
    severity_counts?: Record<string, number>;
    tools_executed?: string[];
    dast_stats?: { percent?: number; errors?: number; duration?: string };
  };
  ai_report_json?: {
    confidence?: string;
    executive_summary_ar?: string;
    coverage_notice_ar?: string;
    overall_protection_strategy_ar?: string;
    analysis_meta?: AnalysisMeta;
  };
};

function formatDuration(totalSeconds: number | null): string {
  if (totalSeconds === null || !Number.isFinite(totalSeconds) || totalSeconds < 0) {
    return "—";
  }
  const sec = Math.floor(totalSeconds);
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) {
    return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function isMeaningfulText(val?: string | null): val is string {
  if (!val) return false;
  const t = val.trim();
  if (!t) return false;
  return !["null", "none", "n/a", "na", "undefined", "—", "-"].includes(t.toLowerCase());
}

function extractCoveragePercent(
  extra: ScanExtra,
  warnings: Array<{ stage?: string; message?: string }>
): number | null {
  if (typeof extra.summary_json?.dast_stats?.percent === "number") {
    return Math.min(100, Math.max(0, Math.round(extra.summary_json.dast_stats.percent)));
  }
  if (typeof extra.stats_json?.progress?.dast_percent === "number") {
    return Math.min(100, Math.max(0, Math.round(extra.stats_json.progress.dast_percent)));
  }
  const sources = [
    ...warnings
      .filter((w) => String(w.stage || "").toLowerCase().includes("nuclei"))
      .map((w) => String(w.message || "")),
    String(extra.ai_report_json?.coverage_notice_ar || ""),
  ];
  for (const txt of sources) {
    const m = txt.match(/(\d{1,3})\s*%/);
    if (m) {
      const val = Number(m[1]);
      if (val >= 0 && val <= 100) return val;
    }
  }
  return null;
}


type ReportLang = "ar" | "en";

type BilingualReportSlice = {
  confidence?: string;
  executive_summary_ar?: string;
  coverage_notice_ar?: string | null;
  overall_protection_strategy_ar?: string;
  analysis_meta?: AnalysisMeta;
};

type LocalizedExplanation = {
  title?: string | null;
  risk_summary?: string | null;
  likely_false_positive_reason?: string | null;
  manual_fix_steps?: string[] | null;
  caution_note?: string | null;
};

type LocalizedProtection = {
  target_type?: string | null;
  layer_name?: string | null;
  immediate_shield?: string | null;
  config_or_rule_snippet?: string | null;
  code_fix_strategy?: string | null;
  verification_check?: string | null;
};

function getAvailableReportLangs(report: Record<string, unknown> | undefined): ReportLang[] {
  if (!report) return [];
  const found = new Set<ReportLang>();
  const bi = report.bilingual as Partial<Record<ReportLang, unknown>> | undefined;
  if (bi?.ar) found.add("ar");
  if (bi?.en) found.add("en");
  const avail = report.available_languages;
  if (Array.isArray(avail)) {
    for (const l of avail) {
      if (l === "ar" || l === "en") found.add(l);
    }
  }
  if (found.size === 0) {
    const meta = report.analysis_meta as AnalysisMeta | undefined;
    if (meta?.language === "en") found.add("en");
    else if (meta?.language === "ar") found.add("ar");
    else {
      const body = [report.executive_summary_ar, report.overall_protection_strategy_ar]
        .filter(Boolean)
        .join(" ");
      found.add(/[\u0600-\u06FF]/.test(body) ? "ar" : "en");
    }
  }
  return (["ar", "en"] as ReportLang[]).filter((l) => found.has(l));
}

function resolveExplanation(expl: unknown, lang: ReportLang): LocalizedExplanation | null {
  if (!expl || typeof expl !== "object") return null;
  const obj = expl as Record<string, unknown>;
  const nested = obj[lang];
  if (nested && typeof nested === "object") {
    const n = nested as Record<string, unknown>;
    return {
      title: (n.title ?? n.title_ar ?? null) as string | null,
      risk_summary: (n.risk_summary ?? n.risk_summary_ar ?? null) as string | null,
      likely_false_positive_reason: (n.likely_false_positive_reason ?? n.likely_false_positive_reason_ar ?? null) as string | null,
      manual_fix_steps: (n.manual_fix_steps ?? n.manual_fix_steps_ar ?? null) as string[] | null,
      caution_note: (n.caution_note ?? n.caution_note_ar ?? null) as string | null,
    };
  }
  return {
    title: (obj.title_ar ?? null) as string | null,
    risk_summary: (obj.risk_summary_ar ?? null) as string | null,
    likely_false_positive_reason: (obj.likely_false_positive_reason_ar ?? null) as string | null,
    manual_fix_steps: (obj.manual_fix_steps_ar ?? null) as string[] | null,
    caution_note: (obj.caution_note_ar ?? null) as string | null,
  };
}

function resolveProtection(layer: unknown, lang: ReportLang): LocalizedProtection | null {
  if (!layer || typeof layer !== "object") return null;
  const obj = layer as Record<string, unknown>;
  const nested = obj[lang];
  if (nested && typeof nested === "object") {
    const n = nested as Record<string, unknown>;
    return {
      target_type: (n.target_type ?? obj.target_type ?? null) as string | null,
      layer_name: (n.layer_name ?? n.layer_name_ar ?? null) as string | null,
      immediate_shield: (n.immediate_shield ?? n.immediate_shield_ar ?? null) as string | null,
      config_or_rule_snippet: (n.config_or_rule_snippet ?? obj.config_or_rule_snippet ?? null) as string | null,
      code_fix_strategy: (n.code_fix_strategy ?? n.code_fix_strategy_ar ?? null) as string | null,
      verification_check: (n.verification_check ?? n.verification_check_ar ?? null) as string | null,
    };
  }
  return {
    target_type: (obj.target_type ?? null) as string | null,
    layer_name: (obj.layer_name_ar ?? null) as string | null,
    immediate_shield: (obj.immediate_shield_ar ?? null) as string | null,
    config_or_rule_snippet: (obj.config_or_rule_snippet ?? null) as string | null,
    code_fix_strategy: (obj.code_fix_strategy_ar ?? null) as string | null,
    verification_check: (obj.verification_check_ar ?? null) as string | null,
  };
}

export default function ScanDetailPage() {
  const params = useParams();
  const scanId = String(params?.id || "");
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [openLayers, setOpenLayers] = useState<Record<string, boolean>>({});
  const [error, setError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [reportLang, setReportLang] = useState<ReportLang>("ar");
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const fetchScan = useCallback(async () => {
    if (!scanId) return;
    try {
      const data = await api.getScan(scanId);
      setScan(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "تعذّر تحميل تفاصيل الفحص.");
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    void fetchScan();
  }, [fetchScan]);

  const extra = (scan || {}) as unknown as ScanExtra;
  const isRunning = scan?.status === "queued" || scan?.status === "running";
  const aiStatus = String(extra.stats_json?.ai_status || "").toLowerCase();
  const isAiRunning = aiStatus === "queued" || aiStatus === "running";

  useEffect(() => {
    if (!scan || (!isRunning && !isAiRunning)) return;
    const timer = setInterval(() => {
      void fetchScan();
    }, 1500);
    return () => clearInterval(timer);
  }, [scan, isRunning, isAiRunning, fetchScan]);

  useEffect(() => {
    if (!isRunning && !isAiRunning && !analyzing) return;
    const tick = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(tick);
  }, [isRunning, isAiRunning, analyzing]);

  async function handleAnalyze() {
    if (!scanId) return;
    setAnalyzing(true);
    setAiError(null);
    try {
      await api.analyzeScan(scanId);
      await fetchScan();
    } catch (err) {
      setAiError(err instanceof Error ? err.message : "فشل توليد التحليل الذكي.");
    } finally {
      setAnalyzing(false);
    }
  }

  function toggleLayer(fp: string) {
    setOpenLayers((prev) => ({ ...prev, [fp]: !prev[fp] }));
  }

  if (loading) return <p className="muted">جارٍ تحميل الفحص...</p>;
  if (error || !scan) {
    return (
      <div>
        <div className="alert alert-bad">{error || "الفحص غير موجود."}</div>
        <Link href="/" className="btn">
          <ArrowRight size={15} /> العودة للوحة
        </Link>
      </div>
    );
  }

  const warnings = scan.coverage_warnings || [];
  const isInfoWarning = (w: (typeof warnings)[number]) =>
    w.informational === true || w.type === "dast_only_no_source";
  const blockingWarnings = warnings.filter((w) => !isInfoWarning(w));
  const infoWarnings = warnings.filter(isInfoWarning);
  const findings = scan.findings || [];
  const filtered =
    sevFilter === "all"
      ? findings
      : findings.filter((f) => f.adjusted_severity === sevFilter);
  const sevCounts = scan.summary_json?.severity_counts || {};
  const tools = scan.summary_json?.tools_executed || extra.stats_json?.tools_executed || extra.stats_json?.progress?.tools_executed || [];
  const detectedLangs = scan.app_context?.detected_languages || [];
  const detectedFrameworks = scan.app_context?.detected_frameworks || [];

  const startRaw = extra.started_at || extra.created_at || null;
  const finishRaw = extra.finished_at || null;
  let elapsedSec: number | null = null;
  if (isRunning && startRaw) {
    const startMs = Date.parse(startRaw);
    if (Number.isFinite(startMs)) {
      elapsedSec = Math.max(0, (nowMs - startMs) / 1000);
    }
  } else if (typeof extra.stats_json?.elapsed_sec === "number") {
    elapsedSec = extra.stats_json.elapsed_sec;
  } else if (startRaw && finishRaw) {
    const startMs = Date.parse(startRaw);
    const endMs = Date.parse(finishRaw);
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      elapsedSec = (endMs - startMs) / 1000;
    }
  }

  const aiAnalyzedCount =
    typeof extra.stats_json?.ai_analyzed_count === "number"
      ? extra.stats_json.ai_analyzed_count
      : findings.filter((f) => Boolean(f.ai_explanation_json)).length;
  const aiTotalCount =
    typeof extra.stats_json?.ai_total_count === "number"
      ? extra.stats_json.ai_total_count
      : findings.length;
  const progress = extra.stats_json?.progress;
  const livePct =
    typeof progress?.percent === "number"
      ? Math.min(100, Math.max(0, Math.round(progress.percent)))
      : null;
  const siteCoveragePct = extractCoveragePercent(extra, warnings);

  const rawReport = extra.ai_report_json as (Record<string, unknown> & {
    confidence?: string;
    executive_summary_ar?: string;
    coverage_notice_ar?: string | null;
    overall_protection_strategy_ar?: string;
    analysis_meta?: AnalysisMeta;
    available_languages?: string[];
    bilingual?: Partial<Record<ReportLang, BilingualReportSlice>>;
  }) | undefined;
  const availableLangs = getAvailableReportLangs(rawReport);
  const activeLang: ReportLang = availableLangs.includes(reportLang)
    ? reportLang
    : availableLangs[0] || "ar";
  const report = rawReport?.bilingual?.[activeLang] || rawReport;
  const reportMeta = report?.analysis_meta || rawReport?.analysis_meta;
  const isArabicReport = activeLang === "ar";

  const totalFindingsCount =
    reportMeta?.total_findings ?? extra.summary_json?.total_findings ?? findings.length;
  const includedFindingsCount = reportMeta?.findings_included ?? null;
  const omittedFindingsCount =
    reportMeta?.omitted_findings ??
    (includedFindingsCount !== null
      ? Math.max(0, totalFindingsCount - includedFindingsCount)
      : 0);

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">{scan.project_name}</h1>
          <p className="page-sub">
            {APP_TYPE_LABELS[scan.app_context?.primary_app_type || scan.app_type] ||
              scan.app_type}
            {" · "}
            <span className="ltr">{scan.profile}</span>
            {" · "}
            <span className="ltr">{scan.id.slice(0, 8)}</span>
          </p>
        </div>
        <div className="row-actions">
          <Link href="/" className="btn btn-sm">
            <ArrowRight size={14} /> اللوحة
          </Link>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void fetchScan()}
          >
            <RefreshCw size={14} /> تحديث
          </button>
          {scan.summary_json && (
            <a
              href={api.summaryUrl(scan.id)}
              className="btn btn-sm"
              target="_blank"
              rel="noopener noreferrer"
            >
              <Download size={14} /> summary.json
            </a>
          )}
          {scan.summary_json && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={analyzing || isAiRunning}
              onClick={() => void handleAnalyze()}
            >
              <Sparkles size={14} />
              {analyzing || isAiRunning
                ? "جارٍ التحليل..."
                : report
                ? "إعادة توليد التقرير (AI)"
                : "تقرير وطبقات الحماية (AI)"}
            </button>
          )}
        </div>
      </div>

      {isRunning && (
        <div className="alert alert-info">
          <div className="row-actions" style={{ justifyContent: "space-between", marginBottom: 6 }}>
            <strong>
              {STATUS_LABELS[scan.status] || scan.status}
              {progress?.stage_label ? ` — ${progress.stage_label}` : "..."}
            </strong>
            <span className="ltr" style={{ fontVariantNumeric: "tabular-nums" }}>
              {livePct !== null ? `${livePct}% · ` : ""}
              {formatDuration(elapsedSec)}
            </span>
          </div>
          <div className="progress-bar">
            {livePct !== null ? (
              <div
                style={{
                  width: `${livePct}%`,
                  height: "100%",
                  background: "var(--accent, #38bdf8)",
                  borderRadius: "inherit",
                  transition: "width 0.4s ease",
                }}
              />
            ) : (
              <div className="progress-indeterminate" />
            )}
          </div>
          {progress && (progress.requests || progress.dast_percent !== undefined) && (
            <div className="muted" style={{ fontSize: "0.82rem", marginTop: 6 }}>
              <span className="ltr">
                {progress.stage === "zap" ? "ZAP" : progress.stage === "katana" ? "Katana" : "DAST"}: {progress.dast_percent ?? 0}%
                {progress.requests !== undefined
                  ? ` · ${progress.requests}/${progress.total_requests ?? "?"} req`
                  : ""}
                {progress.rps !== undefined ? ` · ${progress.rps} rps` : ""}
                {progress.errors !== undefined ? ` · ${progress.errors} errors` : ""}
              </span>
            </div>
          )}
        </div>
      )}

      {!isRunning && isAiRunning && (
        <div className="alert alert-info">
          <div className="row-actions" style={{ justifyContent: "space-between", marginBottom: 6 }}>
            <strong>جارٍ استكمال تقرير الذكاء الاصطناعي... (تم تحليل {aiAnalyzedCount}/{aiTotalCount} ثغرة)</strong>
            <span className="muted">يتم التحديث كل 1.5 ثانية</span>
          </div>
          <div className="progress-bar">
            <div className="progress-indeterminate" />
          </div>
        </div>
      )}

      {scan.error_message && (
        <div className="alert alert-bad">
          <strong>رسالة الخطأ:</strong>{" "}
          <span className="ltr">{scan.error_message}</span>
        </div>
      )}

      {(aiError || extra.stats_json?.ai_error) && (
        <div className="alert alert-warn">
          <strong>التحليل الذكي غير متاح حالياً:</strong>{" "}
          {aiError || extra.stats_json?.ai_error} (يبقى ملف{" "}
          <span className="ltr">summary.json</span> سليماً وجاهزاً للتحميل).
        </div>
      )}

      <RemediationPanel
        scanId={scan.id}
        hasSummary={Boolean(scan.summary_json)}
        hasRepo={Boolean(scan.repo_local_path)}
      />

      {blockingWarnings.length > 0 && (
        <div className="alert alert-warn">
          <div className="row-actions" style={{ marginBottom: 6 }}>
            <AlertTriangle size={17} />
            <strong>
              تحذير تغطية ({blockingWarnings.length}) — لا تُمنح الدرجة الكاملة عند نقص الفحص
            </strong>
          </div>
          <ul style={{ margin: 0, paddingRight: 20 }}>
            {blockingWarnings.slice(0, 10).map((w, i) => (
              <li key={i}>
                <span className="ltr">
                  [{w.stage}/{w.type}]
                </span>{" "}
                {w.path ? <span className="ltr">{w.path} — </span> : null}
                {w.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {infoWarnings.length > 0 && (
        <div className="alert alert-info">
          <div className="row-actions" style={{ marginBottom: 6 }}>
            <Shield size={17} />
            <strong>
              ملاحظة نطاق الفحص ({infoWarnings.length}) — الفحص المطلوب مكتمل ولا يُفرض سقف على الدرجة
            </strong>
          </div>
          <ul style={{ margin: 0, paddingRight: 20 }}>
            {infoWarnings.slice(0, 10).map((w, i) => (
              <li key={i}>
                <span className="ltr">
                  [{w.stage}/{w.type}]
                </span>{" "}
                {w.path ? <span className="ltr">{w.path} — </span> : null}
                {w.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="grid-stats">
        <div className="card">
          <div className="stat-label">الدرجة الأمنية</div>
          <div
            className={`stat-value ${
              scoreTone(scan.security_score) === "good"
                ? "good-text"
                : scoreTone(scan.security_score) === "warn"
                ? "warn-text"
                : scoreTone(scan.security_score) === "bad"
                ? "bad-text"
                : ""
            }`}
          >
            {scan.security_score === null ? "—" : `${scan.security_score}/100`}
          </div>
        </div>
        <div className="card">
          <div className="stat-label">الحالة</div>
          <div style={{ marginTop: 10 }}>
            <span
              className={`badge ${
                scan.status === "completed"
                  ? "badge-good"
                  : scan.status === "incomplete"
                  ? "badge-warn"
                  : isRunning
                  ? "badge-info"
                  : "badge-bad"
              }`}
            >
              {STATUS_LABELS[scan.status] || scan.status}
            </span>
          </div>
        </div>
        <div className="card">
          <div className="stat-label">نسبة الكشف في الموقع</div>
          <div
            className={`stat-value ${
              siteCoveragePct === null
                ? ""
                : siteCoveragePct >= 90
                ? "good-text"
                : siteCoveragePct >= 50
                ? "warn-text"
                : "bad-text"
            }`}
          >
            {siteCoveragePct !== null
              ? `${siteCoveragePct}%`
              : scan.status === "completed"
              ? "100%"
              : livePct !== null
              ? `${livePct}%`
              : "—"}
          </div>
        </div>
        <div className="card">
          <div className="stat-label">
            <span className="row-actions" style={{ gap: 5 }}>
              <Clock size={14} /> المدة الزمنية
            </span>
          </div>
          <div className="stat-value ltr" style={{ fontVariantNumeric: "tabular-nums" }}>
            {formatDuration(elapsedSec)}
          </div>
        </div>
        <div className="card">
          <div className="stat-label">إجمالي النتائج</div>
          <div className="stat-value">{findings.length}</div>
        </div>
        <div className="card">
          <div className="stat-label">الأدوات المُنفَّذة</div>
          <div className="row-actions" style={{ marginTop: 8 }}>
            {tools.length === 0 ? (
              <span className="muted">—</span>
            ) : (
              tools.map((t) => (
                <span key={t} className="badge badge-neutral ltr">
                  {t}
                </span>
              ))
            )}
          </div>
        </div>
      </div>

      {(detectedLangs.length > 0 || detectedFrameworks.length > 0) && (
        <div className="card">
          <div className="row-actions">
            <span className="muted">التقنيات المكتشفة:</span>
            {detectedFrameworks.map((fw) => (
              <span key={fw} className="badge badge-info ltr">
                {fw}
              </span>
            ))}
            {detectedLangs.map((lang) => (
              <span key={lang} className="badge badge-neutral ltr">
                {lang}
              </span>
            ))}
          </div>
        </div>
      )}

      {report && (
        <section className="card" style={{ borderColor: "rgba(56, 189, 248, 0.45)" }}>
          <h2 className="card-title" style={{ flexWrap: "wrap", gap: 8 }}>
            <Sparkles size={18} />
            {isArabicReport
              ? "تقرير الذكاء الاصطناعي واستراتيجية طبقة الحماية"
              : "AI Security Report & Protection Strategy"}
            <span className="badge badge-info">
              {isArabicReport ? "الثقة" : "Confidence"}: {report.confidence || "—"}
            </span>
            {typeof reportMeta?.elapsed_sec === "number" && (
              <span className="badge badge-neutral ltr">
                {reportMeta.elapsed_sec}s
              </span>
            )}
            <div
              className="row-actions"
              role="group"
              aria-label="AI Report Language"
              style={{ marginInlineStart: "auto", gap: 4 }}
            >
              {(["ar", "en"] as const).map((lg) => {
                const exists = availableLangs.includes(lg);
                const selected = activeLang === lg;
                return (
                  <button
                    key={lg}
                    type="button"
                    disabled={!exists}
                    className={`btn btn-sm ${selected ? "btn-primary" : ""}`}
                    onClick={() => setReportLang(lg)}
                    title={
                      !exists
                        ? lg === "en"
                          ? "English version unavailable — regenerate AI report"
                          : "النسخة العربية غير متوفرة — أعد توليد التقرير"
                        : undefined
                    }
                  >
                    {lg === "ar" ? "العربية" : "English"}
                  </button>
                );
              })}
            </div>
            {reportMeta?.model && (
              <span className="badge badge-neutral ltr">
                {reportMeta.model}
              </span>
            )}
          </h2>

          {omittedFindingsCount > 0 && includedFindingsCount !== null && (
            <div className="alert alert-warn" style={{ marginBottom: 12 }}>
              <div className="row-actions" style={{ gap: 6 }}>
                <AlertTriangle size={16} />
                <strong>
                  تنبيه اقتطاع: تم تضمين {includedFindingsCount} من أصل{" "}
                  {totalFindingsCount} نتيجة في تحليل الذكاء الاصطناعي (أُغفلت{" "}
                  {omittedFindingsCount} نتيجة).
                </strong>
              </div>
              <div className="muted" style={{ marginTop: 4, fontSize: "0.86rem" }}>
                ارفع قيمة <span className="ltr">AI_MAX_FINDINGS</span> في ملف{" "}
                <span className="ltr">.env</span> لتغطية جميع النتائج، مع بقاء الأولوية للأسرار
                وثغرات الإنتاج الحرجة.
              </div>
            </div>
          )}

          {omittedFindingsCount === 0 &&
            ((aiAnalyzedCount > 0 && aiAnalyzedCount < totalFindingsCount) ||
              (typeof reportMeta?.detail_max_findings === "number" &&
                totalFindingsCount > reportMeta.detail_max_findings)) && (
              <div className="alert alert-info" style={{ marginBottom: 12 }}>
                شمل الملخص والاستراتيجية جميع النتائج ({totalFindingsCount}/{totalFindingsCount})،{" "}
                {aiAnalyzedCount > 0 && aiAnalyzedCount <= totalFindingsCount
                  ? aiAnalyzedCount === totalFindingsCount
                    ? `مع بطاقات إصلاح تفصيلية لجميع النتائج (${aiAnalyzedCount}/${totalFindingsCount}).`
                    : `مع بطاقات إصلاح تفصيلية لـ ${aiAnalyzedCount}/${totalFindingsCount} نتيجة.`
                  : `مع بطاقات إصلاح تفصيلية لأعلى ${reportMeta?.detail_max_findings} نتيجة خطورة.`}
              </div>
            )}

          <div
            dir={isArabicReport ? "rtl" : "ltr"}
            style={{ textAlign: isArabicReport ? "right" : "left" }}
          >
            <p style={{ lineHeight: 1.7 }}>{report.executive_summary_ar}</p>

            {isMeaningfulText(report.coverage_notice_ar) && (
              <div
                className="alert alert-warn"
                style={{
                  borderInlineStart: "4px solid #f59e0b",
                  marginTop: 12,
                  marginBottom: 14,
                }}
              >
                <div className="row-actions" style={{ marginBottom: 6, gap: 6 }}>
                  <AlertTriangle size={16} />
                  <strong>
                    {blockingWarnings.length === 0 && scan.status === "completed"
                      ? isArabicReport
                        ? "ملاحظة نطاق الفحص"
                        : "Scan Scope Notice"
                      : isArabicReport
                      ? "تنبيه نقص التغطية"
                      : "Incomplete Scan Coverage Notice"}
                  </strong>
                </div>
                <p style={{ margin: 0, lineHeight: 1.6 }}>{report.coverage_notice_ar}</p>
              </div>
            )}

            <div className="shield-panel">
              <strong className="row-actions" style={{ marginBottom: 6 }}>
                <Shield size={16} />
                {isArabicReport
                  ? "الاستراتيجية الشاملة للحماية"
                  : "Overall Protection Strategy"}
              </strong>
              <p style={{ margin: 0, lineHeight: 1.7 }}>
                {report.overall_protection_strategy_ar}
              </p>
            </div>
          </div>
        </section>
      )}

      <section className="card">
        <div className="page-head" style={{ marginBottom: 14 }}>
          <h2 className="card-title" style={{ margin: 0 }}>
            <Layers size={18} />
            النتائج ({filtered.length})
            {aiAnalyzedCount > 0 && (
              <span className="badge badge-info" style={{ fontSize: "0.75rem" }}>
                AI: {aiAnalyzedCount}/{findings.length}
              </span>
            )}
          </h2>
          <div className="row-actions" style={{ flexWrap: "wrap" }}>
            {availableLangs.length > 1 && (
              <div className="row-actions" role="group" aria-label="Findings AI Language" style={{ gap: 4, marginInlineEnd: 8 }}>
                <button
                  type="button"
                  className={`btn btn-sm ${activeLang === "ar" ? "btn-primary" : ""}`}
                  onClick={() => setReportLang("ar")}
                >
                  AR
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${activeLang === "en" ? "btn-primary" : ""}`}
                  onClick={() => setReportLang("en")}
                >
                  EN
                </button>
              </div>
            )}
            {(["all", "critical", "high", "medium", "low", "info"] as const).map(
              (s) => (
                <button
                  key={s}
                  type="button"
                  className={`btn btn-sm ${sevFilter === s ? "btn-primary" : ""}`}
                  onClick={() => setSevFilter(s)}
                >
                  {s === "all"
                    ? `الكل (${findings.length})`
                    : `${SEVERITY_LABELS[s]} (${
                        sevCounts[s] ??
                        findings.filter((f) => f.adjusted_severity === s).length
                      })`}
                </button>
              )
            )}
          </div>
        </div>

        {filtered.length === 0 ? (
          <p className="muted">لا توجد نتائج مطابقة لهذا التصنيف.</p>
        ) : (
          filtered.map((f) => {
            const hasAi = Boolean(f.ai_explanation_json || f.protection_layer_json);
            const isOpen = Boolean(openLayers[f.fingerprint]);
            const _ex = resolveExplanation(f.ai_explanation_json, activeLang);
            const _pl = resolveProtection(f.protection_layer_json, activeLang);
            return (
              <div
                key={f.fingerprint}
                style={{
                  border: "1px solid var(--border)",
                  borderRadius: 10,
                  padding: 14,
                  marginBottom: 12,
                  background: "var(--surface-2)",
                }}
              >
                <div
                  className="row-actions"
                  style={{ justifyContent: "space-between", marginBottom: 8 }}
                >
                  <div className="row-actions">
                    <span className={`badge sev-${f.adjusted_severity}`}>
                      {SEVERITY_LABELS[f.adjusted_severity] || f.adjusted_severity}
                    </span>
                    <span className="badge badge-neutral">
                      {TRIAGE_LABELS[f.triage_status] || f.triage_status}
                    </span>
                    <span className="badge badge-info ltr">{f.source_tool}</span>
                    {f.language && (
                      <span className="badge badge-neutral ltr">{f.language}</span>
                    )}
                    {f.cwe_list?.map((c) => (
                      <span key={c} className="badge badge-neutral ltr">
                        {c}
                      </span>
                    ))}
                  </div>
                  <div className="row-actions">
                    {f.lesson_slug && (
                      <Link href={`/lessons/${f.lesson_slug}`} className="btn btn-sm">
                        <BookOpen size={13} />
                        افتح الدرس (4 دقائق)
                      </Link>
                    )}
                    {hasAi && (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => toggleLayer(f.fingerprint)}
                      >
                        <Shield size={13} />
                        {isOpen ? "إخفاء طبقة الحماية" : "عرض الشرح وطبقة الحماية"}
                      </button>
                    )}
                  </div>
                </div>

                <strong>{_ex?.title || f.title}</strong>
                <div className="muted" style={{ marginTop: 4, fontSize: "0.86rem" }}>
                  <span className="ltr">{f.location}</span> ·{" "}
                  <span className="ltr">{f.rule_id}</span>
                </div>

                {hasAi && isOpen && (
                  <div
                    className="shield-panel"
                    dir={isArabicReport ? "rtl" : "ltr"}
                    style={{ textAlign: isArabicReport ? "right" : "left" }}
                  >
                    {_ex && (
                      <div style={{ marginBottom: 12 }}>
                        {_ex.risk_summary && (
                          <p style={{ marginTop: 0 }}>
                            <strong>{isArabicReport ? "الخطر:" : "Risk:"}</strong>{" "}
                            {_ex.risk_summary}
                          </p>
                        )}
                        {isMeaningfulText(_ex.likely_false_positive_reason) && (
                          <div className="alert alert-info">
                            {_ex.likely_false_positive_reason}
                          </div>
                        )}
                        {isMeaningfulText(_ex.caution_note) && (
                          <div className="alert alert-warn">
                            {_ex.caution_note}
                          </div>
                        )}
                        {_ex.manual_fix_steps && (
                          <ol
                            style={{
                              paddingInlineStart: 20,
                              margin: "8px 0",
                            }}
                          >
                            {_ex.manual_fix_steps.map(
                              (step, idx) => (
                                <li key={idx}>{step}</li>
                              )
                            )}
                          </ol>
                        )}
                      </div>
                    )}

                    {_pl && (
                      <div>
                        <strong>
                          {isArabicReport ? "طبقة الحماية" : "Protection Layer"} (
                          {_pl.target_type}):{" "}
                          {_pl.layer_name}
                        </strong>
                        <p style={{ margin: "6px 0" }}>
                          <strong>
                            {isArabicReport ? "الحماية الفورية:" : "Immediate Shield:"}
                          </strong>{" "}
                          {_pl.immediate_shield}
                        </p>
                        {isMeaningfulText(_pl.config_or_rule_snippet) && (
                          <pre className="code-block" dir="ltr" style={{ textAlign: "left" }}>
                            {_pl.config_or_rule_snippet}
                          </pre>
                        )}
                        <p style={{ margin: "6px 0" }}>
                          <strong>
                            {isArabicReport ? "الإصلاح الجذري:" : "Root Fix:"}
                          </strong>{" "}
                          {_pl.code_fix_strategy}
                        </p>
                        <p style={{ margin: 0 }}>
                          <strong>
                            {isArabicReport
                              ? "التحقق بعد الإصلاح:"
                              : "Verification:"}
                          </strong>{" "}
                          {_pl.verification_check}
                        </p>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </section>
    </div>
  );
}