"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileText,
  RefreshCw,
  SlidersHorizontal,
  Terminal,
  Wrench,
} from "lucide-react";
import {
  api,
  type RemediationDetail,
  type RemediationFileResult,
  type RemediationProvider,
  type RemediationSummary,
} from "@/lib/api";

interface RemediationPanelProps {
  scanId: string;
  hasSummary: boolean;
  hasRepo: boolean;
}

const JOB_STATUS_LABELS: Record<string, string> = {
  queued: "في الانتظار",
  running: "جارٍ التوليد والتحقق",
  completed: "مكتمل",
  partial: "مكتمل جزئياً",
  failed: "فشل",
};

const FILE_STATUS_LABELS: Record<string, string> = {
  full_verified: "مؤكَّد بالكامل",
  partial_verified: "مؤكَّد جزئياً",
  security_only_verified: "تحقق أمني فقط",
  syntax_only_verified: "تحقق صياغة فقط",
  dry_run_ready: "جاهز (Dry-run)",
  needs_manual_review: "مراجعة يدوية مطلوبة",
  failed: "فشل التحقق",
  skipped: "متجاوَز",
};

function statusBadgeClass(status: string): string {
  if (status === "completed" || status === "full_verified") return "badge badge-good";
  if (
    status === "partial" ||
    status === "partial_verified" ||
    status === "security_only_verified" ||
    status === "syntax_only_verified" ||
    status === "needs_manual_review"
  ) {
    return "badge badge-warn";
  }
  if (status === "queued" || status === "running" || status === "dry_run_ready") {
    return "badge badge-info";
  }
  if (status === "failed") return "badge badge-bad";
  return "badge badge-neutral";
}

function isJobActive(status: string): boolean {
  return status === "queued" || status === "running";
}

function parseOnlyFiles(raw: string): string[] {
  return raw
    .split(/[\r\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en-GB", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function DiffViewer({ diffText }: { diffText: string }) {
  const lines = useMemo(() => diffText.replace(/\r\n/g, "\n").split("\n"), [diffText]);

  return (
    <div
      className="code-block ltr"
      style={{
        padding: 0,
        maxHeight: 520,
        overflow: "auto",
        fontSize: "0.79rem",
        lineHeight: 1.55,
      }}
    >
      {lines.map((line, idx) => {
        let background = "transparent";
        let color = "inherit";
        let fontWeight: number | undefined;

        if (
          line.startsWith("diff --git ") ||
          line.startsWith("--- ") ||
          line.startsWith("+++ ") ||
          line.startsWith("index ")
        ) {
          background = "rgba(148, 163, 184, 0.14)";
          fontWeight = 600;
        } else if (line.startsWith("@@")) {
          background = "rgba(56, 189, 248, 0.16)";
          color = "#38bdf8";
          fontWeight = 600;
        } else if (line.startsWith("+")) {
          background = "rgba(34, 197, 94, 0.16)";
          color = "#4ade80";
        } else if (line.startsWith("-")) {
          background = "rgba(239, 68, 68, 0.16)";
          color = "#f87171";
        } else if (line.startsWith("\\")) {
          background = "rgba(148, 163, 184, 0.08)";
          color = "#94a3b8";
        }

        return (
          <div
            key={idx}
            style={{
              background,
              color,
              fontWeight,
              padding: "0 12px",
              whiteSpace: "pre",
              minWidth: "max-content",
            }}
          >
            {line === "" ? " " : line}
          </div>
        );
      })}
    </div>
  );
}

export default function RemediationPanel({ scanId, hasSummary, hasRepo }: RemediationPanelProps) {
  const [jobs, setJobs] = useState<RemediationSummary[]>([]);
  const [loadingList, setLoadingList] = useState(false);
  const [listError, setListError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<RemediationDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [provider, setProvider] = useState<RemediationProvider | "">("");
  const [onlyFilesRaw, setOnlyFilesRaw] = useState("");
  const [maxRetries, setMaxRetries] = useState("2");
  const [maxBatches, setMaxBatches] = useState("");
  const [includeDeps, setIncludeDeps] = useState(true);

  const [showDiff, setShowDiff] = useState(false);
  const [patchCache, setPatchCache] = useState<Record<string, string>>({});
  const [loadingPatch, setLoadingPatch] = useState(false);
  const [patchError, setPatchError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const fetchJobs = useCallback(async () => {
    if (!scanId || !hasSummary) return;
    setLoadingList(true);
    try {
      const list = await api.listScanRemediations(scanId);
      setJobs(list);
      setListError(null);
      setSelectedId((prev) => {
        if (prev && list.some((item) => item.id === prev)) return prev;
        return list[0]?.id ?? null;
      });
    } catch (err) {
      setListError(err instanceof Error ? err.message : "تعذّر تحميل مهام الإصلاح.");
    } finally {
      setLoadingList(false);
    }
  }, [scanId, hasSummary]);

  useEffect(() => {
    if (!hasSummary) return;
    void fetchJobs();
  }, [hasSummary, fetchJobs]);

  const anyActive = jobs.some((job) => isJobActive(job.status));

  useEffect(() => {
    if (!hasSummary || !anyActive) return;
    const timer = setInterval(() => {
      void fetchJobs();
    }, 2000);
    return () => clearInterval(timer);
  }, [hasSummary, anyActive, fetchJobs]);

  const selectedSummary = useMemo(
    () => jobs.find((job) => job.id === selectedId) ?? null,
    [jobs, selectedId]
  );

  useEffect(() => {
    if (!selectedId || !selectedSummary || isJobActive(selectedSummary.status)) {
      if (!selectedId) setSelectedDetail(null);
      return;
    }
    let cancelled = false;
    setLoadingDetail(true);
    api
      .getRemediation(selectedId)
      .then((detail) => {
        if (!cancelled) setSelectedDetail(detail);
      })
      .catch(() => {
        if (!cancelled) setSelectedDetail(null);
      })
      .finally(() => {
        if (!cancelled) setLoadingDetail(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, selectedSummary?.status]);

  async function handleCreate() {
    if (!scanId || creating || anyActive) return;
    setCreateError(null);

    const parsedRetries = Number.parseInt(maxRetries, 10);
    if (Number.isNaN(parsedRetries) || parsedRetries < 0 || parsedRetries > 5) {
      setCreateError("قيمة max_retries يجب أن تكون بين 0 و 5.");
      return;
    }

    let parsedBatches: number | null = null;
    if (maxBatches.trim() !== "") {
      const b = Number.parseInt(maxBatches.trim(), 10);
      if (Number.isNaN(b) || b < 1 || b > 50) {
        setCreateError("قيمة max_batches يجب أن تكون بين 1 و 50.");
        return;
      }
      parsedBatches = b;
    }

    setCreating(true);
    try {
      const created = await api.createRemediation(scanId, {
        provider: provider === "" ? null : provider,
        only_files: parseOnlyFiles(onlyFilesRaw),
        max_retries: parsedRetries,
        max_batches: parsedBatches,
        include_dependencies: includeDeps,
      });
      setSelectedId(created.remediation_id);
      setSelectedDetail(null);
      setShowDiff(false);
      await fetchJobs();
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : "تعذّر إنشاء مهمة الإصلاح.");
    } finally {
      setCreating(false);
    }
  }

  async function handleToggleDiff() {
    if (!selectedSummary || !selectedSummary.patch_available) return;
    if (showDiff) {
      setShowDiff(false);
      return;
    }
    setShowDiff(true);
    setPatchError(null);
    if (patchCache[selectedSummary.id] !== undefined) return;
    setLoadingPatch(true);
    try {
      const text = await api.getRemediationPatchText(selectedSummary.id);
      setPatchCache((prev) => ({ ...prev, [selectedSummary.id]: text }));
    } catch (err) {
      setPatchError(err instanceof Error ? err.message : "تعذّر تحميل محتوى الباتش.");
    } finally {
      setLoadingPatch(false);
    }
  }

  async function handleCopy(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 1800);
    } catch {
      // Clipboard API unavailable in this browser context
    }
  }

  if (!hasSummary) return null;

  const activeCounts = selectedDetail?.counts_json ?? selectedSummary?.counts_json ?? {};
  const fileResults: RemediationFileResult[] = Array.isArray(
    selectedDetail?.report_json?.file_results
  )
    ? selectedDetail.report_json.file_results
    : [];
  const manualOnlyItems = Array.isArray(selectedDetail?.report_json?.manual_only_items)
    ? selectedDetail.report_json.manual_only_items
    : [];
  const currentPatchText = selectedSummary ? patchCache[selectedSummary.id] : undefined;
  const applyCmd = selectedSummary
    ? `git apply --check batch_fix-${selectedSummary.id}.patch`
    : "";

  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <div
        className="row-actions"
        style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8, marginBottom: 8 }}
      >
        <div className="row-actions" style={{ gap: 8 }}>
          <Wrench size={18} />
          <h2 className="card-title" style={{ margin: 0 }}>
            توليد باتش الإصلاح الآمن (Sandbox)
          </h2>
        </div>
        <div className="row-actions" style={{ gap: 6, flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void fetchJobs()}
            disabled={loadingList}
          >
            <RefreshCw size={14} /> تحديث
          </button>
          {hasRepo && (
            <>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowAdvanced((v) => !v)}
              >
                <SlidersHorizontal size={14} />
                خيارات متقدمة
                {showAdvanced ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={creating || anyActive}
                onClick={() => void handleCreate()}
              >
                <Wrench size={14} />
                {creating
                  ? "جارٍ الإرسال..."
                  : anyActive
                  ? "مهمة إصلاح قيد التشغيل..."
                  : "توليد باتش الإصلاح"}
              </button>
            </>
          )}
        </div>
      </div>

      <p className="muted" style={{ fontSize: "0.86rem", marginTop: 0, marginBottom: 12 }}>
        يُشغّل المعالج داخل بيئة معزولة بوضع قراءة فقط (<span className="ltr">/repos:ro</span>) لتوليد{" "}
        <span className="ltr">batch_fix.patch</span> والتحقق منه عبر أدوات الفحص والصياغة دون تعديل أي ملف
        في مشروعك.
      </p>

      {!hasRepo && (
        <div className="alert alert-info" style={{ marginBottom: 0 }}>
          يتطلب توليد الباتش وجود مستودع كود محلي (<span className="ltr">repo_local_path</span>) في
          إعدادات المشروع.
        </div>
      )}

      {showAdvanced && hasRepo && (
        <div
          style={{
            border: "1px solid rgba(148, 163, 184, 0.25)",
            borderRadius: 10,
            padding: 12,
            marginBottom: 12,
            display: "grid",
            gap: 10,
          }}
        >
          <div className="grid-2" style={{ gap: 10 }}>
            <div className="field">
              <label htmlFor="rem-provider">المزوّد</label>
              <select
                id="rem-provider"
                value={provider}
                onChange={(e) => setProvider(e.target.value as RemediationProvider | "")}
              >
                <option value="">افتراضي الخادم (AI_PROVIDER)</option>
                <option value="openrouter">openrouter</option>
                <option value="gemini">gemini</option>
                <option value="ollama">ollama</option>
                <option value="dry-run">dry-run (بدون استدعاء LLM)</option>
              </select>
            </div>
            <div className="grid-2" style={{ gap: 10 }}>
              <div className="field">
                <label htmlFor="rem-retries">إعادة المحاولة (0–5)</label>
                <input
                  id="rem-retries"
                  type="number"
                  min={0}
                  max={5}
                  value={maxRetries}
                  onChange={(e) => setMaxRetries(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="rem-batches">حد الدفعات (اختياري)</label>
                <input
                  id="rem-batches"
                  type="number"
                  min={1}
                  max={50}
                  placeholder="الكل"
                  value={maxBatches}
                  onChange={(e) => setMaxBatches(e.target.value)}
                />
              </div>
            </div>
          </div>

          <div className="field">
            <label htmlFor="rem-only-files">
              ملفات محددة فقط (مسارات نسبية، ملف في كل سطر أو مفصولة بفاصلة — اتركه فارغاً لكل الملفات)
            </label>
            <textarea
              id="rem-only-files"
              rows={2}
              className="ltr"
              placeholder="whisper-service/server.py"
              value={onlyFilesRaw}
              onChange={(e) => setOnlyFilesRaw(e.target.value)}
            />
          </div>

          <label className="check-row" style={{ cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={includeDeps}
              onChange={(e) => setIncludeDeps(e.target.checked)}
            />
            <span>تضمين معالجة الاعتمادات الآمنة ضمن السياسة</span>
          </label>
        </div>
      )}

      {createError && (
        <div className="alert alert-bad" style={{ marginBottom: 10 }}>
          {createError}
        </div>
      )}

      {listError && (
        <div className="alert alert-warn" style={{ marginBottom: 10 }}>
          {listError}
        </div>
      )}

      {jobs.length === 0 ? (
        hasRepo && (
          <p className="muted" style={{ margin: 0, fontSize: "0.86rem" }}>
            لم تُنفَّذ أي مهمة إصلاح لهذا الفحص بعد.
          </p>
        )
      ) : (
        <div style={{ display: "grid", gap: 12 }}>
          {jobs.length > 1 && (
            <div className="row-actions" style={{ flexWrap: "wrap", gap: 6 }}>
              {jobs.map((job) => {
                const isSelected = job.id === selectedSummary?.id;
                return (
                  <button
                    key={job.id}
                    type="button"
                    className={isSelected ? "btn btn-primary btn-sm" : "btn btn-sm"}
                    onClick={() => {
                      setSelectedId(job.id);
                      setShowDiff(false);
                      setPatchError(null);
                    }}
                  >
                    <span className="ltr">{job.id.slice(0, 8)}</span>
                    {" · "}
                    <span>{JOB_STATUS_LABELS[job.status] || job.status}</span>
                  </button>
                );
              })}
            </div>
          )}

          {selectedSummary && (
            <div style={{ display: "grid", gap: 12 }}>
              <div
                className="row-actions"
                style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}
              >
                <div className="row-actions" style={{ flexWrap: "wrap", gap: 8 }}>
                  <span className={statusBadgeClass(selectedSummary.status)}>
                    {JOB_STATUS_LABELS[selectedSummary.status] || selectedSummary.status}
                  </span>
                  <span className="badge badge-neutral ltr">{selectedSummary.provider}</span>
                  <span className="muted ltr" style={{ fontSize: "0.8rem" }}>
                    {selectedSummary.id.slice(0, 8)} · {formatDateTime(selectedSummary.created_at)}
                  </span>
                  {selectedSummary.only_files?.length > 0 && (
                    <span className="badge badge-neutral ltr">
                      only: {selectedSummary.only_files.join(", ")}
                    </span>
                  )}
                </div>

                <div className="row-actions" style={{ flexWrap: "wrap", gap: 6 }}>
                  {selectedSummary.patch_available && (
                    <>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => void handleToggleDiff()}
                      >
                        {showDiff ? <EyeOff size={14} /> : <Eye size={14} />}
                        {showDiff ? "إخفاء الفروقات" : "معاينة الفروقات"}
                      </button>
                      <a
                        href={api.remediationPatchUrl(selectedSummary.id, false)}
                        className="btn btn-sm"
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        <Download size={14} /> batch_fix.patch
                      </a>
                    </>
                  )}
                  {!isJobActive(selectedSummary.status) && (
                    <a
                      href={api.remediationReportUrl(selectedSummary.id)}
                      className="btn btn-sm"
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <FileText size={14} /> report.json
                    </a>
                  )}
                </div>
              </div>

              {isJobActive(selectedSummary.status) && (
                <div className="alert alert-info" style={{ marginBottom: 0 }}>
                  <div
                    className="row-actions"
                    style={{ justifyContent: "space-between", marginBottom: 6 }}
                  >
                    <strong>
                      {JOB_STATUS_LABELS[selectedSummary.status] || selectedSummary.status}...
                    </strong>
                    <span className="muted" style={{ fontSize: "0.8rem" }}>
                      تحديث تلقائي كل ثانيتين
                    </span>
                  </div>
                  <div className="progress-bar">
                    <div className="progress-indeterminate" />
                  </div>
                </div>
              )}

              {selectedSummary.error_message && (
                <div className="alert alert-bad" style={{ marginBottom: 0 }}>
                  <strong>خطأ:</strong>{" "}
                  <span className="ltr">{selectedSummary.error_message}</span>
                </div>
              )}

              {Object.keys(activeCounts).length > 0 && (
                <div className="grid-stats">
                  <div className="card" style={{ padding: 10 }}>
                    <div className="stat-label">دفعات الملفات</div>
                    <div className="stat-value" style={{ fontSize: "1.2rem" }}>
                      {activeCounts.file_batches ?? 0}
                    </div>
                  </div>
                  <div className="card" style={{ padding: 10 }}>
                    <div className="stat-label">جاهز للتطبيق</div>
                    <div className="stat-value good-text" style={{ fontSize: "1.2rem" }}>
                      {activeCounts.ready_to_apply_files ?? 0}
                    </div>
                  </div>
                  <div className="card" style={{ padding: 10 }}>
                    <div className="stat-label">إصلاح تلقائي</div>
                    <div className="stat-value" style={{ fontSize: "1.2rem" }}>
                      {activeCounts.auto_fix_findings ?? 0}
                    </div>
                  </div>
                  <div className="card" style={{ padding: 10 }}>
                    <div className="stat-label">مراجعة يدوية</div>
                    <div className="stat-value warn-text" style={{ fontSize: "1.2rem" }}>
                      {activeCounts.manual_only_findings ?? 0}
                    </div>
                  </div>
                </div>
              )}

              {loadingDetail && !isJobActive(selectedSummary.status) && (
                <p className="muted" style={{ fontSize: "0.84rem", margin: 0 }}>
                  جارٍ تحميل تفاصيل التقرير...
                </p>
              )}

              {fileResults.length > 0 && (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>الملف</th>
                        <th>الحالة</th>
                        <th>النتائج</th>
                        <th>التحقق</th>
                        <th>المحاولات</th>
                      </tr>
                    </thead>
                    <tbody>
                      {fileResults.map((fr, i) => (
                        <tr key={`${fr.file_path}-${i}`}>
                          <td className="ltr">
                            <div>{fr.file_path}</div>
                            {fr.summary && (
                              <div className="muted" style={{ fontSize: "0.78rem" }}>
                                {fr.summary}
                              </div>
                            )}
                            {fr.skipped_fingerprints && fr.skipped_fingerprints.length > 0 && (
                              <div className="warn-text" style={{ fontSize: "0.76rem", marginTop: 4 }}>
                                متجاوَز ({fr.skipped_fingerprints.length}):{" "}
                                {fr.skipped_fingerprints
                                  .map((s) => s.reason || s.fingerprint || "")
                                  .filter(Boolean)
                                  .join(" | ")}
                              </div>
                            )}
                            {fr.review_warnings && fr.review_warnings.length > 0 && (
                              <div className="warn-text" style={{ fontSize: "0.76rem", marginTop: 4 }}>
                                <AlertTriangle size={12} style={{ verticalAlign: "middle" }} />{" "}
                                {fr.review_warnings.join(" | ")}
                              </div>
                            )}
                            {fr.error && (
                              <div className="bad-text" style={{ fontSize: "0.76rem", marginTop: 4 }}>
                                {fr.error}
                              </div>
                            )}
                          </td>
                          <td>
                            <span className={statusBadgeClass(fr.status)}>
                              {FILE_STATUS_LABELS[fr.status] || fr.status}
                            </span>
                          </td>
                          <td className="ltr" style={{ fontVariantNumeric: "tabular-nums" }}>
                            {fr.findings_before ?? "—"} {"->"} {fr.findings_after ?? "—"}
                          </td>
                          <td className="ltr" style={{ fontSize: "0.8rem" }}>
                            {fr.syntax_tool || "—"}
                            {fr.security_tool ? ` / ${fr.security_tool}` : ""}
                          </td>
                          <td className="ltr" style={{ fontVariantNumeric: "tabular-nums" }}>
                            {fr.attempts ?? "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {manualOnlyItems.length > 0 && (
                <div className="alert alert-warn" style={{ marginBottom: 0 }}>
                  <strong>بنود تتطلب مراجعة يدوية ({manualOnlyItems.length}):</strong>{" "}
                  <span className="ltr" style={{ fontSize: "0.8rem" }}>
                    {manualOnlyItems
                      .slice(0, 6)
                      .map((item) => item.rule_id || item.file_path || item.reason || "item")
                      .join(", ")}
                    {manualOnlyItems.length > 6 ? " ..." : ""}
                  </span>
                </div>
              )}

              {showDiff && selectedSummary.patch_available && (
                <div style={{ display: "grid", gap: 8 }}>
                  <div
                    className="row-actions"
                    style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}
                  >
                    <strong style={{ fontSize: "0.88rem" }}>معاينة الفروقات (Unified Diff)</strong>
                    {currentPatchText !== undefined && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => void handleCopy("patch", currentPatchText)}
                      >
                        {copiedKey === "patch" ? <Check size={14} /> : <Copy size={14} />}
                        {copiedKey === "patch" ? "تم النسخ" : "نسخ الباتش"}
                      </button>
                    )}
                  </div>
                  {loadingPatch && (
                    <p className="muted" style={{ fontSize: "0.84rem", margin: 0 }}>
                      جارٍ تحميل الباتش...
                    </p>
                  )}
                  {patchError && (
                    <div className="alert alert-bad" style={{ marginBottom: 0 }}>
                      {patchError}
                    </div>
                  )}
                  {currentPatchText !== undefined && !loadingPatch && (
                    <DiffViewer diffText={currentPatchText} />
                  )}
                </div>
              )}

              {selectedSummary.patch_available && (
                <div
                  className="alert alert-info"
                  style={{ marginBottom: 0, display: "grid", gap: 6 }}
                >
                  <div
                    className="row-actions"
                    style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}
                  >
                    <span className="row-actions" style={{ gap: 6 }}>
                      <Terminal size={14} />
                      <strong style={{ fontSize: "0.84rem" }}>
                        الفحص والتطبيق اليدوي محلياً (خارج الحاوية):
                      </strong>
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void handleCopy("cmd", applyCmd)}
                    >
                      {copiedKey === "cmd" ? <Check size={14} /> : <Copy size={14} />}
                      {copiedKey === "cmd" ? "تم النسخ" : "نسخ الأمر"}
                    </button>
                  </div>
                  <div className="code-block ltr" style={{ fontSize: "0.78rem", padding: "6px 10px" }}>
                    {applyCmd}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}