"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  BookOpen,
  Check,
  Clock,
  Folder,
  Globe,
  Play,
  Plus,
  RefreshCw,
  Shield,
} from "lucide-react";
import {
  APP_TYPE_LABELS,
  STATUS_LABELS,
  api,
  scoreTone,
  type LessonItem,
  type ProjectSummary,
  type ScanListItem,
  type ScanProfile,
} from "@/lib/api";

function statusBadgeClass(status: string | null): string {
  if (status === "completed") return "badge-good";
  if (status === "incomplete") return "badge-warn";
  if (status === "failed" || status === "target_unreachable") return "badge-bad";
  if (status === "running" || status === "queued") return "badge-info";
  return "badge-neutral";
}

export default function DashboardPage() {
  const router = useRouter();
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [scans, setScans] = useState<ScanListItem[]>([]);
  const [lessons, setLessons] = useState<LessonItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [selectedProfiles, setSelectedProfiles] = useState<Record<string, ScanProfile>>({});
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      setError(null);
      const [p, s, l] = await Promise.all([
        api.listProjects(),
        api.listScans(),
        api.listLessons(),
      ]);
      setProjects(p);
      setScans(s);
      setLessons(l);
    } catch (err) {
      setError(err instanceof Error ? err.message : "تعذّر الاتصال بخادم API.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleVerify(projectId: string) {
    setBusyId(projectId);
    setError(null);
    try {
      const res = await api.verifyProject(projectId);
      if (!res.is_verified) setError(res.detail);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "فشل التحقق من المشروع.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleStartScan(projectId: string, profile: ScanProfile = "auto") {
    setBusyId(projectId);
    setError(null);
    try {
      const res = await api.createScan(projectId, profile);
      router.push(`/scans/${res.scan_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "تعذّر إطلاق الفحص.");
      setBusyId(null);
    }
  }

  const verifiedCount = projects.filter((p) => p.is_verified).length;
  const scoredScans = scans.filter((s) => s.security_score !== null);
  const avgScore = scoredScans.length
    ? Math.round(
        scoredScans.reduce((acc, s) => acc + (s.security_score || 0), 0) / scoredScans.length
      )
    : null;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">لوحة التحكم الأمنية</h1>
          <p className="page-sub">
            إدارة المشاريع، تشغيل الفحص الهجين، واستخراج طبقات الحماية والدروس المصغّرة.
          </p>
        </div>
        <div className="row-actions">
          <button type="button" className="btn" onClick={() => void loadAll()} disabled={loading}>
            <RefreshCw size={15} />
            تحديث
          </button>
          <div className="row-actions">
            <Link href="/projects/import" className="btn">
              ??????? ZIP / GitHub
            </Link>
            <Link href="/projects/new" className="btn btn-primary">
            <Plus size={16} />
            إضافة مشروع
            </Link>
          </div>
        </div>
      </div>

      {error && <div className="alert alert-bad">{error}</div>}

      <div className="grid-stats">
        <div className="card">
          <div className="stat-label">إجمالي المشاريع</div>
          <div className="stat-value">{projects.length}</div>
        </div>
        <div className="card">
          <div className="stat-label">المشاريع الموثّقة</div>
          <div className="stat-value">{verifiedCount}</div>
        </div>
        <div className="card">
          <div className="stat-label">عمليات الفحص</div>
          <div className="stat-value">{scans.length}</div>
        </div>
        <div className="card">
          <div className="stat-label">متوسط الدرجة الأمنية</div>
          <div className={`stat-value ${scoreTone(avgScore) === "good" ? "good-text" : scoreTone(avgScore) === "warn" ? "warn-text" : scoreTone(avgScore) === "bad" ? "bad-text" : ""}`}>
            {avgScore === null ? "—" : `${avgScore}/100`}
          </div>
        </div>
      </div>

      <section className="card">
        <h2 className="card-title">
          <Shield size={18} />
          المشاريع المسجّلة
        </h2>
        {loading ? (
          <p className="muted">جارٍ التحميل...</p>
        ) : projects.length === 0 ? (
          <div>
            <p className="muted">لا توجد مشاريع بعد. أضف أول مشروع لبدء الفحص.</p>
            <Link href="/projects/new" className="btn btn-primary btn-sm">
              <Plus size={14} />
              إنشاء مشروع
            </Link>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>المشروع</th>
                  <th>النوع</th>
                  <th>الأهداف</th>
                  <th>التوثيق</th>
                  <th>آخر فحص</th>
                  <th>الدرجة</th>
                  <th>إجراءات</th>
                </tr>
              </thead>
              <tbody>
                {projects.map((p) => (
                  <tr key={p.id}>
                    <td>
                      <strong>{p.name}</strong>
                    </td>
                    <td>
                      <span className="badge badge-info">
                        {APP_TYPE_LABELS[p.app_type] || p.app_type}
                      </span>
                    </td>
                    <td>
                      {p.target_url && (
                        <div>
                          <Globe size={13} /> <span className="ltr">{p.target_url}</span>
                        </div>
                      )}
                      {p.repo_local_path && (
                        <div>
                          <Folder size={13} /> <span className="ltr">{p.repo_local_path}</span>
                        </div>
                      )}
                    </td>
                    <td>
                      {p.is_verified ? (
                        <span className="badge badge-good">
                          <Check size={12} /> موثّق
                        </span>
                      ) : (
                        <span className="badge badge-warn">
                          <Clock size={12} /> بانتظار التوثيق
                        </span>
                      )}
                    </td>
                    <td>
                      {p.last_scan_status ? (
                        <span className={`badge ${statusBadgeClass(p.last_scan_status)}`}>
                          {STATUS_LABELS[p.last_scan_status] || p.last_scan_status}
                        </span>
                      ) : (
                        <span className="muted">لم يُفحص</span>
                      )}
                    </td>
                    <td>
                      {p.last_security_score === null ? (
                        <span className="muted">—</span>
                      ) : (
                        <strong className={`${scoreTone(p.last_security_score)}-text`}>
                          {p.last_security_score}/100
                        </strong>
                      )}
                    </td>
                    <td>
                      <div className="row-actions">
                        {!p.is_verified ? (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyId === p.id}
                            onClick={() => void handleVerify(p.id)}
                          >
                            تحقق
                          </button>
                        ) : (
                          <>
                            <select
                              aria-label={`ملف فحص ${p.name}`}
                              value={selectedProfiles[p.id] || "auto"}
                              disabled={busyId === p.id}
                              onChange={(e) =>
                                setSelectedProfiles((prev) => ({
                                  ...prev,
                                  [p.id]: e.target.value as ScanProfile,
                                }))
                              }
                              style={{
                                height: 30,
                                padding: "0 8px",
                                borderRadius: 6,
                                border: "1px solid var(--border, #334155)",
                                background: "var(--surface, #0f172a)",
                                color: "inherit",
                                fontSize: 12,
                              }}
                            >
                              <option value="auto">auto</option>
                              {p.repo_local_path && p.target_url && (
                                <option value="full">full</option>
                              )}
                              {p.repo_local_path && (
                                <option value="static_only">static_only</option>
                              )}
                              {p.target_url && (
                                <option value="dast_only">dast_only</option>
                              )}
                              {p.target_url && (
                                <option value="dast_deep">dast_deep (ZAP)</option>
                              )}
                            </select>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={busyId === p.id}
                              onClick={() =>
                                void handleStartScan(p.id, selectedProfiles[p.id] || "auto")
                              }
                            >
                              <Play size={13} />
                              فحص
                            </button>
                          </>
                        )}
                        {p.last_scan_id && (
                          <Link href={`/scans/${p.last_scan_id}`} className="btn btn-sm">
                            آخر تقرير
                          </Link>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <h2 className="card-title">
          <Activity size={18} />
          أحدث الفحوصات
        </h2>
        {scans.length === 0 ? (
          <p className="muted">لم تُنفَّذ أي عملية فحص حتى الآن.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>المشروع</th>
                  <th>الوضع</th>
                  <th>الحالة</th>
                  <th>الدرجة</th>
                  <th>تحذيرات التغطية</th>
                  <th>التفاصيل</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td>{s.project_name}</td>
                    <td>
                      <span className="ltr">{s.profile}</span>
                    </td>
                    <td>
                      <span className={`badge ${statusBadgeClass(s.status)}`}>
                        {STATUS_LABELS[s.status] || s.status}
                      </span>
                    </td>
                    <td>
                      {s.security_score === null ? "—" : `${s.security_score}/100`}
                    </td>
                    <td>{s.coverage_warnings?.length || 0}</td>
                    <td>
                      <Link href={`/scans/${s.id}`} className="btn btn-sm">
                        فتح التقرير
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <h2 className="card-title">
          <BookOpen size={18} />
          الدروس الأمنية المصغّرة ({lessons.length})
        </h2>
        <div className="lesson-grid">
          {lessons.map((l) => (
            <Link key={l.slug} href={`/lessons/${l.slug}`} className="lesson-card">
              <div className="row-actions" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                <span className="badge badge-info">{l.duration_minutes} دقائق</span>
                <span className="muted" style={{ fontSize: "0.78rem" }}>
                  {l.applies_to.includes("all") ? "كل المشاريع" : l.applies_to.join(" / ")}
                </span>
              </div>
              <strong style={{ display: "block", marginBottom: 6 }}>{l.title_ar}</strong>
              <span className="muted" style={{ fontSize: "0.85rem" }}>
                {l.summary_ar}
              </span>
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
}