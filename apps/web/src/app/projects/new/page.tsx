"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowRight, Check, Copy, Lock, Play, Shield } from "lucide-react";
import {
  APP_TYPE_LABELS,
  api,
  type AppType,
  type CreatedProject,
  type ScanProfile,
} from "@/lib/api";

const APP_TYPES: AppType[] = [
  "auto",
  "web",
  "api",
  "fullstack",
  "mobile",
  "desktop",
  "cli",
  "infra",
  "library",
];

export default function NewProjectPage() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [appType, setAppType] = useState<AppType>("auto");
  const [targetUrl, setTargetUrl] = useState("");
  const [repoPath, setRepoPath] = useState("");
  const [usesExternalCdn, setUsesExternalCdn] = useState(false);
  const [usesMicrophone, setUsesMicrophone] = useState(false);
  const [usesWebsockets, setUsesWebsockets] = useState(false);
  const [notes, setNotes] = useState("");

  const [created, setCreated] = useState<CreatedProject | null>(null);
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [verified, setVerified] = useState(false);
  const [profile, setProfile] = useState<ScanProfile>("auto");
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!targetUrl.trim() && !repoPath.trim()) {
      setError("أدخل رابط الهدف أو مسار المستودع المحلي (أحدهما على الأقل).");
      return;
    }
    setBusy(true);
    try {
      const p = await api.createProject({
        name: name.trim(),
        app_type: appType,
        target_url: targetUrl.trim() || null,
        repo_local_path: repoPath.trim() || null,
        app_context: {
          uses_external_cdn: usesExternalCdn,
          uses_microphone: usesMicrophone,
          uses_websockets: usesWebsockets,
          notes: notes.trim() || null,
        },
      });
      setCreated(p);
      setVerified(p.is_verified);
    } catch (err) {
      setError(err instanceof Error ? err.message : "فشل إنشاء المشروع.");
    } finally {
      setBusy(false);
    }
  }

  async function handleVerify() {
    if (!created) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.verifyProject(created.id);
      setVerifyMsg(res.detail);
      setVerified(res.is_verified);
      if (!res.is_verified) setError(res.detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : "فشل التحقق من الملكية.");
    } finally {
      setBusy(false);
    }
  }

  async function handleStartScan() {
    if (!created) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.createScan(created.id, profile);
      router.push(`/scans/${res.scan_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "فشل بدء الفحص.");
      setBusy(false);
    }
  }

  async function copyToken() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.verify_token);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">إضافة مشروع جديد</h1>
          <p className="page-sub">
            يدعم مواقع الويب، الـ API، تطبيقات الهاتف، سطح المكتب، CLI، والبنية التحتية.
          </p>
        </div>
        <div className="row-actions">
          <Link href="/projects/import" className="btn">
            ??????? ZIP / GitHub
          </Link>
          <Link href="/" className="btn">
          <ArrowRight size={15} />
          العودة للوحة
          </Link>
        </div>
      </div>

      {error && <div className="alert alert-bad">{error}</div>}

      {!created ? (
        <form onSubmit={handleCreate} className="card">
          <div className="grid-2">
            <div className="field">
              <label htmlFor="name">اسم المشروع</label>
              <input
                id="name"
                type="text"
                required
                minLength={2}
                placeholder="مثال: wajihati-platform"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="appType">نوع البرنامج</label>
              <select
                id="appType"
                value={appType}
                onChange={(e) => setAppType(e.target.value as AppType)}
              >
                {APP_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {APP_TYPE_LABELS[t]}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="targetUrl">رابط الهدف (DAST — اختياري)</label>
              <input
                id="targetUrl"
                type="url"
                className="ltr"
                placeholder="http://host.docker.internal:3000"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
              />
              <small>للاختبار المحلي داخل Docker استخدم host.docker.internal بدلاً من localhost.</small>
            </div>
            <div className="field">
              <label htmlFor="repoPath">مسار الكود المحلي (SAST — اختياري)</label>
              <input
                id="repoPath"
                type="text"
                className="ltr"
                placeholder="my-app (مسار نسبي داخل /repos)"
                value={repoPath}
                onChange={(e) => setRepoPath(e.target.value)}
              />
              <small>يُربط مجلد LOCAL_REPOS_DIR داخل الحاوية للقراءة فقط في /repos.</small>
            </div>
          </div>

          <div className="field">
            <label>سياق التطبيق (app_context — لمنع التوصيات الخاطئة)</label>
            <div className="grid-2">
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={usesExternalCdn}
                  onChange={(e) => setUsesExternalCdn(e.target.checked)}
                />
                <span>يستخدم CDN خارجي للصور/الملفات (مثل Cloudinary)</span>
              </label>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={usesMicrophone}
                  onChange={(e) => setUsesMicrophone(e.target.checked)}
                />
                <span>يحتاج الميكروفون (التسجيل الصوتي)</span>
              </label>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={usesWebsockets}
                  onChange={(e) => setUsesWebsockets(e.target.checked)}
                />
                <span>يستخدم WebSockets (ws / wss)</span>
              </label>
            </div>
          </div>

          <div className="field">
            <label htmlFor="notes">ملاحظات تقنية اختيارية</label>
            <textarea
              id="notes"
              rows={2}
              placeholder="مثال: التطبيق يعمل خلف Nginx، أو يحتوي خدمة رفع ملفات PDF..."
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>

          <button type="submit" className="btn btn-primary" disabled={busy}>
            <Shield size={16} />
            {busy ? "جارٍ الإنشاء..." : "إنشاء المشروع وتوليد رمز التوثيق"}
          </button>
        </form>
      ) : (
        <div className="card">
          <h2 className="card-title">
            <Lock size={18} />
            إثبات ملكية المشروع: {created.name}
          </h2>
          {verifyMsg && (
            <div className={`alert ${verified ? "alert-good" : "alert-warn"}`}>
              {verifyMsg}
            </div>
          )}

          <p className="muted">
            قبل تشغيل أي فحص، يُتحقّق من الملكية. بالنسبة للمشاريع المحلية أو المسارات الخاصة مع{" "}
            <span className="ltr">ALLOW_PRIVATE_TARGETS=true</span> يكفي الضغط على «تحقق الآن».
          </p>

          <div className="field">
            <label>رمز التوثيق (verify_token)</label>
            <div className="row-actions">
              <code className="code-block" style={{ flex: 1, margin: 0 }}>
                {created.verify_token}
              </code>
              <button type="button" className="btn" onClick={() => void copyToken()}>
                {copied ? <Check size={15} /> : <Copy size={15} />}
                {copied ? "تم النسخ" : "نسخ"}
              </button>
            </div>
          </div>

          {created.target_url && (
            <div className="alert alert-info">
              <strong>للنطاقات العامة:</strong> ضع الرمز داخل{" "}
              <span className="ltr">/.well-known/ironguard.txt</span> أو أضف سجل DNS TXT باسم{" "}
              <span className="ltr">_ironguard</span> بقيمة{" "}
              <span className="ltr">ironguard-verify={created.verify_token}</span>.
            </div>
          )}

          {!verified ? (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void handleVerify()}
            >
              <Check size={16} />
              {busy ? "جارٍ التحقق..." : "تحقق الآن"}
            </button>
          ) : (
            <div className="row-actions" style={{ marginTop: 12 }}>
              <select
                style={{ maxWidth: 220 }}
                value={profile}
                onChange={(e) => setProfile(e.target.value as ScanProfile)}
              >
                <option value="auto">auto (تلقائي حسب الأهداف)</option>
                <option value="full">full (شامل SAST + DAST)</option>
                <option value="static_only">static_only (كود فقط)</option>
                <option value="dast_only">dast_only (رابط حي فقط)</option>
                <option value="dast_deep">dast_deep (فحص حي عميق: Katana + Nuclei + ZAP)</option>
              </select>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void handleStartScan()}
              >
                <Play size={16} />
                {busy ? "جارٍ الإطلاق..." : "بدء الفحص الآن"}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}