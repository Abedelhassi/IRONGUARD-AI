"use client";

import { FormEvent, useState } from "react";
import { useRouter } from "next/navigation";
import { Check, Copy, GitBranch, Lock, Play, Shield, Upload } from "lucide-react";
import {
  API_BASE,
  APP_TYPE_LABELS,
  AppType,
  CreatedProject,
  ScanProfile,
  api,
} from "@/lib/api";

type ImportedProject = CreatedProject & {
  import_source?: string;
  files_extracted?: number;
  extracted_bytes?: number;
  github_repo?: string;
  github_ref?: string;
};

export default function ImportProjectPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"zip" | "github">("zip");
  const [file, setFile] = useState<File | null>(null);
  const [repoUrl, setRepoUrl] = useState("");
  const [gitRef, setGitRef] = useState("");
  const [gitToken, setGitToken] = useState("");
  const [name, setName] = useState("");
  const [appType, setAppType] = useState<AppType>("auto");
  const [targetUrl, setTargetUrl] = useState("");
  const [usesExternalCdn, setUsesExternalCdn] = useState(false);
  const [usesMicrophone, setUsesMicrophone] = useState(false);
  const [usesWebsockets, setUsesWebsockets] = useState(false);
  const [notes, setNotes] = useState("");

  const [created, setCreated] = useState<ImportedProject | null>(null);
  const [verified, setVerified] = useState(false);
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [profile, setProfile] = useState<ScanProfile>("static_only");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      let data: ImportedProject;
      if (mode === "zip") {
        if (!file) throw new Error("اختر ملف ZIP أولاً.");
        const fd = new FormData();
        fd.append("file", file);
        fd.append("name", name.trim());
        fd.append("app_type", appType);
        fd.append("target_url", targetUrl.trim());
        fd.append("uses_external_cdn", String(usesExternalCdn));
        fd.append("uses_microphone", String(usesMicrophone));
        fd.append("uses_websockets", String(usesWebsockets));
        fd.append("notes", notes.trim());

        const res = await fetch(`${API_BASE}/api/projects/upload-zip`, {
          method: "POST",
          body: fd,
        });
        const json = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(json?.detail || `HTTP ${res.status}`);
        data = json as ImportedProject;
      } else {
        if (!repoUrl.trim()) throw new Error("أدخل رابط مستودع GitHub أو owner/repo.");
        const res = await fetch(`${API_BASE}/api/projects/import-github`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repo_url: repoUrl.trim(),
            ref: gitRef.trim() || null,
            github_token: gitToken.trim() || null,
            name: name.trim() || null,
            app_type: appType,
            target_url: targetUrl.trim() || null,
            app_context: {
              uses_external_cdn: usesExternalCdn,
              uses_microphone: usesMicrophone,
              uses_websockets: usesWebsockets,
              notes: notes.trim() || null,
            },
          }),
        });
        const json = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(json?.detail || `HTTP ${res.status}`);
        data = json as ImportedProject;
        setGitToken("");
      }

      setCreated(data);
      setVerified(Boolean(data.is_verified));
      setProfile(data.target_url ? "auto" : "static_only");
    } catch (err) {
      setError(err instanceof Error ? err.message : "فشل استيراد المشروع.");
    } finally {
      setBusy(false);
    }
  }

  async function handleVerify() {
    if (!created) return;
    setBusy(true);
    setVerifyMsg(null);
    try {
      const res = await api.verifyProject(created.id);
      setVerified(res.is_verified);
      setVerifyMsg(res.detail);
    } catch (err) {
      setVerifyMsg(err instanceof Error ? err.message : "تعذّر التحقق.");
    } finally {
      setBusy(false);
    }
  }

  async function handleStartScan() {
    if (!created) return;
    setBusy(true);
    setError(null);
    try {
      const scan = await api.createScan(created.id, profile);
      router.push(`/scans/${scan.scan_id}`);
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
      // Clipboard unavailable
    }
  }

  return (
    <div style={{ maxWidth: 760, margin: "0 auto" }}>
      {!created ? (
        <form className="card" onSubmit={(e) => void handleSubmit(e)}>
          <h1 className="card-title">
            <Shield size={20} />
            استيراد مشروع (ZIP أو GitHub API)
          </h1>

          <div className="row-actions" style={{ marginBottom: 16 }}>
            <button
              type="button"
              className={`btn ${mode === "zip" ? "btn-primary" : ""}`}
              onClick={() => setMode("zip")}
            >
              <Upload size={15} />
              رفع ملف ZIP
            </button>
            <button
              type="button"
              className={`btn ${mode === "github" ? "btn-primary" : ""}`}
              onClick={() => setMode("github")}
            >
              <GitBranch size={15} />
              GitHub API
            </button>
          </div>

          {error && <div className="alert alert-warn">{error}</div>}

          {mode === "zip" ? (
            <div className="field">
              <label htmlFor="zip-file">ملف الكود المضغوط (.zip)</label>
              <input
                id="zip-file"
                type="file"
                accept=".zip,application/zip"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
              />
              {file && (
                <p className="muted" style={{ marginTop: 6 }}>
                  {file.name} — {(file.size / (1024 * 1024)).toFixed(2)} MB
                </p>
              )}
            </div>
          ) : (
            <>
              <div className="field">
                <label htmlFor="gh-url">رابط مستودع GitHub أو owner/repo</label>
                <input
                  id="gh-url"
                  className="ltr"
                  placeholder="https://github.com/owner/repo"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="gh-ref">الفرع / الوسم / Commit (اختياري)</label>
                <input
                  id="gh-ref"
                  className="ltr"
                  placeholder="main (فارغ = الفرع الافتراضي)"
                  value={gitRef}
                  onChange={(e) => setGitRef(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="gh-token">GitHub Token (اختياري للمستودعات الخاصة)</label>
                <input
                  id="gh-token"
                  type="password"
                  autoComplete="off"
                  className="ltr"
                  placeholder="ghp_... أو github_pat_..."
                  value={gitToken}
                  onChange={(e) => setGitToken(e.target.value)}
                />
                <p className="muted" style={{ marginTop: 4 }}>
                  يُستخدم مرة واحدة أثناء التحميل عبر GitHub API ولا يُحفظ في قاعدة البيانات.
                </p>
              </div>
            </>
          )}

          <div className="field">
            <label htmlFor="proj-name">اسم المشروع (اختياري)</label>
            <input
              id="proj-name"
              placeholder="يُؤخذ تلقائياً من اسم الملف أو المستودع إذا تُرك فارغاً"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="app-type">نوع التطبيق</label>
            <select
              id="app-type"
              value={appType}
              onChange={(e) => setAppType(e.target.value as AppType)}
            >
              {(Object.keys(APP_TYPE_LABELS) as AppType[]).map((t) => (
                <option key={t} value={t}>
                  {APP_TYPE_LABELS[t]}
                </option>
              ))}
            </select>
          </div>

          <div className="field">
            <label htmlFor="target-url">رابط حي للفحص الهجين DAST (اختياري)</label>
            <input
              id="target-url"
              className="ltr"
              placeholder="https://example.com أو http://host.docker.internal:3000"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
            />
          </div>

          <div className="field">
            <label className="check-row">
              <input
                type="checkbox"
                checked={usesExternalCdn}
                onChange={(e) => setUsesExternalCdn(e.target.checked)}
              />
              <span>يستخدم CDN خارجي</span>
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

          <div className="field">
            <label htmlFor="notes">ملاحظات تقنية اختيارية</label>
            <textarea
              id="notes"
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>

          <button type="submit" className="btn btn-primary" disabled={busy}>
            {mode === "zip" ? <Upload size={16} /> : <GitBranch size={16} />}
            {busy ? "جارٍ الاستيراد..." : "استيراد المشروع وتجهيزه للفحص"}
          </button>
        </form>
      ) : (
        <div className="card">
          <h2 className="card-title">
            <Lock size={18} />
            تم استيراد المشروع: {created.name}
          </h2>
          <div className="alert alert-good">
            تم استخراج <strong>{created.files_extracted ?? 0}</strong> ملف بنجاح
            {created.github_repo ? ` من ${created.github_repo} (${created.github_ref || "main"})` : ""}.
          </div>
          {error && <div className="alert alert-warn">{error}</div>}
          {verifyMsg && (
            <div className={`alert ${verified ? "alert-good" : "alert-warn"}`}>
              {verifyMsg}
            </div>
          )}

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
                <option value="static_only">static_only (كود فقط)</option>
                <option value="auto">auto (تلقائي حسب الأهداف)</option>
                <option value="full">full (شامل SAST + DAST)</option>
                <option value="dast_only">dast_only (رابط حي فقط)</option>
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
