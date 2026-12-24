CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS projects (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name              TEXT NOT NULL,
    app_type          TEXT NOT NULL DEFAULT 'auto'
                      CHECK (app_type IN ('auto', 'web', 'api', 'mobile', 'desktop', 'cli', 'infra', 'library', 'fullstack')),
    target_url        TEXT,
    repo_local_path   TEXT,
    verify_token      TEXT NOT NULL,
    is_verified       BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at       TIMESTAMPTZ,
    app_context       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (target_url IS NOT NULL OR repo_local_path IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS lessons (
    slug              TEXT PRIMARY KEY,
    title_ar          TEXT NOT NULL,
    summary_ar        TEXT NOT NULL,
    duration_minutes  INT NOT NULL DEFAULT 4,
    match_keys        TEXT[] NOT NULL DEFAULT '{}',
    applies_to        TEXT[] NOT NULL DEFAULT ARRAY['all'],
    markdown_body     TEXT NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_lessons_match_keys ON lessons USING GIN (match_keys);

CREATE TABLE IF NOT EXISTS scans (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id          UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    profile             TEXT NOT NULL DEFAULT 'auto'
                        CHECK (profile IN ('auto', 'full', 'static_only', 'dast_only', 'dast_deep')),
    status              TEXT NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued', 'running', 'completed', 'incomplete', 'target_unreachable', 'failed')),
    attempts            INT NOT NULL DEFAULT 0,
    worker_id           TEXT,
    heartbeat_at        TIMESTAMPTZ,
    security_score      INT CHECK (security_score BETWEEN 0 AND 100),
    coverage_warnings   JSONB NOT NULL DEFAULT '[]'::jsonb,
    stats_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary_json        JSONB,
    ai_report_json      JSONB,
    error_message       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_scans_queue ON scans (status, created_at) WHERE status = 'queued';

CREATE TABLE IF NOT EXISTS findings (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id               UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint           TEXT NOT NULL,
    source_tool           TEXT NOT NULL CHECK (
                              source_tool IN (
                                  'nuclei', 'semgrep', 'npm_audit', 'pip_audit',
                                  'bandit', 'trivy', 'osv_scanner', 'gitleaks',
                                  'mobsf', 'static_hint', 'zap'
                              )
                          ),
    category              TEXT NOT NULL DEFAULT 'sast',
    language              TEXT,
    rule_id               TEXT NOT NULL,
    title                 TEXT NOT NULL,
    location              TEXT NOT NULL,
    original_severity     TEXT NOT NULL,
    adjusted_severity     TEXT NOT NULL CHECK (adjusted_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    triage_status         TEXT NOT NULL,
    cwe_list              TEXT[] NOT NULL DEFAULT '{}',
    metadata_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    lesson_slug           TEXT REFERENCES lessons(slug) ON DELETE SET NULL,
    ai_explanation_json   JSONB,
    protection_layer_json JSONB,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (scan_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_findings_cwe ON findings USING GIN (cwe_list);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings (fingerprint);

-- بذور الدروس المصغّرة الـ 8 (مبنية على CWE لتخدم كل اللغات وأنواع التطبيقات)
INSERT INTO lessons (slug, title_ar, summary_ar, duration_minutes, match_keys, applies_to, markdown_body)
VALUES
(
    'injection-and-input-validation',
    'منع ثغرات الحقن (SQL / Command / XSS) والتحقق من المدخلات',
    'كيف تفصل البيانات القادمة من المستخدم عن أوامر النظام وقواعد البيانات وواجهات العرض في أي لغة.',
    5,
    ARRAY['CWE-89', 'CWE-78', 'CWE-77', 'CWE-94', 'CWE-79'],
    ARRAY['all'],
    E'## ما المشكلة؟\nتمرير مدخلات غير موثوقة مباشرةً إلى استعلام SQL أو أمر نظام أو صفحة HTML/WebView يتيح للمهاجم تغيير منطق التنفيذ.\n\n## طبقة الحماية حسب النوع\n- **قواعد البيانات:** استخدم الاستعلامات المُعامَلة (Parameterized Queries / ORM).\n- **أوامر النظام:** مرّر الوسائط كمصفوفة بدون `shell=True`.\n- **الويب وWebView:** طبّق الترميز السياقي وتجنّب إدراج HTML خام.'
),
(
    'secrets-and-credentials',
    'حماية الأسرار والمفاتيح وكلمات المرور في الكود وGit',
    'عزل مفاتيح API والهاشات عن المستودعات وملفات SQL وحزم التطبيقات.',
    4,
    ARRAY['CWE-798', 'CWE-259', 'CWE-321', 'detected-bcrypt-hash', 'gitleaks'],
    ARRAY['all'],
    E'## ما المشكلة؟\nتضمين مفاتيح سرية أو كلمات مرور أو هاشات حقيقية داخل الكود أو ملفات `.sql` يعرّضها للاستخراج عبر Git أو عكس ترجمة التطبيق.\n\n## كيف يُغلق؟\n- دوّر أي سر تسرّب فوراً.\n- انقل الأسرار إلى متغيرات بيئة أو مدير أسرار (Vault).\n- في تطبيقات الهاتف وسطح المكتب، لا تضع مفاتيح خادم سرية داخل العميل أبداً.'
),
(
    'path-traversal-and-file-safety',
    'منع اجتياز المسار (Path Traversal) وأخطاء رفع الملفات',
    'التأكد من بقاء عمليات القراءة والكتابة داخل المجلد المسموح فقط في كل الأنظمة.',
    4,
    ARRAY['CWE-22', 'CWE-23', 'CWE-73', 'CWE-434'],
    ARRAY['all'],
    E'## ما المشكلة؟\nاستعمال اسم ملف قادم من المستخدم أو الأرشيف مباشرةً قد يسمح بالوصول إلى ملفات النظام عبر `../`.\n\n## كيف يُغلق؟\n- طبّع المسار (`realpath` / `resolve`) وتحقّق أنه يبدأ بالمجلد الجذري المسموح.\n- تحقّق من نوع الملف وحجمه وأعد تسميته بمعرّف مولّد عشوائياً.'
),
(
    'auth-access-control-and-idor',
    'المصادقة وضبط الصلاحيات ومنع الوصول إلى بيانات الغير (IDOR)',
    'فرض التحقق من الهوية والملكية على الخادم في كل عملية حساسة.',
    4,
    ARRAY['CWE-287', 'CWE-306', 'CWE-639', 'CWE-862', 'CWE-863', 'CWE-290', 'CWE-444'],
    ARRAY['web', 'api', 'fullstack', 'mobile'],
    E'## ما المشكلة؟\nالاعتماد على إخفاء الأزرار في الواجهة أو الثقة بمعرّف `id` القادم من العميل يسمح بقراءة أو تعديل بيانات مستخدمين آخرين.\n\n## كيف يُغلق؟\n- تحقّق من الجلسة والدور والملكية داخل الخادم لكل مسار حساس.\n- طبّق مبدأ الرفض الافتراضي (Deny by Default) وحدّ معدل المحاولات.'
),
(
    'weak-crypto-and-deserialization',
    'التشفير القوي وإلغاء التسلسل الآمن للبيانات',
    'تجنّب الخوارزميات الضعيفة، والتحقق من شهادات TLS، ومنع تنفيذ الكود أثناء فك التسلسل.',
    5,
    ARRAY['CWE-327', 'CWE-328', 'CWE-330', 'CWE-502', 'CWE-295'],
    ARRAY['all'],
    E'## ما المشكلة؟\nاستخدام MD5/SHA1 لكلمات المرور، أو تعطيل التحقق من TLS، أو فك تسلسل بيانات غير موثوقة (`pickle`/`ObjectInputStream`/`BinaryFormatter`) يفتح باب اختراق كامل.\n\n## كيف يُغلق؟\n- استخدم Argon2 أو bcrypt لكلمات المرور وCSPRNG للمولّدات العشوائية.\n- استبدل فك التسلسل التنفيذي بـ JSON أو صيغ بيانات صريحة مع التحقق من المخطط.'
),
(
    'ssrf-cors-and-web-headers',
    'حماية الويب والـ API: SSRF وCORS وترويسات الأمان وCSP',
    'تقييد الطلبات الخارجية والنطاقات المسموحة وتقوية دفاعات المتصفح والخادم العكسي.',
    4,
    ARRAY['CWE-918', 'CWE-942', 'CWE-693', 'weak-csp-detect', 'http-missing-security-headers', 'wildcard-cors'],
    ARRAY['web', 'api', 'fullstack'],
    E'## ما المشكلة؟\nغياب التحقق من عناوين الـ URL التي يجلبها الخادم يسمح بالوصول إلى الشبكة الداخلية، كما أن CORS المفتوح أو غياب CSP يضعف حماية المتصفح.\n\n## كيف يُغلق؟\n- امنع النطاقات الخاصة وعناوين metadata عند جلب روابط المستخدمين.\n- اضبط قائمة نطاقات صريحة لـ CORS واختبر CSP بوضع `Report-Only` أولاً.'
),
(
    'supply-chain-and-dependencies',
    'التعامل الآمن مع ثغرات المكتبات وسلسلة التوريد (SCA)',
    'كيف تحدّث حزم npm وPython وGo وJava وRust وFlutter دون كسر المشروع.',
    5,
    ARRAY['npm_audit', 'pip_audit', 'trivy', 'osv_scanner', 'CWE-1035', 'CWE-1104', 'xlsx'],
    ARRAY['all'],
    E'## ما المشكلة؟\nالثغرات المعروفة في المكتبات الخارجية تنتقل مباشرة إلى تطبيقك حتى لو كان كودك نظيفاً.\n\n## خطوات آمنة\n- أنشئ فرع Git منفصل قبل الترقية.\n- طبّق التحديثات الثانوية أولاً وشغّل البناء والاختبارات.\n- عند غياب إصلاح مباشر، اعزل المكتبة خلف تحقق صارم أو استبدلها ببديل مُصان.'
),
(
    'mobile-and-desktop-hardening',
    'تقوية تطبيقات الهاتف وسطح المكتب (التخزين والعزل والصلاحيات)',
    'حماية البيانات المحلية وWebView/Electron وإعدادات الأمان في Android وiOS وDesktop.',
    5,
    ARRAY['CWE-312', 'CWE-319', 'CWE-922', 'CWE-276', 'CWE-732', 'electron', 'android', 'ios', 'flutter'],
    ARRAY['mobile', 'desktop'],
    E'## ما المشكلة؟\nحفظ الرموز الحساسة بنص واضح محلياً، أو فتح `nodeIntegration` في Electron، أو السماح باتصالات HTTP غير مشفرة يسهّل سرقة بيانات المستخدم.\n\n## طبقة الحماية\n- **الهاتف:** استخدم Keystore / Keychain وNetwork Security Config وATS مع تعطيل HTTP غير المشفر.\n- **سطح المكتب:** فعّل `contextIsolation` وعطّل `nodeIntegration` ووقّع الحزم رقمياً وطبّق أقل صلاحيات ممكنة.'
)
ON CONFLICT (slug) DO NOTHING;

CREATE TABLE IF NOT EXISTS remediations (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id              UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    project_id           UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status               TEXT NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    provider             TEXT NOT NULL DEFAULT 'openrouter'
                         CHECK (provider IN ('openrouter', 'gemini', 'ollama', 'dry-run')),
    only_files           TEXT[] NOT NULL DEFAULT '{}',
    max_retries          INT NOT NULL DEFAULT 2 CHECK (max_retries BETWEEN 0 AND 5),
    max_batches          INT CHECK (max_batches IS NULL OR max_batches BETWEEN 1 AND 50),
    include_dependencies BOOLEAN NOT NULL DEFAULT TRUE,
    attempts             INT NOT NULL DEFAULT 0,
    worker_id            TEXT,
    heartbeat_at         TIMESTAMPTZ,
    patch_available      BOOLEAN NOT NULL DEFAULT FALSE,
    patch_path           TEXT,
    report_path          TEXT,
    counts_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    report_json          JSONB,
    error_message        TEXT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at           TIMESTAMPTZ,
    finished_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_remediations_queue
    ON remediations (status, created_at) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS idx_remediations_scan
    ON remediations (scan_id, created_at DESC);
