# IronGuard-AI

منصة أمنية متكاملة (MVP) مبنية على **Docker Compose** لاكتشاف الثغرات البرمجية وتحليلها باللغة العربية عبر الذكاء الاصطناعي، وتوليد **باتشات إصلاح (Patches)** داخل بيئة معزولة (Sandbox)، وفتح **Pull Requests** و**Issues** مجمّعة على GitHub.

---

## 1. المعمارية (4 حاويات Docker)

| الخدمة | التقنية | المنفذ المحلي | الدور |
| :--- | :--- | :--- | :--- |
| **`db`** | PostgreSQL `16-alpine` | داخلي (`5432`) | تخزين المشاريع والفحوصات والثغرات والدروس ومهام الإصلاح |
| **`api`** | FastAPI + Python `3.11` | `http://127.0.0.1:8000` | واجهة REST API، التحليل الذكي، الاستيراد، وفتح PRs/Issues على GitHub |
| **`worker`** | Python `3.11` + Node `22` + Go tools | بدون منفذ | تشغيل الفحص الثابت (SAST) والديناميكي (DAST) وتوليد الباتشات المعزولة |
| **`web`** | Next.js + Node `22` | `http://127.0.0.1:3000` | واجهة الويب لإدارة المشاريع والفحوصات والتقارير والباتشات |

أحجام Docker الدائمة (Volumes):
* `pgdata`: بيانات قاعدة البيانات.
* `scan_artifacts`: تقارير الفحص وملفات الباتش (متاحة للـ `api` للقراءة فقط).
* `nuclei_templates`: قوالب فحص **Nuclei**.

---

## 2. المتطلبات الأساسية

يكفي تثبيت برنامجين فقط على جهازك (أدوات الفحص تُثبَّت تلقائياً داخل Docker):
1. **Git** لتحميل المستودع.
2. **Docker Desktop** (أو **Docker Engine + Docker Compose v2** على Linux).

موارد موصى بها: **8 GB RAM** على الأقل (حاوية `worker` مضبوطة بحد `3g` و`2.0` CPUs)، ومساحة قرص فارغة **10 GB**، واتصال بالإنترنت أثناء أول بناء.

### تثبيت Docker حسب النظام

#### Windows (10/11)
1. فعّل **WSL 2** من PowerShell (كمسؤول) ثم أعد تشغيل الجهاز:
   ```powershell
   wsl --install
   ```
2. حمّل وثبّت **Docker Desktop for Windows** من الموقع الرسمي (`https://www.docker.com/products/docker-desktop/`).
3. فعّل خيار **Use WSL 2 instead of Hyper-V** أثناء التثبيت.
4. شغّل Docker Desktop وتحقق:
   ```powershell
   docker --version
   docker compose version
   ```

#### macOS
1. حمّل وثبّت **Docker Desktop for Mac** (نسخة Apple Silicon أو Intel حسب جهازك).
2. افتح التطبيق ثم تحقق:
   ```bash
   docker --version && docker compose version
   ```

#### Linux (Ubuntu / Debian)
```bash
curl -fsSL [https://get.docker.com](https://get.docker.com) | sh
sudo usermod -aG docker $USER
newgrp docker
docker --version && docker compose version
```

---

## 3. الأدوات الأمنية (Tools) المثبّتة تلقائياً داخل Docker

عند تشغيل `docker compose up -d --build` تُبنى صورة `worker` وتُثبَّت الأدوات التالية تلقائياً دون أي تدخل يدوي:

| الأداة | النوع / الدور | الموقع داخل `worker` |
| :--- | :--- | :--- |
| **Katana** | مستكشف روابط (Crawler) يقرأ ملفات JS ويستخرج المسارات | `/usr/local/bin/katana` |
| **Nuclei** | فاحص ثغرات ديناميكي (DAST) وإعدادات وترويسات الويب | `/usr/local/bin/nuclei` |
| **Semgrep (`1.190.0`)** | فحص ثابت متعدد اللغات (SAST) واكتشاف الأسرار | بيئة Python الأساسية |
| **Bandit** | فحص أمني ثابت لملفات Python | `/opt/pytools` |
| **pip-audit** | فحص ثغرات مكتبات Python | `/opt/pytools` |
| **Node.js `22` / `npm`** | تشغيل `npm audit` والتحقق الصياغي (`node --check`) | `/usr/local/bin/node`, `npm`, `npx` |
| **Git / curl** | أدوات مساعدة داخل Sandbox | حزم Debian داخل الحاوية |

في حاوية **`api`** تُثبَّت مكتبات FastAPI و`psycopg` و`httpx` و`google-genai` تلقائياً من `apps/api/requirements.txt`.

> **ملاحظة حول قواعد Semgrep المحلية (`semgrep_rules/`):** لا تُرفع حزم قواعد Semgrep إلى Git. الوضع الافتراضي `SEMGREP_MODE=auto` يعمل مباشرةً عبر الإنترنت دون أي ملفات محلية. وإذا أردت الفحص دون إنترنت (`SEMGREP_MODE=local`) يمكنك تحميل حزمة القواعد محلياً من `https://semgrep.dev/c/p/default` وحفظها في `semgrep_rules/full/default.yml`.

---

## 4. قاعدة البيانات (PostgreSQL) والترحيلات

* تستخدم الخدمة صورة **`postgres:16-alpine`**.
* **التهيئة التلقائية:** عند أول تشغيل بحجم `pgdata` فارغ، يُنفَّذ الملف **`db/init.sql`** تلقائياً لإنشاء الجداول الأساسية (`projects`, `scans`, `findings`, `lessons`) وزراعة **8 دروس أمنية عربية**.
* **الترحيلات (`db/migrations/`):** تضم جداول الإصلاح وأعمدة GitHub PR/Issue (`001_remediations.sql`, `003_github_pr.sql`). يمكن تطبيقها بأمان (Idempotent):

```powershell
# Windows PowerShell
Get-ChildItem "db\migrations\*.sql" | Sort-Object Name | ForEach-Object {
    Write-Host "Applying $($_.Name)..."
    Get-Content -LiteralPath $_.FullName -Raw |
        docker compose exec -T db sh -c 'psql -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-ironguard}" -d "${POSTGRES_DB:-ironguard}"'
}
```

```bash
# Linux / macOS
for f in db/migrations/*.sql; do
  echo "Applying $f..."
  docker compose exec -T db sh -c 'psql -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-ironguard}" -d "${POSTGRES_DB:-ironguard}"' < "$f"
done
```

### عرض الجداول وأخذ نسخة احتياطية
```bash
# عرض الجداول
docker compose exec -T db sh -c 'psql -U "${POSTGRES_USER:-ironguard}" -d "${POSTGRES_DB:-ironguard}" -c "\dt"'

# نسخة احتياطية (تُحفظ خارج Git)
docker compose exec -T db sh -c 'pg_dump -U "${POSTGRES_USER:-ironguard}" "${POSTGRES_DB:-ironguard}"' > ironguard_backup.sql
```

---

## 5. إعداد متغيرات البيئة (`.env`)

1. انسخ ملف القالب:
   * **Windows PowerShell:** `Copy-Item .env.example .env`
   * **Linux / macOS:** `cp .env.example .env`
2. ولّد **كلمة مرور قوية لقاعدة البيانات** ورمز **`AI_INTERNAL_TOKEN`**:
   * **Windows PowerShell:**
     ```powershell
     [Guid]::NewGuid().ToString("N")
     [Guid]::NewGuid().ToString("N") + [Guid]::NewGuid().ToString("N")
     ```
   * **Linux / macOS:**
     ```bash
     openssl rand -hex 16
     openssl rand -hex 32
     ```
3. عدّل `.env`:
   * ضع نفس كلمة المرور في **`POSTGRES_PASSWORD`** وداخل **`DATABASE_URL`**.
   * ضع الرمز المكوّن من 64 حرفاً في **`AI_INTERNAL_TOKEN`**.
   * اختر **`AI_PROVIDER`**:
     * **`openrouter`**: اضبط `OPENROUTER_API_KEY` و`OPENROUTER_MODEL`.
     * **`gemini`**: اضبط `GEMINI_API_KEY` و`GEMINI_MODEL`.
     * اختياري للمصلح المحلي: `OLLAMA_BASE_URL` و`OLLAMA_MODEL`.
   * **`SEMGREP_MODE`**: `auto` (افتراضي عبر الإنترنت)، أو `local` (قواعد محلية من `semgrep_rules/`)، أو `registry` (حزم أساسية مع `--metrics off`).
   * **`ALLOW_PRIVATE_TARGETS`**: أبقِها `false` في الإنتاج (حماية SSRF)، واجعلها `true` فقط لاختبار أهداف محلية تملكها.
   * **`LOCAL_REPOS_DIR`**: اتركه `./empty_repos` إن كنت ستستخدم الرفع بـ `.zip` أو الاستيراد من GitHub، أو ضع مسار مشروع محلي ليُربط **للقراءة فقط** داخل `/repos:ro`.

### (اختياري) إعداد GitHub App
لفتح PRs وIssues باسم GitHub App بدلاً من توكن شخصي:
1. أنشئ GitHub App بصلاحيات Repository: `Contents` (Read & write)، `Pull requests` (Read & write)، `Issues` (Read & write)، `Metadata` (Read-only).
2. ضع المفتاح الخاص (`.pem`) داخل مجلد **`secrets/`** (محمي بـ `.gitignore`).
3. اضبط في `.env`: `GITHUB_APP_ID` و`GITHUB_APP_SLUG` و`GITHUB_PRIVATE_KEY_PATH=/run/secrets/your-key.pem`.
4. اربط المجلد تحت `api.volumes` في `docker-compose.yml`:
   ```yaml
   - ./secrets:/run/secrets:ro
   ```

> لا حاجة لإعداد GitHub App إذا استخدمت **Fine-grained Token** مؤقتاً عبر الطلب (`auth_mode: "token"`). لا يُخزَّن أي توكن مستخدم في قاعدة البيانات أو السجلات.

---

## 6. التشغيل السريع (Quick Start)

```bash
# 1. استنساخ المستودع
git clone [https://github.com/Abedelhassi/IRONGUARD-AI.git](https://github.com/Abedelhassi/IRONGUARD-AI.git)
cd IRONGUARD-AI

# 2. إنشاء ملف .env وضبط المتغيرات (راجع القسم 5)
cp .env.example .env

# 3. بناء وتشغيل جميع الخدمات (أول بناء قد يستغرق عدة دقائق)
docker compose up -d --build

# 4. التأكد من حالة الحاويات
docker compose ps
```

### التحقق من عمل النظام
* **واجهة الويب:** `http://localhost:3000`
* **حالة الـ API وقاعدة البيانات:** `http://localhost:8000/health` (يعيد `{"status":"ok","database":"connected"}`)
* **توثيق Swagger:** `http://localhost:8000/docs`

تحقق سريع من الأدوات داخل `worker`:
```bash
docker compose exec -T worker sh -lc "semgrep --version && nuclei -version && katana -version && node --version && bandit --version && pip-audit --version"
```

---

## 7. دورة الاستخدام الأساسية

1. **إضافة مشروع:** من `http://localhost:3000` أضف مشروعاً عبر مسار محلي (`LOCAL_REPOS_DIR`)، أو رفع `.zip`، أو الاستيراد من GitHub (`/projects/import`).
2. **تشغيل فحص:** اختر ملف الفحص (`auto`, `full`, `static_only`, `dast_only`). يكتشف `worker` نوع المشروع ويشغّل الأدوات المناسبة مع تحليل AI بالعربية.
3. **توليد باتش الإصلاح (Sandbox):** من صفحة نتيجة الفحص شغّل توليد الباتش؛ تُعدَّل وتُفحَص الملفات داخل نسخة معزولة دون لمس ملفات المشروع الأصلية.
4. **فتح Pull Request وIssue مجمّعة على GitHub:**
   * عبر `POST /api/remediations/{remediation_id}/create-pr` (من `http://localhost:8000/docs` أو عبر الـ API):
     * `auth_mode: "app"`: يستخدم GitHub App على المستودعات المثبّت عليها التطبيق.
     * `auth_mode: "token"`: يمرّر `github_token` في الذاكرة فقط دون تخزين.
   * في المستودعات العامة (`public`) تُحجب تفاصيل الثغرات اليدوية تلقائياً (`issue_status: skipped_public`) حتى لا تُنشر للعلن.

---

## 8. أوامر الصيانة وحل المشاكل

| المهمة | الأمر |
| :--- | :--- |
| مشاهدة السجلات لحظياً | `docker compose logs -f --tail 50 api worker web` |
| إعادة بناء خدمة واحدة فقط | `docker compose up -d --build --no-deps api` |
| إيقاف النظام مع حفظ البيانات | `docker compose down` |
| حذف قاعدة البيانات والبدء من الصفر | `docker compose down -v` |
| تحديث قوالب Nuclei | `docker compose exec worker nuclei -update-templates` |

مشاكل شائعة:
* **تغيير `POSTGRES_PASSWORD` بعد أول تشغيل:** لا يغيّر كلمة مرور حجم `pgdata` القديم تلقائياً؛ يلزم تنفيذ `ALTER USER` داخل حاوية `db` أو إعادة الإنشاء بحجم جديد.
* **فشل بناء `worker` بسبب الذاكرة:** خصّص **4 GB+** على الأقل في إعدادات Docker Desktop ثم أعد تشغيل `docker compose up -d --build worker`.
* **المسار المحلي غير ظاهر داخل `worker`:** تأكد من استخدام `/` داخل `LOCAL_REPOS_DIR` في `.env` (مثل `C:/path/to/project` على Windows) ثم أعد تشغيل `docker compose up -d worker`.

---

## 9. تنبيهات الأمان

* **لا ترفع أبداً** ملف **`.env`** أو أي ملف داخل **`secrets/`** (خاصةً مفاتيح **`.pem`**) إلى GitHub.
* لا تفحص سوى الأنظمة والمستودعات التي **تملكها أو تملك تصريحاً صريحاً باختبارها**.
* أبقِ **`ALLOW_PRIVATE_TARGETS=false`** في الإنتاج، ولا تكشف المنفذين `8000` أو `3000` للإنترنت مباشرةً دون Reverse Proxy مع TLS ومصادقة.

---

## 10. الفحص الديناميكي العميق عبر OWASP ZAP (اختياري)

يعمل **OWASP ZAP** كحاوية مستقلة اختيارية (`profile: zap`، الصورة: `ghcr.io/zaproxy/zaproxy:stable`) على المنفذ الداخلي `8080` لتنفيذ الفحص الديناميكي العميق (`dast_deep`) بالتكامل مع **Katana** و**Nuclei**. يتصل `worker` بالخدمة داخلياً عبر `http://zap:8080` دون تعديل ملفات مشروعك.

### كيف تعمل ZAP داخل IronGuard AI

1. **استيراد مواصفة الـ API (`zap_openapi`):** عند توفر ملف OpenAPI/Swagger للهدف، يحاول النظام استيراده عبر `/JSON/openapi/action/importUrl/` لتغطية مسارات الـ API تلقائياً.
2. **الاستكشاف والزحف (Spider وAJAX Spider):** بعد جمع الروابط الأولية، ينفّذ النظام زحفاً تقليدياً و**AJAX Spider** لاكتشاف المسارات الديناميكية المبنية بـ JavaScript (`zap_ajax_spider`).
3. **الفحص السلبي (Passive Scan):** يحلّل الطلبات والاستجابات أثناء التصفح دون إرسال حمولات هجومية، ويرصد أخطاء الإعدادات والترويسات مثل:
   - غياب أو ضعف سياسة `CSP` (`zap-10038`، `zap-10055`) وترويسة منع الاختطاف (`zap-10020`).
   - أخطاء إعداد `CORS` / Cross-Domain (`zap-10098`).
   - مكتبات JavaScript ذات ثغرات معروفة (`zap-10003`) ومعرّف الجلسة داخل الرابط (`zap-3`).
4. **الفحص النشط (`zap_ascan`):** يرسل اختبارات نشطة على الروابط والمعاملات المكتشفة لرصد ثغرات عالية الخطورة مثل **SQL Injection** (`zap-40018` / `CWE-89`).
5. **حفظ النتائج وتحذيرات التغطية:** حتى عند تعثّر إحدى المراحل أو انتهاء مهلتها (مثل `zap_openapi/openapi_import_failed` أو `zap_ajax_spider/timeout` أو `zap_ascan/timeout`)، تُحفظ التنبيهات الجزئية داخل `summary.json` مع تحذير تغطية واضح في الواجهة.

### المتطلبات والإعداد

- **الموارد الموصى بها:** **12–16 GB RAM** عند تفعيل حاوية `zap` (الحدود في `docker-compose.yml`: `4g` / `4.0` CPUs / `shm_size: 1g` / JVM `-Xmx1536m`).
- **متغيرات `.env` المطلوبة لتشغيل `zap`:**
  - `ZAP_API_URL=http://zap:8080`
  - `ZAP_API_KEY`: قيمة عشوائية قوية (إلزامية لبدء حاوية `zap`).

### أوامر تشغيل وإدارة حاوية ZAP

| المهمة | الأمر |
| :--- | :--- |
| تشغيل حاوية ZAP بوضع `dast_deep` | `docker compose --profile zap up -d zap` |
| التحقق من حالة الحاويات مع ZAP | `docker compose --profile zap ps` |
| متابعة سجلات ZAP لحظياً | `docker compose --profile zap logs -f --tail 50 zap` |
| إيقاف النظام وحاوية ZAP مع حفظ البيانات | `docker compose --profile zap down` |

### حدود الفحص الافتراضية في حاوية `zap`

تعمل حاوية `zap` بوضع daemon (`-host 0.0.0.0 -port 8080`) بالقيود الافتراضية المحددة في `docker-compose.yml`:
- `connection.timeoutInSecs=20`
- **Spider:** `maxDuration=2` دقيقة، `maxDepth=5`، `thread=4`
- **AJAX Spider:** `maxDuration=3` دقائق، `numberOfBrowsers=1`
- **Active Scan:** `maxScanDurationInMins=10` دقائق، `maxRuleDurationInMins=2` دقيقة لكل قاعدة، `threadPerHost=2`

> **ملاحظة نطاق الفحص:** عند تشغيل `dast_deep` على رابط تطبيق حي فقط دون ربط مستودع كود محلي، يعمل كفحص ديناميكي فقط (`DAST-only`) ولا يُشغّل مراحل `SAST` أو `SCA` أو فحص الأسرار.
