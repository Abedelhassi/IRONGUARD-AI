# IronGuard-AI

منصة أمنية متكاملة (MVP) مبنية على **Docker Compose** لاكتشاف الثغرات البرمجية وتحليلها باللغة العربية عبر الذكاء الاصطناعي، وتوليد **باتشات إصلاح (Patches)** داخل بيئة معزولة (Sandbox)، وفتح **Pull Requests** و**Issues** مجمّعة على GitHub.

---

## 1. المعمارية (4 حاويات أساسية + حاوية ZAP اختيارية)

| الخدمة | الصورة / التقنية | المنفذ المحلي | الدور |
| :--- | :--- | :--- | :--- |
| **`db`** | PostgreSQL `16-alpine` | داخلي (`5432`) | تخزين المشاريع والفحوصات والثغرات والدروس ومهام الإصلاح |
| **`api`** | FastAPI + Python `3.11` | `http://127.0.0.1:8000` | واجهة REST API، التحليل الذكي، الاستيراد، وفتح PRs/Issues على GitHub |
| **`worker`** | Python `3.11` + Node `22` + Go tools | بدون منفذ | الفحص الثابت (SAST)، الفحص الديناميكي (DAST)، وتوليد الباتشات المعزولة |
| **`web`** | Next.js + Node `22` | `http://127.0.0.1:3000` | واجهة الويب لإدارة المشاريع والفحوصات والتقارير والباتشات |
| **`zap`** *(اختياري — `profile: zap`)* | `ghcr.io/zaproxy/zaproxy:stable` | داخلي (`8080`) | فحص ديناميكي عميق (`dast_deep`) عبر OWASP ZAP يتصل به `worker` عبر `http://zap:8080` |

أحجام Docker الدائمة (Volumes):
* `pgdata`: بيانات قاعدة البيانات.
* `scan_artifacts`: تقارير الفحص وملفات الباتش (متاحة للـ `api` للقراءة فقط).
* `nuclei_templates`: قوالب فحص **Nuclei**.

---

## 2. المتطلبات الأساسية

يكفي تثبيت برنامجين فقط على جهازك (جميع أدوات الفحص وصورة ZAP تُدار تلقائياً عبر Docker):
1. **Git** لتحميل المستودع.
2. **Docker Desktop** (أو **Docker Engine + Docker Compose v2** على Linux).

الموارد الموصى بها:
* **التشغيل الأساسي (4 خدمات):** **8 GB RAM** على الأقل (حد `worker`: `3g` / `2.0` CPUs).
* **مع تفعيل `zap` (`dast_deep`):** **12–16 GB RAM** (حد `zap`: `4g` / `4.0` CPUs / `shm_size: 1g` / JVM `-Xmx1536m`).

### تثبيت Docker حسب النظام

#### Windows (10/11)
1. فعّل **WSL 2** من PowerShell (كمسؤول) ثم أعد تشغيل الجهاز:
   ```powershell
   wsl --install
   ```
2. حمّل وثبّت **Docker Desktop for Windows** من `https://www.docker.com/products/docker-desktop/` مع تفعيل خيار **Use WSL 2 instead of Hyper-V**.
3. شغّل Docker Desktop وتحقق:
   ```powershell
   docker --version
   docker compose version
   ```

#### macOS
حمّل وثبّت **Docker Desktop for Mac** (Apple Silicon أو Intel)، افتحه ثم تحقق:
```bash
docker --version && docker compose version
```

#### Linux (Ubuntu / Debian)
```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
newgrp docker
docker --version && docker compose version
```

---

## 3. الأدوات الأمنية المثبّتة داخل Docker

عند تشغيل `docker compose up -d --build` تُبنى صورة `worker` وتُثبَّت الأدوات التالية تلقائياً:

| الأداة | النوع / الدور | الحاوية / الموقع |
| :--- | :--- | :--- |
| **Katana** | مستكشف روابط (Crawler) يقرأ ملفات JS ويستخرج المسارات | `worker` (`/usr/local/bin/katana`) |
| **Nuclei** | فاحص ثغرات ديناميكي (DAST) وإعدادات وترويسات الويب | `worker` (`/usr/local/bin/nuclei`) |
| **Semgrep** | فحص ثابت متعدد اللغات (SAST) واكتشاف الأسرار | `worker` (بيئة Python الأساسية) |
| **Bandit** | فحص أمني ثابت لملفات Python | `worker` (`/opt/pytools`) |
| **pip-audit** | فحص ثغرات مكتبات Python | `worker` (`/opt/pytools`) |
| **Node.js `22` / `npm`** | تشغيل `npm audit` والتحقق الصياغي (`node --check`) | `worker` (`/usr/local/bin/node`) |
| **OWASP ZAP** *(اختياري)* | زحف تقليدي وAJAX Spider وفحص نشط (`dast_deep`) | حاوية مستقلة `zap` (`ghcr.io/zaproxy/zaproxy:stable`) |

> **ملاحظة حول قواعد Semgrep المحلية (`semgrep_rules/`):** لا تُرفع حزم قواعد Semgrep إلى Git. الوضع الافتراضي `SEMGREP_MODE=auto` يعمل مباشرةً عبر الإنترنت دون ملفات محلية. وللفحص دون إنترنت (`SEMGREP_MODE=local`) يمكن حفظ حزمة القواعد محلياً في `semgrep_rules/full/default.yml`.

---

## 4. قاعدة البيانات (PostgreSQL) والترحيلات

* تستخدم الخدمة صورة **`postgres:16-alpine`**.
* عند أول تشغيل بحجم `pgdata` فارغ، يُنفَّذ **`db/init.sql`** تلقائياً لإنشاء الجداول الأساسية وزراعة الدروس الأمنية العربية.
* الترحيلات داخل **`db/migrations/`** (مثل `001_remediations.sql` و`003_github_pr.sql`) تُطبَّق بأمان:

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

---

## 5. إعداد متغيرات البيئة (`.env`)

1. انسخ ملف القالب:
   * **Windows PowerShell:** `Copy-Item .env.example .env`
   * **Linux / macOS:** `cp .env.example .env`
2. ولّد كلمات مرور ومفاتيح عشوائية قوية (لا ترفع `.env` أبداً إلى Git):
   * **Windows PowerShell:** `[Guid]::NewGuid().ToString("N")`
   * **Linux / macOS:** `openssl rand -hex 32`
3. أهم المتغيرات داخل `.env`:
   * **`POSTGRES_PASSWORD`** و**`DATABASE_URL`**: ضع نفس كلمة المرور القوية في كليهما.
   * **`AI_INTERNAL_TOKEN`**: رمز عشوائي مكوّن من 64 حرفاً للتواصل الداخلي.
   * **`AI_PROVIDER`**: اختر **`openrouter`** (`OPENROUTER_API_KEY`, `OPENROUTER_MODEL`) أو **`gemini`** (`GEMINI_API_KEY`, `GEMINI_MODEL`).
   * **`SEMGREP_MODE`**: `auto` (افتراضي)، أو `local`، أو `registry`.
   * **`ALLOW_PRIVATE_TARGETS`**: أبقِها `false` في الإنتاج (حماية SSRF)، وفعّلها (`true`) فقط لاختبار أهداف محلية تملكها.
   * **`LOCAL_REPOS_DIR`**: اتركه `./empty_repos` عند الاعتماد على رفع `.zip` أو الاستيراد من GitHub، أو حدّد مسار مشروع محلي ليُربط داخل `worker` للقراءة فقط (`/repos:ro`). كما يستخدم `worker` المسار الداخلي `UPLOADED_REPOS_DIR=/data/uploaded_repos`.
   * **لتفعيل OWASP ZAP (`dast_deep`):** اضبط **`ZAP_API_KEY`** بقيمة عشوائية قوية (إلزامي لبدء حاوية `zap`) واترك **`ZAP_API_URL=http://zap:8080`**.

---

## 6. التشغيل السريع (Quick Start)

```bash
# 1. استنساخ المستودع
git clone https://github.com/Abedelhassi/IRONGUARD-AI.git
cd IRONGUARD-AI

# 2. إنشاء ملف .env وضبط المتغيرات (راجع القسم 5)
cp .env.example .env

# 3. التشغيل الأساسي (4 خدمات: db, api, worker, web)
docker compose up -d --build

# 4. (اختياري) تشغيل حاوية OWASP ZAP للفحص العميق (dast_deep)
docker compose --profile zap up -d zap

# 5. متابعة حالة الحاويات
docker compose --profile zap ps
```

### التحقق من عمل النظام
* **واجهة الويب:** `http://localhost:3000`
* **حالة الـ API وقاعدة البيانات:** `http://localhost:8000/health`
* **توثيق Swagger:** `http://localhost:8000/docs`
* **التحقق من أدوات `worker`:**
  ```bash
  docker compose exec -T worker sh -lc "semgrep --version && nuclei -version && katana -version && node --version && bandit --version && pip-audit --version"
  ```

---

## 7. حدود الفحص الافتراضية في حاوية `zap`

تعمل حاوية `zap` بوضع daemon (`-host 0.0.0.0 -port 8080`) بالقيود الافتراضية التالية المحددة في `docker-compose.yml`:
* `connection.timeoutInSecs=20`
* Spider: `maxDuration=2` دقيقة، `maxDepth=5`، `thread=4`
* AJAX Spider: `maxDuration=3` دقائق، `numberOfBrowsers=1`
* Active Scan: `maxScanDurationInMins=10` دقائق، `maxRuleDurationInMins=2` دقيقة لكل قاعدة، `threadPerHost=2`

---

## 8. أوامر الصيانة

| المهمة | الأمر |
| :--- | :--- |
| مشاهدة السجلات لحظياً | `docker compose logs -f --tail 50 api worker web` |
| سجلات OWASP ZAP | `docker compose --profile zap logs -f --tail 50 zap` |
| إعادة بناء خدمة واحدة | `docker compose up -d --build --no-deps api` |
| إيقاف النظام مع حفظ البيانات | `docker compose --profile zap down` |
| تحديث قوالب Nuclei | `docker compose exec worker nuclei -update-templates` |

---

## 9. تنبيهات الأمان

* **لا ترفع أبداً** ملف **`.env`** أو أي ملف داخل **`secrets/`** (خاصةً مفاتيح **`.pem`**) إلى GitHub.
* لا تفحص سوى الأنظمة والمستودعات التي **تملكها أو تملك تصريحاً صريحاً باختبارها**.
* أبقِ **`ALLOW_PRIVATE_TARGETS=false`** في الإنتاج، ولا تكشف المنفذين `8000` أو `3000` للإنترنت مباشرةً دون Reverse Proxy مع TLS ومصادقة.
