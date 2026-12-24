from __future__ import annotations

import re
from typing import Any

_LINE_REF_RE = re.compile(r":s(\d+)\b")
_BARE_LINE_REF_RE = re.compile(r"(\.[A-Za-z0-9]{1,10}):s(?=$|\s|[,.;:)\]}\"'" "\u060c\u061b])")
_FOREIGN_SCRIPT_RE = re.compile(
    r"[\u0400-\u04FF\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF]+"
)
_BACKTICK_RE = re.compile(r"`[^`]*`")
_URL_RE = re.compile(r"(?:https?|wss?)://\S+", re.IGNORECASE)
_CLI_RE = re.compile(
    r'''\b(?:npm|npx|pip|pip-audit|bandit|semgrep|nuclei|nginx|git|docker|python)\s+'''
    r'''(?:(?:audit|install|update|ci|run|rm|checkout|branch|compose|exec|up|logs|test|reload|-t|-r|-f)\b)'''
    r'''(?:\s+[-A-Za-z0-9@._/:=*'"]+)*''',
    re.IGNORECASE,
)
_HEADER_RE = re.compile(
    r'''\b(?:Cross-Origin-(?:Embedder|Opener|Resource)-Policy(?:-Report-Only)?|'''
    r'''Content-Security-Policy(?:-Report-Only)?|'''
    r'''Strict-Transport-Security|'''
    r'''Permissions-Policy|'''
    r'''Referrer-Policy|'''
    r'''X-[A-Za-z0-9-]+|'''
    r'''Report-Only)\b|proxy_set_header\s+[A-Za-z0-9-]+\s+"[^"]*"'''
)
_PATH_RE = re.compile(r"(?:[A-Za-z0-9_.-]+[/\\])+[A-Za-z0-9_.:-]+")
_FILE_EXT_RE = re.compile(
    r"\b[A-Za-z0-9_.-]+\.(?:ts|tsx|js|jsx|cjs|mjs|py|sql|conf|json|ya?ml|toml|env|lock|txt|md|sh|ps1|exe|apk|ipa|html|css|config)(?::\d+)?\b",
    re.IGNORECASE,
)
_PKG_VER_RE = re.compile(r"\b@?[A-Za-z0-9_.-]+@[0-9^~*<>A-Za-z.-]+\b")
_RULE_ID_RE = re.compile(
    r"\b(?:CWE-\d+|CVE-\d{4}-\d+|GHSA-[A-Za-z0-9-]+|PYSEC-[A-Za-z0-9-]+|B\d{3}|npm:[A-Za-z0-9@._/-]+)\b",
    re.IGNORECASE,
)
_NGINX_VAR_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")
_DOTTED_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_.]*\b")
_FUNC_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\([^)]*\)")
_CAMEL_RE = re.compile(r"\b[a-z][A-Za-z0-9]*[A-Z][A-Za-z0-9]*\b")
_COMPOUND_RE = re.compile(r"\b[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)+\b")
_LOWER_WORD_RE = re.compile(r"\b[a-z]{3,}\b")

_ALLOW_LOWER_TECH = {
    "nginx", "next", "nextjs", "fastapi", "whisper", "electron", "tauri", "flutter",
    "docker", "dockerfile", "terraform", "python", "typescript", "javascript",
    "node", "nodejs", "react", "bcrypt", "postcss", "nodemailer", "xlsx", "zod",
    "semgrep", "bandit", "nuclei", "trivy", "gitleaks", "katana", "npm", "npx",
    "pip", "git", "sql", "sqli", "xss", "ssrf", "csrf", "idor", "cors", "csp",
    "hsts", "coep", "coop", "corp", "waf", "cdn", "tls", "ssl", "http", "https",
    "dns", "ssh", "tcp", "udp", "json", "html", "css", "xml", "yaml", "yml",
    "toml", "csv", "pdf", "api", "cli", "web", "url", "uri", "jwt", "oauth",
    "ldap", "regex", "regexp", "redos", "pass", "try", "except", "localhost",
    "self", "none", "fullstack", "mobile", "desktop", "infra", "android", "ios",
    "windows", "linux", "macos", "keychain", "keystore", "ats", "env", "gitignore",
    "null", "true", "false", "sca", "sast", "dast", "semver", "dev", "omit",
    "ws", "wss", "h2c", "map", "default", "location",
}

_AR_PROSE_KEYS = {
    "executive_summary_ar",
    "coverage_notice_ar",
    "overall_protection_strategy_ar",
    "title_ar",
    "risk_summary_ar",
    "likely_false_positive_reason_ar",
    "manual_fix_steps_ar",
    "caution_note_ar",
    "layer_name_ar",
    "immediate_shield_ar",
    "code_fix_strategy_ar",
    "verification_check_ar",
}

_NULLABLE_KEYS = {
    "coverage_notice_ar",
    "likely_false_positive_reason_ar",
    "caution_note_ar",
    "lesson_slug",
    "config_or_rule_snippet",
}

_NULL_STRINGS = {"null", "none", "n/a", "nil", "undefined"}

_SKIP_SANITIZE_KEYS = {
    "fingerprint",
    "lesson_slug",
    "target_type",
    "confidence",
    "language",
    "provider",
    "model",
    "rule_id",
    "source_tool",
    "priority_order",
    "available_languages",
    "missing_languages",
    "location",
}


def clean_line_refs(text: str) -> str:
    return _BARE_LINE_REF_RE.sub(r'\1', _LINE_REF_RE.sub(r":\1", text))


def strip_foreign_scripts(text: str) -> str:
    cleaned = _FOREIGN_SCRIPT_RE.sub("", text)
    return "\n".join(re.sub(r"[ \t]{2,}", " ", ln).strip() for ln in cleaned.splitlines())


_RAW_FLAG_PAREN_RE = re.compile(
    r"\s*\(\s*`?(?:uses_external_cdn|uses_websockets|uses_microphone|source_code_scanned|omitted_findings|informational|major_bump|fix_available)\s*=\s*(?:true|false|null|none|\d+)`?\s*\)",
    re.IGNORECASE,
)
_SPACE_BEFORE_PUNCT_RE = re.compile(r"[ \t]+([.,;:!?\u060c\u061b\u061f])")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")

_SOURCE_ONLY_BOOL_CONTEXT_KEYS = (
    "uses_external_cdn",
    "uses_websockets",
    "uses_microphone",
)

_DAST_ONLY_COVERAGE_NOTICE_AR = (
    "اكتمل الفحص الديناميكي (DAST) المطلوب بنجاح ولا توجد فجوات في تغطية هذا الفحص. "
    "لعدم ربط مستودع كود مصدري، لم تُشغَّل مراحل فحص الكود الثابت (SAST) وفحص التبعيات (SCA) "
    "وفحص الأسرار؛ اربط مستودع الكود وأعد الفحص لتغطية هذه المراحل."
)

_DAST_ONLY_COVERAGE_NOTICE_EN = (
    "The requested dynamic (DAST) scan completed with no coverage gaps in its scope. "
    "Because no source repository was linked, static analysis (SAST), dependency scanning (SCA), "
    "and secret scanning were not run; link a repository and re-scan to include those stages."
)


def strip_raw_flag_leaks(text: str) -> str:
    cleaned = _RAW_FLAG_PAREN_RE.sub("", text)
    if cleaned != text:
        cleaned = _SPACE_BEFORE_PUNCT_RE.sub(r"\1", cleaned)
        cleaned = _MULTI_SPACE_RE.sub(" ", cleaned)
    return cleaned.strip() if text == text.strip() else cleaned


def is_dast_only_no_source(
    coverage_warnings: list[Any] | None = None,
    app_context: dict[str, Any] | None = None,
) -> bool:
    for w in (coverage_warnings or []):
        if isinstance(w, dict) and str(w.get("type") or "").strip().lower() == "dast_only_no_source":
            return True
    if isinstance(app_context, dict):
        fc = app_context.get("file_count_scanned")
        if fc is not None and fc == 0:
            return True
    return False


def _is_dast_only_completed(
    scan_status: str | None,
    coverage_warnings: list[Any] | None,
) -> bool:
    if str(scan_status or "").strip().lower() != "completed":
        return False
    warnings = [w for w in (coverage_warnings or []) if isinstance(w, dict)]
    if not warnings:
        return False
    has_dast_only = any(
        str(w.get("type") or "").strip().lower() == "dast_only_no_source"
        for w in warnings
    )
    if not has_dast_only:
        return False
    return all(
        w.get("informational") is True
        or str(w.get("type") or "").strip().lower() == "dast_only_no_source"
        for w in warnings
    )


def resolve_uses_websockets(
    app_context: dict[str, Any] | None,
    coverage_warnings: list[Any] | None = None,
) -> bool | None:
    ctx = app_context if isinstance(app_context, dict) else {}
    val = ctx.get("uses_websockets")
    if val is True:
        return True
    if is_dast_only_no_source(coverage_warnings, ctx):
        return None
    if val is False:
        return False
    return None


def sanitize_context_for_ai(
    raw_ctx: dict[str, Any] | None,
    safe_keys: set[str],
    coverage_warnings: list[Any] | None = None,
) -> dict[str, Any]:
    ctx = raw_ctx if isinstance(raw_ctx, dict) else {}
    out = {k: ctx[k] for k in safe_keys if k in ctx}
    if is_dast_only_no_source(coverage_warnings, ctx):
        for bk in _SOURCE_ONLY_BOOL_CONTEXT_KEYS:
            if out.get(bk) is not True:
                out.pop(bk, None)
        out["source_code_scanned"] = False
    return out


def clean_text_value(text: str, *, strip_foreign: bool = True) -> str:
    out = clean_line_refs(text)
    out = strip_raw_flag_leaks(out)
    if strip_foreign:
        out = strip_foreign_scripts(out)
    return out


def find_stray_english_words(data: Any) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _scan_str(raw: str) -> None:
        if not raw or not re.search(r"[\u0600-\u06FF]", raw):
            return
        s = raw
        for pat in (
            _BACKTICK_RE,
            _URL_RE,
            _CLI_RE,
            _HEADER_RE,
            _PATH_RE,
            _FILE_EXT_RE,
            _PKG_VER_RE,
            _RULE_ID_RE,
            _NGINX_VAR_RE,
            _DOTTED_RE,
            _FUNC_RE,
            _CAMEL_RE,
            _COMPOUND_RE,
        ):
            s = pat.sub(" ", s)
        for w in _LOWER_WORD_RE.findall(s):
            if w in _ALLOW_LOWER_TECH or w in seen:
                continue
            seen.add(w)
            found.append(w)

    def _walk(node: Any, key: str | None = None) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in (
                    "fingerprint",
                    "lesson_slug",
                    "config_or_rule_snippet",
                    "analysis_meta",
                    "bilingual",
                    "available_languages",
                    "missing_languages",
                    "rule_id",
                    "source_tool",
                    "location",
                    "priority_order",
                ):
                    continue
                _walk(v, k)
        elif isinstance(node, list):
            for it in node:
                _walk(it, key)
        elif isinstance(node, str) and (key in _AR_PROSE_KEYS or key is None):
            _scan_str(node)

    _walk(data)
    return found[:25]


def fix_nginx_h2c_snippet(
    snippet: str | None,
    context_blob: str,
    *,
    uses_websockets: bool | None = None,
) -> str | None:
    if uses_websockets is not False:
        return snippet
    blob = (context_blob or "").lower()
    is_h2c = "h2c" in blob or (
        "nginx" in blob
        and any(k in blob for k in ("smuggl", "http_upgrade", "proxy_set_header upgrade"))
    )
    if not is_h2c:
        return snippet
    s = (snippet or "").strip()
    has_up = bool(re.search(r'proxy_set_header\s+Upgrade\s+""\s*;', s, re.IGNORECASE))
    has_conn = bool(re.search(r'proxy_set_header\s+Connection\s+""\s*;', s, re.IGNORECASE))
    if has_up and has_conn:
        return s
    return (
        "map $http_upgrade $connection_upgrade {\n"
        "    default '';\n"
        "    '' '';\n"
        "}\n\n"
        "location / {\n"
        '    proxy_set_header Upgrade "";\n'
        '    proxy_set_header Connection "";\n'
        "}"
    )


def build_strict_rules_appendix(language: str) -> str:
    if language == "ar":
        return (
            "\n\nقواعد جودة إلزامية إضافية:\n"
            "A) لا تكتب أبداً صيغة :s متبوعة برقم السطر (مثل :s43 أو :s651 أو :s845)؛ اكتب رقم السطر هكذا دائماً: :43 أو :651 أو :845.\n"
            "B) اكتب كل الشرح بلغة عربية فصيحة وسليمة فقط. يُمنع دمج كلمات إنجليزية عادية داخل الجمل العربية "
            "(مثل introduce أو wrapping أو committing أو unit أو vulnerable أو hardcoded أو rotate أو remove). "
            "أبقِ فقط أسماء الملفات والمسارات والحزم والإصدارات وقواعد الفحص وCWE والترويسات والأوامر البرمجية بالحروف اللاتينية.\n"
            "C) في ثغرات التبعيات (npm_audit / pip_audit / trivy)، التزم بحقلَي metadata.is_direct وmetadata.fixed:\n"
            "- إذا كان metadata.is_direct=false (تبعية غير مباشرة)، لا تطلب أبداً تثبيتها أو تعديلها مباشرةً في package.json؛ "
            "اطلب ترقية الحزمة الأم المذكورة في metadata.fixed (بصيغة <parent>@<fixed_version>) على فرع Git منفصل.\n"
            "- اذكر رقم الإصدار الآمن الموجود في metadata.fixed صراحةً عند توفره (بصيغة <package>@<fixed_version>).\n"
            "- إذا كان metadata.fix_available=false، وضّح عدم وجود إصلاح مباشر وحذّر من --force وأوصِ بالعزل وتقييد أحجام وأنواع الملفات.\n"
            "D) افصل بوضوح بين immediate_shield_ar (إجراء عزل/تخفيف مؤقت فوري مثل تقييد المسارات أو أحجام الرفع أو قاعدة WAF أو تقييد IP) "
            "وبين code_fix_strategy_ar (الإصلاح الجذري مثل ترقية الحزمة أو تعديل الكود). لا تكرّر الترقية داخل الحماية الفورية.\n"
            "E) حصراً في تنبيهات الأسرار أو bcrypt داخل ملفات seed SQL (وليس في ثغرات حقن SQL / CWE-89 / zap-40018): يجب أن تبدأ الحماية الفورية والخطوة الأولى بالتحقق محلياً إن كانت القيمة تجريبية أم سرّاً حقيقياً "
            "قبل التوجيه بحذفها من سجل Git أو تدوير الحسابات.\n"
            "F) في تنبيهات تهريب Nginx H2C (وعند تأكيد uses_websockets=false من فحص الكود): ضمّن داخل config_or_rule_snippet كتلة map وكذلك داخل location:\n"
            'proxy_set_header Upgrade "";\nproxy_set_header Connection "";\n'
            "واذكر التحقق عبر nginx -t ثم إعادة التحميل.\n"
            "G) لا تصف النتائج بـ «حرجة» أو critical إذا كانت قيمة severity_counts.critical تساوي 0 أو غير موجودة.\n"
            "H) دقة قواعد DAST والترويسات:\n"
            "- لحقن SQL (CWE-89 / zap-40018): الإصلاح الجذري هو الاستعلامات المُعامَلة (Parameterized Queries / ORM) والتحقق من المدخلات؛ لا تذكر ترقيع كلمات المرور أو إزالة بيانات من Git.\n"
            "- في CORS: يُمنع وضع 'self' داخل Access-Control-Allow-Origin (تتطلب نطاقاً صريحاً مثل https://app.example.com).\n"
            "- لا تربط CSP بحقن SQL، ولا CORP بـ SSRF، ولا Referrer-Policy بـ CSRF. لا تكتب 'متصفح الويب الخاص بك' كموضع إعداد الترويسات.\n"
            "- استخدم Cross-Origin-Embedder-Policy-Report-Only أولاً عند عدم التأكد من غياب CDN خارجي."
        )
    return (
        "\n\nAdditional Mandatory Quality Rules:\n"
        "A) NEVER write :s<line> (e.g., :s43, :s651, :s845). Always write :<line> (e.g., :43, :651, :845).\n"
        "B) For dependency findings (npm_audit / pip_audit / trivy), strictly follow metadata.is_direct and metadata.fixed:\n"
        "- If metadata.is_direct is false (transitive dependency), NEVER instruct pinning or editing it directly in package.json; "
        "instruct upgrading the parent package given in metadata.fixed (<parent>@<fixed_version>) on a separate Git branch.\n"
        "- Cite the exact target version in metadata.fixed whenever available (<package>@<fixed_version>).\n"
        "- If metadata.fix_available is false, clearly state no direct upstream fix exists, warn against --force, and recommend isolation plus upload size/type restrictions.\n"
        "C) Strictly separate immediate_shield_ar (temporary containment: WAF rule, route/upload restrictions, localhost binding, disabling unused endpoint) "
        "from code_fix_strategy_ar (root fix: package upgrade or code change). Do NOT repeat package upgrades in the immediate shield.\n"
        "D) ONLY for secret/bcrypt findings inside SQL seed files (NEVER for SQL Injection / CWE-89 / zap-40018): immediate_shield_ar and step 1 MUST instruct verifying locally whether the value is a dummy test seed or a real credential "
        "BEFORE instructing removal from Git history or credential rotation.\n"
        "E) For Nginx H2C smuggling findings (when uses_websockets is confirmed false from source scanning), include inside config_or_rule_snippet BOTH the map block AND inside location:\n"
        'proxy_set_header Upgrade "";\nproxy_set_header Connection "";\n'
        "and mention verifying with nginx -t before reloading.\n"
        "F) NEVER label findings as 'critical' when severity_counts.critical is 0 or absent.\n"
        "G) DAST & Header Accuracy:\n"
        "- For SQL Injection (CWE-89 / zap-40018): root fix is parameterized queries / ORM and input validation; NEVER suggest removing data from Git or patching passwords.\n"
        "- For CORS: NEVER use 'self' in Access-Control-Allow-Origin (use an explicit trusted origin like https://app.example.com).\n"
        "- Do NOT claim CSP blocks SQL Injection, CORP blocks SSRF, or Referrer-Policy blocks CSRF. Never tell the user to configure headers in their web browser.\n"
        "- Recommend Cross-Origin-Embedder-Policy-Report-Only first unless external CDN usage is confirmed false.\n"
        "H) Write ALL string values strictly in ENGLISH (even when JSON keys end with '_ar')."
    )


_INVALID_CORS_SELF_RE = re.compile(
    r"(Access-Control-Allow-Origin\s*:\s*)['\"]?self['\"]?\s*;?",
    re.IGNORECASE,
)
_COEP_HEADER_RE = re.compile(
    r"\bCross-Origin-Embedder-Policy\s*:\s*['\"]?require-corp['\"]?\s*;?",
    re.IGNORECASE,
)
_COEP_NGINX_RE = re.compile(
    r"\b(add_header\s+)Cross-Origin-Embedder-Policy(\s+['\"]?require-corp['\"]?)",
    re.IGNORECASE,
)
_AR_GLITCH_REPLACEMENTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"troيسات"), "ترويسات"),
    (re.compile(r"تم\s+(?:ت|t)riage\b", re.IGNORECASE), "تم تصنيف"),
    (re.compile(r"(?<=[\u0600-\u06FF\s])(?:ت|t)riage(?=[\s.,،؛:]|$)", re.IGNORECASE), "تصنيف"),
    (re.compile(r"كتبة\s+JavaScript"), "مكتبة JavaScript"),
    (re.compile(r"والتوسطة"), "والمتوسطة"),
    (re.compile(r"(?<![\u0600-\u06FF])تغيرة(?=\s|$|[.,،؛:])"), "ثغرة"),
    (re.compile(r"درجات حرارة مختلفة"), "مستويات خطورة مختلفة"),
    (re.compile(r"العالية السرامة"), "العالية الخطورة"),
    (re.compile(r"بيانات غير مأهولة"), "بيانات حساسة أو غير محمية"),
    (re.compile(r"عنوان\s+IP\s+خارجية\s+مخفية", re.IGNORECASE), "عنوان IP داخلي (خاص)"),
    (re.compile(r"أو متصفح الويب الخاص بك"), "أو الوسيط العكسي (Reverse Proxy)"),
    (re.compile(r"بدون خلفية"), "دون توجيه احتياطي (Fallback)"),
    (re.compile(r"\(\s*3\s+أذونات\s*\)"), "(3 تكرارات)"),
    (re.compile(r"Content-Security-Policy.{0,60}?(?:و\s*SQL\s+Injection|وحقن\s+SQL)", re.IGNORECASE), "Content-Security-Policy للحد من هجمات حقن السكربتات (XSS)"),
    (re.compile(r"(cross-origin-resource-policy.{0,50}?)SSRF", re.IGNORECASE), r"\1قراءة الموارد عبر النطاقات"),
    (re.compile(r"(Referrer-Policy.{0,50}?)CSRF", re.IGNORECASE), r"\1تسريب رابط الإحالة (Referrer)"),
    (re.compile(r"(cross-origin-opener-policy.{0,50}?)XSS\s+وCORS", re.IGNORECASE), r"\1عزل النوافذ العابرة للنطاقات (Tabnabbing)"),
    (re.compile(r"(X-Permitted-Cross-Domain-Policies.{0,50}?)XSS", re.IGNORECASE), r"\1الوصول العابر للنطاقات عبر ملفات مثل PDF/Flash"),
]


def has_arabic_script(text: str) -> bool:
    return bool(re.search(r"[\u0600-\u06FF]", text or ""))


def _fix_invalid_headers_and_phrases(text: str, *, language: str = "ar", snippet_only: bool = False) -> str:
    out = _INVALID_CORS_SELF_RE.sub(r"\1https://trusted.example.com", text)
    out = _COEP_HEADER_RE.sub("Cross-Origin-Embedder-Policy-Report-Only: require-corp", out)
    out = _COEP_NGINX_RE.sub(r"\1Cross-Origin-Embedder-Policy-Report-Only\2", out)
    if snippet_only or language != "ar":
        return out
    for pat, repl in _AR_GLITCH_REPLACEMENTS:
        out = pat.sub(repl, out)
    return out


def _fix_dast_card_hallucinations(card: dict[str, Any], *, language: str = "ar") -> None:
    pl = card.get("protection_layer") if isinstance(card.get("protection_layer"), dict) else None
    if pl is None and "manual_fix_steps_ar" not in card:
        return
    ctx = " ".join(
        str(card.get(k) or "") for k in ("rule_id", "title_ar", "risk_summary_ar", "location")
    ).lower()
    is_secret_seed = any(k in ctx for k in ("bcrypt", "seed.sql", "detected-bcrypt"))
    is_sqli = (
        not is_secret_seed
        and any(k in ctx for k in ("zap-40018", "cwe-89", "sql injection", "الحقنة sql", "حقن sql", "الاختراقات sql"))
    )
    if is_sqli:
        steps_txt = " ".join(str(x) for x in (card.get("manual_fix_steps_ar") or []))
        shield_txt = str((pl or {}).get("immediate_shield_ar") or "")
        combined = f"{steps_txt} {shield_txt} {card.get('risk_summary_ar') or ''}".lower()
        bad_sqli = any(
            k in combined
            for k in ("من git", "بيانات حقيقية", "ترقيع كلمات المرور", "تشفير البيانات", "remove from git", "dummy test seed", "patch password")
        )
        if bad_sqli:
            if language == "ar":
                card["title_ar"] = "ثغرة حقن SQL (SQL Injection)"
                card["risk_summary_ar"] = (
                    "تسمح هذه النقطة بإدخال مدخلات غير معالجة داخل استعلام قاعدة البيانات، "
                    "ما قد يؤدي إلى قراءة أو تعديل بيانات غير مصرح بها."
                )
                card["manual_fix_steps_ar"] = [
                    "استبدل الاستعلامات المبنية بدمج النصوص باستعلامات مُعامَلة (Parameterized Queries / Prepared Statements) أو عبر ORM آمن.",
                    "تحقّق من نوع وطول ونطاق جميع المدخلات على الخادم قبل تمريرها للاستعلام.",
                    "فعّل حساب قاعدة بيانات بأقل الصلاحيات الممكنة وأعد اختبار النقطة المتأثرة."
                ]
                if pl is not None:
                    pl["layer_name_ar"] = "حماية الاستعلامات والتحقق من المدخلات"
                    pl["immediate_shield_ar"] = "تفعيل قاعدة WAF أو تصفية صارمة للمدخلات مؤقتاً للحد من محاولات الحقن."
                    pl["code_fix_strategy_ar"] = "تحويل جميع الاستعلامات إلى استعلامات مُعامَلة (Parameterized Queries) مع التحقق الصارم من المدخلات."
                    pl["verification_check_ar"] = "أعد إرسال حمولة الاختبار عبر أداة الفحص وتأكّد من رفضها وعدم تغيّر الاستجابة."
            else:
                card["title_ar"] = "SQL Injection"
                card["risk_summary_ar"] = (
                    "Untrusted input reaches a database query without proper parameterization, "
                    "risking unauthorized data access or modification."
                )
                card["manual_fix_steps_ar"] = [
                    "Replace string-concatenated SQL queries with parameterized queries / prepared statements or safe ORM bindings.",
                    "Validate input type, length, and allowed characters server-side.",
                    "Run the database account with least privilege and re-test the affected endpoint."
                ]
                if pl is not None:
                    pl["layer_name_ar"] = "Parameterized Queries & Input Validation"
                    pl["immediate_shield_ar"] = "Apply a temporary WAF rule or strict request validation to block SQLi payloads."
                    pl["code_fix_strategy_ar"] = "Refactor affected database calls to parameterized queries with server-side input validation."
                    pl["verification_check_ar"] = "Re-run the active scan check against the endpoint and confirm injection payloads are rejected."

    if pl is not None and any(k in ctx for k in ("swagger", "openapi", "api-docs")):
        if str(pl.get("layer_name_ar") or "").strip() in {"الترفيه", "Entertainment"}:
            pl["layer_name_ar"] = (
                "تقييد الوصول إلى توثيق الواجهة البرمجية (API Docs)"
                if language == "ar"
                else "Restrict API Documentation Access"
            )

    if pl is not None and any(k in ctx for k in ("prometheus", "/metrics")):
        lname = str(pl.get("layer_name_ar") or "")
        if "حماية الأسرار" in lname or "كلمات المرور" in lname:
            pl["layer_name_ar"] = (
                "عزل وتأمين نقطة المراقبة (/metrics)"
                if language == "ar"
                else "Restrict Monitoring Endpoint (/metrics)"
            )
            pl["immediate_shield_ar"] = (
                "احجب المسار /metrics عن الوصول العام عبر الوسيط العكسي واسمح به لشبكة المراقبة الداخلية فقط."
                if language == "ar"
                else "Block /metrics from public access at the reverse proxy and allow internal monitoring IPs only."
            )


def sanitize_ai_report(
    data: Any,
    *,
    language: str = "ar",
    uses_websockets: bool | None = None,
    scan_status: str | None = None,
    coverage_warnings: list[Any] | None = None,
) -> Any:
    def _clean(node: Any, key: str | None = None) -> Any:
        if key in _SKIP_SANITIZE_KEYS:
            return node
        if isinstance(node, str):
            if key in _NULLABLE_KEYS and node.strip().lower() in _NULL_STRINGS:
                return None
            if key == "config_or_rule_snippet":
                return _fix_invalid_headers_and_phrases(clean_line_refs(node), language=language, snippet_only=True)
            return _fix_invalid_headers_and_phrases(
                clean_text_value(node, strip_foreign=(language == "ar")),
                language=language,
                snippet_only=False,
            )
        if isinstance(node, list):
            return [_clean(it, key) for it in node]
        if isinstance(node, dict):
            out = {k: _clean(v, k) for k, v in node.items()}
            if isinstance(out.get("protection_layer"), dict):
                pl = out["protection_layer"]
                ctx = (
                    " ".join(str(out.get(k) or "") for k in ("title_ar", "risk_summary_ar", "rule_id"))
                    + " "
                    + " ".join(str(pl.get(k) or "") for k in ("layer_name_ar", "immediate_shield_ar", "code_fix_strategy_ar"))
                )
                pl["config_or_rule_snippet"] = fix_nginx_h2c_snippet(
                    pl.get("config_or_rule_snippet"),
                    ctx,
                    uses_websockets=uses_websockets,
                )
            elif "config_or_rule_snippet" in out and "layer_name_ar" in out:
                ctx = " ".join(
                    str(out.get(k) or "")
                    for k in ("layer_name_ar", "immediate_shield_ar", "code_fix_strategy_ar")
                )
                out["config_or_rule_snippet"] = fix_nginx_h2c_snippet(
                    out.get("config_or_rule_snippet"),
                    ctx,
                    uses_websockets=uses_websockets,
                )
            _fix_dast_card_hallucinations(out, language=language)
            return out
        return node

    cleaned = _clean(data)
    if isinstance(cleaned, dict) and _is_dast_only_completed(scan_status, coverage_warnings):
        cleaned["coverage_notice_ar"] = (
            _DAST_ONLY_COVERAGE_NOTICE_AR
            if language == "ar"
            else _DAST_ONLY_COVERAGE_NOTICE_EN
        )
    return cleaned


def _extract_localized_expl(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": item.get("title_ar"),
        "risk_summary": item.get("risk_summary_ar"),
        "likely_false_positive_reason": item.get("likely_false_positive_reason_ar"),
        "manual_fix_steps": item.get("manual_fix_steps_ar"),
        "caution_note": item.get("caution_note_ar"),
    }


def _extract_localized_prot(pl: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(pl, dict):
        return None
    return {
        "target_type": pl.get("target_type"),
        "layer_name": pl.get("layer_name_ar"),
        "immediate_shield": pl.get("immediate_shield_ar"),
        "config_or_rule_snippet": pl.get("config_or_rule_snippet"),
        "code_fix_strategy": pl.get("code_fix_strategy_ar"),
        "verification_check": pl.get("verification_check_ar"),
    }


def merge_bilingual_report(
    ar_report: dict[str, Any] | None,
    en_report: dict[str, Any] | None,
    *,
    primary_lang: str = "ar",
    missing_languages: list[str] | None = None,
    parallel: bool = True,
) -> dict[str, Any]:
    available: list[str] = []
    bilingual: dict[str, dict[str, Any]] = {}
    if isinstance(ar_report, dict):
        available.append("ar")
        bilingual["ar"] = {
            "confidence": ar_report.get("confidence"),
            "executive_summary_ar": ar_report.get("executive_summary_ar"),
            "coverage_notice_ar": ar_report.get("coverage_notice_ar"),
            "overall_protection_strategy_ar": ar_report.get("overall_protection_strategy_ar"),
            "analysis_meta": ar_report.get("analysis_meta"),
        }
    if isinstance(en_report, dict):
        available.append("en")
        bilingual["en"] = {
            "confidence": en_report.get("confidence"),
            "executive_summary_ar": en_report.get("executive_summary_ar"),
            "coverage_notice_ar": en_report.get("coverage_notice_ar"),
            "overall_protection_strategy_ar": en_report.get("overall_protection_strategy_ar"),
            "analysis_meta": en_report.get("analysis_meta"),
        }

    if primary_lang == "ar" and isinstance(ar_report, dict):
        base = dict(ar_report)
    elif primary_lang == "en" and isinstance(en_report, dict):
        base = dict(en_report)
    elif isinstance(ar_report, dict):
        base = dict(ar_report)
    elif isinstance(en_report, dict):
        base = dict(en_report)
    else:
        raise ValueError("No report available to merge.")

    ar_by_fp = {
        str(c.get("fingerprint")): c
        for c in ((ar_report or {}).get("top_findings") or [])
        if isinstance(c, dict) and c.get("fingerprint")
    }
    en_by_fp = {
        str(c.get("fingerprint")): c
        for c in ((en_report or {}).get("top_findings") or [])
        if isinstance(c, dict) and c.get("fingerprint")
    }
    ordered_fps: list[str] = []
    for c in (base.get("top_findings") or []):
        fp = str(c.get("fingerprint") or "") if isinstance(c, dict) else ""
        if fp and fp not in ordered_fps:
            ordered_fps.append(fp)
    for fp in list(ar_by_fp.keys()) + list(en_by_fp.keys()):
        if fp not in ordered_fps:
            ordered_fps.append(fp)

    merged_findings: list[dict[str, Any]] = []
    for fp in ordered_fps:
        c_ar = ar_by_fp.get(fp)
        c_en = en_by_fp.get(fp)
        card_base = dict(c_ar if (primary_lang == "ar" and c_ar) or not c_en else c_en)
        card_bilingual: dict[str, dict[str, Any]] = {}
        if c_ar:
            card_bilingual["ar"] = c_ar
        if c_en:
            card_bilingual["en"] = c_en
        card_base["bilingual"] = card_bilingual
        merged_findings.append(card_base)

    base["top_findings"] = merged_findings
    base["bilingual"] = bilingual
    base["available_languages"] = available

    meta = dict(base.get("analysis_meta") or {})
    meta["available_languages"] = available
    meta["bilingual"] = len(available) > 1
    if missing_languages:
        meta["missing_languages"] = missing_languages
    times = [
        float((r.get("analysis_meta") or {}).get("elapsed_sec", 0) or 0)
        for r in (ar_report, en_report)
        if isinstance(r, dict)
    ]
    if times:
        meta["elapsed_sec"] = round(max(times) if parallel else sum(times), 1)
    base["analysis_meta"] = meta
    return base


def attach_bilingual_cards(
    explanation: dict[str, Any],
    protection_layer: dict[str, Any] | None,
    item: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    expl = dict(explanation or {})
    prot = dict(protection_layer) if isinstance(protection_layer, dict) else None
    bi = item.get("bilingual")
    if isinstance(bi, dict):
        for lg in ("ar", "en"):
            card = bi.get(lg)
            if not isinstance(card, dict):
                continue
            expl[lg] = _extract_localized_expl(card)
            loc_p = _extract_localized_prot(card.get("protection_layer"))
            if loc_p is not None:
                if prot is None:
                    prot = dict(card.get("protection_layer") or {})
                prot[lg] = loc_p
    else:
        txt = str(expl.get("risk_summary_ar") or expl.get("title_ar") or "")
        lg = "ar" if re.search(r"[\u0600-\u06FF]", txt) else "en"
        expl[lg] = _extract_localized_expl(item if "title_ar" in item else expl)
        if prot is not None:
            loc_p = _extract_localized_prot(prot)
            if loc_p is not None:
                prot[lg] = loc_p
    return expl, prot


def merge_bilingual_batch_results(
    results_by_lang: dict[str, Any],
    *,
    primary_lang: str = "ar",
) -> Any:
    if not results_by_lang:
        return []

    def _extract_list(val: Any) -> tuple[list[dict[str, Any]], str | None, dict[str, Any] | None]:
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)], None, None
        if isinstance(val, dict):
            for key in ("findings", "top_findings", "items", "cards", "results"):
                if isinstance(val.get(key), list):
                    return [x for x in val[key] if isinstance(x, dict)], key, val
        return [], None, None

    ordered = [primary_lang] + [k for k in results_by_lang if k != primary_lang]
    first_val = (
        results_by_lang[ordered[0]]
        if ordered[0] in results_by_lang
        else next(iter(results_by_lang.values()))
    )
    _, list_key, dict_shell = _extract_list(first_val)

    by_fp: dict[str, dict[str, dict[str, Any]]] = {}
    fp_order: list[str] = []
    for lg in ordered:
        if lg not in results_by_lang:
            continue
        cards, _, _ = _extract_list(results_by_lang[lg])
        for card in cards:
            fp = str(card.get("fingerprint") or "")
            if not fp:
                continue
            if fp not in by_fp:
                by_fp[fp] = {}
                fp_order.append(fp)
            by_fp[fp][lg] = card

    merged_cards: list[dict[str, Any]] = []
    for fp in fp_order:
        langs_map = by_fp[fp]
        base = dict(langs_map.get(primary_lang) or next(iter(langs_map.values())))
        base["bilingual"] = {lg: langs_map[lg] for lg in ("ar", "en") if lg in langs_map}
        merged_cards.append(base)

    if dict_shell is not None and list_key is not None:
        out = dict(dict_shell)
        out[list_key] = merged_cards
        out["available_languages"] = [lg for lg in ("ar", "en") if lg in results_by_lang]
        return out
    return merged_cards


def sanitize_batch_result(
    batch_result: Any,
    *,
    language: str = "ar",
    uses_websockets: bool | None = None,
) -> Any:
    """Apply sanitize_ai_report to a findings batch result (dict or list)."""
    if isinstance(batch_result, list):
        wrapped = sanitize_ai_report(
            {"top_findings": [x for x in batch_result if isinstance(x, dict)]},
            language=language,
            uses_websockets=uses_websockets,
        )
        return wrapped.get("top_findings", batch_result)
    if isinstance(batch_result, dict):
        for key in ("findings", "top_findings", "items", "cards", "results"):
            if isinstance(batch_result.get(key), list):
                wrapped = sanitize_ai_report(
                    {"top_findings": [x for x in batch_result[key] if isinstance(x, dict)]},
                    language=language,
                    uses_websockets=uses_websockets,
                )
                out = dict(batch_result)
                out[key] = wrapped.get("top_findings", batch_result[key])
                return out
    return batch_result
