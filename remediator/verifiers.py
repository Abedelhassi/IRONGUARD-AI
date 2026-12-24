from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore[assignment]

try:
    import yaml  # optional
except ImportError:
    yaml = None  # type: ignore[assignment]


@dataclass
class VerificationResult:
    status: str  # full_verified | security_only_verified | partial_verified | syntax_only_verified | unverified | failed
    syntax_ok: bool | None
    syntax_tool: str | None
    syntax_output: str = ""
    security_ok: bool | None = None
    security_tool: str | None = None
    targeted_remaining: list[str] = field(default_factory=list)
    new_regressions: list[str] = field(default_factory=list)
    findings_before: int | None = None
    findings_after: int | None = None
    targeted_remaining_details: list[dict[str, Any]] = field(default_factory=list)
    new_regression_details: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _run_cmd(cmd: list[str], *, cwd: Path | None = None, timeout: int = 90, env: dict[str, str] | None = None) -> tuple[int, str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=merged_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=timeout,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return proc.returncode, out[:2000]
    except subprocess.TimeoutExpired:
        return 124, f"Timed out after {timeout}s"
    except OSError as exc:
        return 127, str(exc)


def _check_python(path: Path) -> tuple[bool, str, str]:
    try:
        src = path.read_text(encoding="utf-8", errors="strict")
        compile(src, str(path), "exec")
        return True, "python-compile", "OK"
    except SyntaxError as exc:
        msg = f"{exc.msg} ({path.name}, line {exc.lineno})"
        lines = src.splitlines()
        if isinstance(exc.lineno, int) and exc.lineno >= 1 and lines:
            lo = max(0, exc.lineno - 4)
            hi = min(len(lines), exc.lineno + 3)
            ctx = []
            for ln_no in range(lo + 1, hi + 1):
                mark = ">>>" if ln_no == exc.lineno else "   "
                ctx.append(f"{mark} {ln_no:4d}: {lines[ln_no - 1]}")
            msg += "\n" + "\n".join(ctx)
        return False, "python-compile", msg[:1200]
    except (ValueError, UnicodeDecodeError) as exc:
        return False, "python-compile", str(exc)[:1000]


def _check_json(path: Path) -> tuple[bool, str, str]:
    try:
        json.loads(path.read_text(encoding="utf-8", errors="strict"))
        return True, "python-json", "OK"
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return False, "python-json", str(exc)[:1000]


def _check_xml(path: Path) -> tuple[bool, str, str]:
    try:
        ET.fromstring(path.read_text(encoding="utf-8", errors="strict"))
        return True, "python-xml", "OK"
    except (ET.ParseError, UnicodeDecodeError) as exc:
        return False, "python-xml", str(exc)[:1000]


def _check_toml(path: Path) -> tuple[bool | None, str | None, str]:
    if tomllib is None:
        return None, None, "tomllib unavailable"
    try:
        tomllib.loads(path.read_text(encoding="utf-8", errors="strict"))
        return True, "python-tomllib", "OK"
    except Exception as exc:
        return False, "python-tomllib", str(exc)[:1000]


def _check_yaml(path: Path) -> tuple[bool | None, str | None, str]:
    if yaml is None:
        return None, None, "PyYAML not installed"
    try:
        list(yaml.safe_load_all(path.read_text(encoding="utf-8", errors="strict")))
        return True, "pyyaml", "OK"
    except Exception as exc:
        return False, "pyyaml", str(exc)[:1000]


def _check_powershell(path: Path) -> tuple[bool | None, str | None, str]:
    ps = shutil.which("pwsh") or shutil.which("powershell")
    if not ps:
        return None, None, "PowerShell not available"
    script = (
        "$tokens=$null; $errors=$null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile($env:_IG_PS_CHECK_FILE, [ref]$tokens, [ref]$errors); "
        "if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.ToString() }; exit 1 }"
    )
    rc, out = _run_cmd(
        [ps, "-NoProfile", "-Command", script],
        env={"_IG_PS_CHECK_FILE": str(path)},
    )
    return (rc == 0), Path(ps).name, out or "OK"


# Extensible syntax-only verifiers per language

_TS_SYNTAX_ERR_RE = re.compile(r"\berror TS1\d{3}:")
_TS_ANY_ERR_RE = re.compile(r"\berror TS\d{4}:")
_NGINX_SYNTAX_ERR_RE = re.compile(
    r"(unexpected\s+|expecting\s+|unknown directive|is not allowed here|invalid number of arguments|"
    r"directive\b.*\bhas no opening|directive\b.*\bis not terminated|"
    r"duplicate\s+\"|invalid\s+(?:value|parameter|host|port|option)|"
    r"missing\s+(?:semicolon|argument|parameter|value|directive|block|opening|closing))",
    re.IGNORECASE,
)
_NGINX_ENV_ERR_RE = re.compile(
    r"(cannot load certificate|host not found in upstream|failed \(2: No such file or directory\)|"
    r"could not build|permission denied|chown\([^)]*\)\s+failed)",
    re.IGNORECASE,
)
_NGINX_CHOWN_EPERM_RE = re.compile(
    r"chown\([^)]*\)\s+failed\s+\(1:\s*Operation not permitted\)",
    re.IGNORECASE,
)


def _resolve_tsc_bin(sandbox_root: Path | None) -> str | None:
    if sandbox_root:
        bin_dir = sandbox_root / "node_modules" / ".bin"
        for name in ("tsc.cmd", "tsc"):
            cand = bin_dir / name
            if cand.is_file():
                return str(cand)
    return shutil.which("tsc")


def _check_typescript(path: Path, sandbox_root: Path | None) -> tuple[bool | None, str | None, str]:
    tsc = _resolve_tsc_bin(sandbox_root)
    if not tsc:
        return None, None, "tsc unavailable"

    has_tsconfig = bool(sandbox_root and (sandbox_root / "tsconfig.json").is_file())
    has_node_modules = bool(sandbox_root and (sandbox_root / "node_modules").is_dir())

    if has_tsconfig and has_node_modules and sandbox_root is not None:
        rc, out = _run_cmd([tsc, "--noEmit", "--pretty", "false"], cwd=sandbox_root, timeout=120)
        return rc == 0, "tsc --noEmit", out or "OK"

    if has_tsconfig and sandbox_root is not None:
        cmd = [tsc, "--noEmit", "--pretty", "false"]
        cwd = sandbox_root
        timeout = 120
        skip_note = "No TS1xxx syntax errors (type/module errors skipped without node_modules)"
    else:
        cmd = [
            tsc,
            "--noEmit",
            "--pretty",
            "false",
            "--skipLibCheck",
            "--jsx",
            "preserve",
            "--target",
            "esnext",
            str(path),
        ]
        cwd = sandbox_root or path.parent
        timeout = 60
        skip_note = "No TS1xxx syntax errors (standalone file; type/module errors skipped)"

    rc, out = _run_cmd(cmd, cwd=cwd, timeout=timeout)
    if rc == 0:
        return True, "tsc --noEmit (syntax-only)", out or "OK"
    syntax_lines = [ln for ln in (out or "").splitlines() if _TS_SYNTAX_ERR_RE.search(ln)]
    if syntax_lines:
        return False, "tsc --noEmit (syntax-only)", "\n".join(syntax_lines[:20])
    if not _TS_ANY_ERR_RE.search(out or ""):
        return None, "tsc --noEmit (syntax-only)", out or "tsc exited non-zero without diagnostics"
    return True, "tsc --noEmit (syntax-only)", skip_note


def _strip_nginx_comments(text: str) -> str:
    return "\n".join(ln.split("#", 1)[0] for ln in text.splitlines())


def _classify_nginx_result(rc: int, out: str) -> tuple[bool | None, str | None, str]:
    if rc == 0:
        return True, "nginx -t", out or "OK"
    text = out or ""
    unquoted = re.sub(r'"[^"]*"', '""', text)
    if _NGINX_SYNTAX_ERR_RE.search(unquoted):
        return False, "nginx -t", text
    if re.search(r"\bsyntax is ok\b", text, re.IGNORECASE):
        emerg_lines = [ln for ln in text.splitlines() if "[emerg]" in ln]
        if emerg_lines and all(_NGINX_CHOWN_EPERM_RE.search(ln) for ln in emerg_lines):
            return True, "nginx -t", f"OK (syntax is ok; runtime chown skipped): {text}"
    if _NGINX_ENV_ERR_RE.search(text):
        return None, "nginx -t", f"Syntax OK (environment ref skipped): {text}"
    return False, "nginx -t", text


def _check_nginx(path: Path, sandbox_root: Path | None) -> tuple[bool | None, str | None, str]:
    nginx_bin = shutil.which("nginx")
    if not nginx_bin:
        return None, None, "nginx unavailable"

    raw = path.read_text(encoding="utf-8", errors="ignore")
    uncommented = _strip_nginx_comments(raw)
    has_events = bool(re.search(r"\bevents\s*\{", uncommented))
    has_http = bool(re.search(r"\bhttp\s*\{", uncommented))
    has_server = bool(re.search(r"\bserver\s*\{", uncommented))
    has_location = bool(re.search(r"\blocation\s+[^\{]*\{", uncommented))

    with tempfile.TemporaryDirectory(prefix="ig_nginx_") as tmp_s:
        tmp = Path(tmp_s)
        (tmp / "logs").mkdir(exist_ok=True)
        if has_events and has_http:
            rc, out = _run_cmd([nginx_bin, "-t", "-p", str(tmp), "-c", str(path)], timeout=30)
            return _classify_nginx_result(rc, out)

        if has_events and not has_http:
            return None, None, "Partial nginx events snippet (no http block)"

        pid_path = (tmp / "nginx.pid").as_posix()
        err_log = (tmp / "error.log").as_posix()
        body_path = (tmp / "body").as_posix()
        proxy_path = (tmp / "proxy").as_posix()
        fastcgi_path = (tmp / "fastcgi").as_posix()
        uwsgi_path = (tmp / "uwsgi").as_posix()
        scgi_path = (tmp / "scgi").as_posix()
        for d in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
            (tmp / d).mkdir(exist_ok=True)

        mime_line = "    include /etc/nginx/mime.types;\n" if Path("/etc/nginx/mime.types").is_file() else ""
        if has_location and not has_server:
            inner = f"    server {{\n{raw}\n    }}"
        else:
            inner = raw

        user_line = "user root;\n" if (hasattr(os, "geteuid") and os.geteuid() == 0) else ""
        wrapped = (
            f"{user_line}"
            f'pid "{pid_path}";\n'
            f'error_log "{err_log}";\n'
            "events {}\n"
            "http {\n"
            f"{mime_line}"
            f'    client_body_temp_path "{body_path}";\n'
            f'    proxy_temp_path "{proxy_path}";\n'
            f'    fastcgi_temp_path "{fastcgi_path}";\n'
            f'    uwsgi_temp_path "{uwsgi_path}";\n'
            f'    scgi_temp_path "{scgi_path}";\n'
            "    access_log off;\n"
            f"{inner}\n"
            "}\n"
        )
        conf_path = tmp / "nginx.conf"
        conf_path.write_text(wrapped, encoding="utf-8")
        rc, out = _run_cmd([nginx_bin, "-t", "-p", str(tmp), "-c", str(conf_path)], timeout=30)
        return _classify_nginx_result(rc, out)


def _run_syntax_check(path: Path, language: str, sandbox_root: Path | None) -> tuple[bool | None, str | None, str]:
    lang = language.lower()

    if lang == "python":
        return _check_python(path)
    if lang == "json":
        return _check_json(path)
    if lang == "xml":
        return _check_xml(path)
    if lang == "toml":
        return _check_toml(path)
    if lang == "yaml":
        return _check_yaml(path)
    if lang == "powershell":
        return _check_powershell(path)

    if lang == "javascript" and shutil.which("node"):
        rc, out = _run_cmd(["node", "--check", str(path)])
        return rc == 0, "node --check", out or "OK"

    if lang == "typescript":
        return _check_typescript(path, sandbox_root)

    if lang == "php" and shutil.which("php"):
        rc, out = _run_cmd(["php", "-l", str(path)])
        return rc == 0, "php -l", out or "OK"

    if lang == "ruby" and shutil.which("ruby"):
        rc, out = _run_cmd(["ruby", "-c", str(path)])
        return rc == 0, "ruby -c", out or "OK"

    if lang == "go" and shutil.which("gofmt"):
        rc, out = _run_cmd(["gofmt", "-e", str(path)])
        return rc == 0, "gofmt -e", out or "OK"

    if lang == "bash":
        sh_bin = shutil.which("bash") or shutil.which("sh")
        if sh_bin:
            rc, out = _run_cmd([sh_bin, "-n", str(path)])
            return rc == 0, f"{Path(sh_bin).name} -n", out or "OK"

    if lang == "swift" and shutil.which("swiftc"):
        rc, out = _run_cmd(["swiftc", "-parse", str(path)])
        return rc == 0, "swiftc -parse", out or "OK"

    if lang == "dart" and shutil.which("dart"):
        rc, out = _run_cmd(["dart", "analyze", str(path)])
        return rc == 0, "dart analyze", out or "OK"

    if lang in ("c", "cpp"):
        cc = shutil.which("gcc" if lang == "c" else "g++")
        if cc:
            rc, out = _run_cmd([cc, "-fsyntax-only", str(path)])
            return rc == 0, f"{Path(cc).name} -fsyntax-only", out or "OK"

    if lang == "dockerfile" and shutil.which("hadolint"):
        rc, out = _run_cmd(["hadolint", str(path)])
        return rc == 0, "hadolint", out or "OK"

    if lang == "rust" and shutil.which("cargo") and sandbox_root and (sandbox_root / "Cargo.toml").is_file():
        rc, out = _run_cmd(["cargo", "check", "--quiet"], cwd=sandbox_root, timeout=180)
        return rc == 0, "cargo check", out or "OK"

    if lang == "csharp" and shutil.which("dotnet") and sandbox_root and list(sandbox_root.glob("*.csproj")):
        rc, out = _run_cmd(["dotnet", "build", "--no-restore", "-v", "q"], cwd=sandbox_root, timeout=180)
        return rc == 0, "dotnet build", out or "OK"

    if lang == "nginx":
        return _check_nginx(path, sandbox_root)

    if lang == "terraform" and shutil.which("terraform") and sandbox_root and (sandbox_root / ".terraform").is_dir():
        rc, out = _run_cmd(["terraform", "validate"], cwd=sandbox_root, timeout=120)
        return rc == 0, "terraform validate", out or "OK"

    return None, None, f"No local syntax verifier available for '{lang}'"


def available_tools_for(language: str, file_path: str) -> dict[str, Any]:
    lang = language.lower()
    syntax_tools = {
        "python": "python-compile",
        "json": "python-json",
        "xml": "python-xml",
        "toml": "python-tomllib" if tomllib else None,
        "yaml": "pyyaml" if yaml else None,
        "powershell": "pwsh/powershell" if (shutil.which("pwsh") or shutil.which("powershell")) else None,
        "javascript": "node --check" if shutil.which("node") else None,
        "typescript": "tsc --noEmit" if shutil.which("tsc") else None,
        "php": "php -l" if shutil.which("php") else None,
        "ruby": "ruby -c" if shutil.which("ruby") else None,
        "go": "gofmt -e" if shutil.which("gofmt") else None,
        "bash": "bash -n" if (shutil.which("bash") or shutil.which("sh")) else None,
        "swift": "swiftc -parse" if shutil.which("swiftc") else None,
        "dart": "dart analyze" if shutil.which("dart") else None,
        "c": "gcc -fsyntax-only" if shutil.which("gcc") else None,
        "cpp": "g++ -fsyntax-only" if shutil.which("g++") else None,
        "rust": "cargo check" if shutil.which("cargo") else None,
        "csharp": "dotnet build" if shutil.which("dotnet") else None,
        "dockerfile": "hadolint" if shutil.which("hadolint") else None,
        "nginx": "nginx -t" if shutil.which("nginx") else None,
        "terraform": "terraform validate" if shutil.which("terraform") else None,
    }
    sec_tools: list[str] = []
    if shutil.which("semgrep"):
        sec_tools.append("semgrep")
    if lang == "python" and shutil.which("bandit"):
        sec_tools.append("bandit")
    return {
        "file_path": file_path,
        "language": lang,
        "syntax_tool": syntax_tools.get(lang),
        "security_tools": sec_tools,
    }


_SEMGREP_LANG_ALIAS: dict[str, str] = {
    "js": "javascript", "jsx": "javascript", "cjs": "javascript", "mjs": "javascript", "javascript": "javascript",
    "ts": "typescript", "tsx": "typescript", "mts": "typescript", "cts": "typescript", "typescript": "typescript",
    "py": "python", "python": "python",
    "sh": "bash", "shell": "bash", "bash": "bash",
    "yml": "yaml", "yaml": "yaml",
    "tf": "hcl", "terraform": "hcl", "hcl": "hcl",
    "cs": "csharp", "csharp": "csharp",
    "kt": "kt", "kotlin": "kt",
    "rb": "ruby", "ruby": "ruby",
    "go": "go", "golang": "go",
    "java": "java", "php": "php", "json": "json",
    "dockerfile": "dockerfile", "docker": "dockerfile",
    "html": "html", "css": "css", "sql": "sql",
    "c": "c", "cpp": "cpp", "rs": "rust", "rust": "rust",
    "scala": "scala", "swift": "swift", "solidity": "solidity",
    "nginx": "generic", "npmrc": "generic", "ini": "generic", "toml": "generic", "conf": "generic", "env": "generic", "generic": "generic",
}


def _semgrep_config() -> str:
    rules_dir = os.getenv("SEMGREP_RULES_DIR", "/opt/semgrep-rules").strip()
    if rules_dir:
        rp = Path(rules_dir)
        full_dir = rp / "full"
        if full_dir.is_dir() and any(full_dir.iterdir()):
            return str(full_dir)
        if rp.is_dir() and any(rp.iterdir()):
            return rules_dir
    return os.getenv("SEMGREP_VERIFY_CONFIG", "auto").strip() or "auto"


def _semgrep_configs(language: str, target_file: Path | None = None) -> list[str]:
    rules_dir = os.getenv("SEMGREP_RULES_DIR", "/opt/semgrep-rules").strip()
    if rules_dir:
        by_lang = Path(rules_dir) / "by_lang"
        if by_lang.is_dir():
            raw_key = (language or "").strip().lower()
            key = _SEMGREP_LANG_ALIAS.get(raw_key, raw_key)
            if (not key or not (by_lang / f"{key}.yml").is_file()) and target_file is not None:
                ext_key = _SEMGREP_LANG_ALIAS.get(target_file.suffix.lower().lstrip("."), "")
                if ext_key and (by_lang / f"{ext_key}.yml").is_file():
                    key = ext_key
            cfgs: list[str] = []
            lang_file = by_lang / f"{key}.yml" if key else None
            if lang_file is not None and lang_file.is_file():
                cfgs.append(str(lang_file))
            else:
                gen_file = by_lang / "generic.yml"
                if gen_file.is_file():
                    cfgs.append(str(gen_file))
            rx_file = by_lang / "regex.yml"
            if rx_file.is_file() and str(rx_file) not in cfgs:
                cfgs.append(str(rx_file))
            if cfgs:
                return cfgs
    return [_semgrep_config()]


def run_security_scan(
    target_file: Path,
    language: str,
    *,
    work_cwd: Path | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    issues: list[dict[str, Any]] = []
    tools_used: list[str] = []

    import sys as _sys
    import time as _time

    if language.lower() == "python" and shutil.which("bandit"):
        tools_used.append("bandit")
        _t0 = _time.monotonic()
        _b_start = len(issues)
        with tempfile.TemporaryDirectory(prefix="ig_bd_verify_") as tmp:
            out_json = Path(tmp) / "bd.json"
            _run_cmd(
                ["bandit", "-f", "json", "-q", "-o", str(out_json), str(target_file)],
                cwd=work_cwd,
                timeout=60,
            )
            if out_json.is_file():
                try:
                    data = json.loads(out_json.read_text(encoding="utf-8", errors="ignore"))
                    for r in data.get("results") or []:
                        issues.append(
                            {
                                "tool": "bandit",
                                "rule_id": str(r.get("test_id") or ""),
                                "line": r.get("line_number"),
                                "message": str(r.get("issue_text") or "")[:1200],
                            }
                        )
                except json.JSONDecodeError as _json_err:
                    print(f"[verifiers] JSONDecodeError at L507: {_json_err}", file=sys.stderr)  # TODO(clean-code): route to VerificationResult.notes
        print(
            f"[verify] tool=bandit wall={_time.monotonic() - _t0:.2f}s issues={len(issues) - _b_start}",
            file=_sys.stderr,
            flush=True,
        )

    if shutil.which("semgrep"):
        tools_used.append("semgrep")
        _cfgs = _semgrep_configs(language, target_file)
        _cfg_label = ",".join(Path(c).name if c != "auto" else "auto" for c in _cfgs)
        _t0 = _time.monotonic()
        _s_start = len(issues)
        with tempfile.TemporaryDirectory(prefix="ig_sg_verify_") as tmp:
            out_json = Path(tmp) / "sg.json"
            cmd = ["semgrep"]
            for _c in _cfgs:
                cmd.extend(["--config", _c])
            cmd.extend(["--json", "--quiet", "--no-git-ignore"])
            if _cfgs and all(_c != "auto" for _c in _cfgs):
                cmd.append("--metrics=off")
            cmd.extend(["--output", str(out_json), str(target_file)])
            _run_cmd(cmd, cwd=work_cwd, timeout=120)
            if out_json.is_file():
                try:
                    data = json.loads(out_json.read_text(encoding="utf-8", errors="ignore"))
                    for r in data.get("results") or []:
                        issues.append(
                            {
                                "tool": "semgrep",
                                "rule_id": str(r.get("check_id") or ""),
                                "line": (r.get("start") or {}).get("line"),
                                "message": str((r.get("extra") or {}).get("message") or "")[:1200],
                            }
                        )
                except json.JSONDecodeError as _json_err:
                    print(f"[verifiers] JSONDecodeError at L543: {_json_err}", file=sys.stderr)  # TODO(clean-code): route to VerificationResult.notes
        print(
            f"[verify] tool=semgrep cfg={_cfg_label} wall={_time.monotonic() - _t0:.2f}s issues={len(issues) - _s_start}",
            file=_sys.stderr,
            flush=True,
        )

    return issues, tools_used


import re as _rule_re

_SEMGREP_LOCAL_PREFIX_RE = _rule_re.compile(
    r"^(?:[a-z0-9_-]+\.)*semgrep[-_]rules\.(?:(?:full|by_lang)\.)?"
)


def _normalize_rule_id(rule_id: str) -> str:
    s = (rule_id or "").strip().lower()
    return _SEMGREP_LOCAL_PREFIX_RE.sub("", s) if s else ""


def _rule_matches(detected: str, target: str) -> bool:
    d = _normalize_rule_id(detected)
    t = _normalize_rule_id(target)
    if not d or not t:
        return False
    return d == t or d.endswith("." + t) or t.endswith("." + d)


SCANNABLE_SECURITY_TOOLS = {"semgrep", "bandit"}


def verify_file(
    sandbox_file: Path,
    *,
    rel_path: str,
    language: str,
    target_rule_ids: set[str],
    required_tools: set[str] | None = None,
    baseline_issues: list[dict[str, Any]] | None = None,
    sandbox_root: Path | None = None,
    run_security: bool = True,
) -> VerificationResult:
    notes: list[str] = []
    syntax_ok, syntax_tool, syntax_out = _run_syntax_check(sandbox_file, language, sandbox_root)
    if syntax_ok is None and syntax_out:
        notes.append(syntax_out)

    security_ok: bool | None = None
    security_tool: str | None = None
    remaining: list[str] = []
    remaining_details: list[dict[str, Any]] = []
    regressions: list[str] = []
    regression_details: list[dict[str, Any]] = []
    before_count: int | None = len(baseline_issues) if baseline_issues is not None else None
    after_count: int | None = None

    if syntax_ok is False:
        return VerificationResult(
            status="failed",
            syntax_ok=False,
            syntax_tool=syntax_tool,
            syntax_output=syntax_out,
            security_ok=None,
            findings_before=before_count,
            notes=notes,
        )

    if run_security:
        after_issues, used_tools = run_security_scan(sandbox_file, language, work_cwd=sandbox_root)
        if used_tools:
            security_tool = "+".join(used_tools)
            after_count = len(after_issues)
            for tr in sorted(target_rule_ids):
                matched = [it for it in after_issues if _rule_matches(it.get("rule_id", ""), tr)]
                if matched:
                    remaining.append(tr)
                    for m in matched:
                        remaining_details.append(
                            {
                                "tool": m.get("tool"),
                                "rule_id": m.get("rule_id"),
                                "line": m.get("line"),
                                "message": m.get("message"),
                            }
                        )

            if baseline_issues is not None:
                base_rules = {it["rule_id"].lower() for it in baseline_issues if it.get("rule_id")}
                for it in after_issues:
                    dr = str(it.get("rule_id") or "")
                    if dr and dr.lower() not in base_rules:
                        regressions.append(dr)
                        regression_details.append(
                            {
                                "tool": it.get("tool"),
                                "rule_id": dr,
                                "line": it.get("line"),
                                "message": it.get("message"),
                            }
                        )

            security_ok = (len(remaining) == 0 and len(regressions) == 0)
        else:
            notes.append("No security scanner (semgrep/bandit) found in current environment.")

    missing_required: list[str] = []
    if run_security and required_tools:
        used_set = set(security_tool.split("+")) if security_tool else set()
        missing_required = sorted((required_tools & SCANNABLE_SECURITY_TOOLS) - used_set)

    if security_ok is False:
        status = "failed"
    elif missing_required:
        notes.append(
            f"Required security scanner(s) unavailable in this environment: {', '.join(missing_required)}"
        )
        if security_ok is True:
            status = "partial_verified"
        elif syntax_ok is True:
            status = "syntax_only_verified"
        else:
            status = "unverified"
    elif syntax_ok is True and security_ok is True:
        status = "full_verified"
    elif syntax_ok is None and security_ok is True:
        status = "security_only_verified"
        notes.append("Run project build/tests locally or in CI before merging.")
    elif syntax_ok is True and security_ok is None:
        status = "syntax_only_verified"
        notes.append("Re-scan with Semgrep/Bandit (e.g. inside worker container) to confirm fix.")
    else:
        status = "unverified"

    return VerificationResult(
        status=status,
        syntax_ok=syntax_ok,
        syntax_tool=syntax_tool,
        syntax_output=syntax_out,
        security_ok=security_ok,
        security_tool=security_tool,
        targeted_remaining=remaining,
        new_regressions=sorted(set(regressions)),
        findings_before=before_count,
        findings_after=after_count,
        targeted_remaining_details=remaining_details,
        new_regression_details=regression_details,
        notes=notes,
    )

from .safety_audit import audit_patch_safety as audit_patch_safety
