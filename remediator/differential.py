from __future__ import annotations

import ast
import builtins
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_MAX_CASES_PER_FN = 12
_MAX_ADV_CASES_PER_FN = 4
_MAX_CHANGED_FNS = 6
_MAX_VALUE_PREVIEW = 320

_SAMPLE_SQL_DUMP = (
    "CREATE TABLE `supervisors` (\n"
    "  `id` int NOT NULL,\n"
    "  `full_name` varchar(255) DEFAULT NULL,\n"
    "  `dept` varchar(100) DEFAULT NULL\n"
    ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n"
    "INSERT INTO `supervisors` VALUES "
    "(1,'Dr. Ahmed Ali','CS'),(2,'Prof. Sara, M.','AI'),"
    "(3,'O''Brien','Math'),(4,NULL,'Line1\\nLine2');\n"
    "CREATE TABLE `users` (\n"
    "  `id` int NOT NULL,\n"
    "  `email` varchar(255) DEFAULT NULL\n"
    ") ENGINE=InnoDB;\n"
    "INSERT INTO `users` VALUES (10,'alice@example.com');\n"
    "CREATE TABLE `thesis_items` (\n"
    "  `id` int NOT NULL,\n"
    "  `title` varchar(255) DEFAULT NULL\n"
    ") ENGINE=InnoDB;\n"
    "INSERT INTO `thesis_items` VALUES (7,'Security Audit');\n"
)

_PY_FORBIDDEN_NAMES = frozenset({
    "open", "eval", "exec", "compile", "__import__", "input", "breakpoint",
    "os", "sys", "subprocess", "shutil", "socket", "http", "requests", "httpx",
    "aiohttp", "sqlite3", "psycopg", "psycopg2", "pymongo", "redis", "random",
    "time", "datetime", "pathlib", "Path", "tempfile", "glob", "signal",
    "threading", "multiprocessing", "ctypes", "pickle", "marshal", "builtins",
    "globals", "locals", "vars", "getattr", "setattr", "delattr",
})

_PY_FORBIDDEN_ATTRS = frozenset({
    "write_text", "write_bytes", "unlink", "rmdir", "mkdir", "rename",
    "system", "popen", "run", "Popen", "check_output", "execute", "executemany",
    "commit", "rollback", "connect", "send", "sendall", "sendto", "urlopen",
    "makedirs", "rmtree", "copy2", "move", "exit",
})

_PY_SAFE_MODULES = (
    "re", "json", "math", "html", "base64", "hashlib", "string",
    "itertools", "functools", "collections", "ipaddress", "decimal", "fractions",
)

_JS_FORBIDDEN_ID_RE = re.compile(
    r"\b(?:"
    r"require|import|process|fs|child_process|execSync|execFile|spawn|spawnSync|"
    r"fetch|http|https|net|dgram|tls|dns|cluster|worker_threads|"
    r"XMLHttpRequest|WebSocket|document|window|global|globalThis|"
    r"localStorage|sessionStorage|indexedDB|eval|Function|"
    r"setTimeout|setInterval|setImmediate|Buffer|console|this"
    r")\b"
)
_JS_FORBIDDEN_CALL_RE = re.compile(r"\b(?:Math\.random|Date\.now|performance\.now)\s*\(")

_JS_REGEX_PREFIX_KEYWORDS = frozenset({
    "return", "throw", "case", "in", "of", "typeof", "void", "delete",
    "new", "await", "yield", "else", "do",
})
_JS_REGEX_PREFIX_CHARS = set("(=,:[!&|?{};~^%+-*<>")

_JS_FUNC_DECL_RE = re.compile(
    r"(?:^|[;\n}])\s*(?:export\s+(?:default\s+)?)?(?P<async>async\s+)?function\s*(?P<star>\*\s*)?"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*\((?P<params>[^)]*)\)\s*\{",
    re.MULTILINE,
)
_JS_VAR_FN_RE = re.compile(
    r"(?:^|[;\n}])\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*"
    r"(?P<async>async\s+)?"
    r"(?:function\s*(?P<star>\*\s*)?(?:[A-Za-z_$][\w$]*)?\s*\((?P<p1>[^)]*)\)\s*\{|"
    r"\((?P<p2>[^)]*)\)\s*=>\s*\{|"
    r"(?P<p3>[A-Za-z_$][\w$]*)\s*=>\s*\{)",
    re.MULTILINE,
)


@dataclass
class DifferentialResult:
    status: str  # passed | mismatch | skipped | error
    language: str
    changed_functions: list[str] = field(default_factory=list)
    tested_functions: list[str] = field(default_factory=list)
    skipped_functions: dict[str, str] = field(default_factory=dict)
    mismatches: list[dict[str, Any]] = field(default_factory=list)
    benign_cases_run: int = 0
    adversarial_cases_run: int = 0
    non_trivial_matches: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "language": self.language,
            "changed_functions": list(self.changed_functions),
            "tested_functions": list(self.tested_functions),
            "skipped_functions": dict(self.skipped_functions),
            "mismatches": list(self.mismatches),
            "benign_cases_run": self.benign_cases_run,
            "adversarial_cases_run": self.adversarial_cases_run,
            "non_trivial_matches": self.non_trivial_matches,
            "notes": list(self.notes),
        }

    def format_feedback(self) -> str:
        if not self.mismatches:
            return ""
        lines = [
            "Differential behavior test FAILED: patched function(s) diverged from original behavior."
        ]
        for m in self.mismatches[:5]:
            fn = m.get("function", "?")
            reason = m.get("reason", "output_mismatch")
            inp = _preview(m.get("args"))
            orig = _preview(m.get("original"))
            pat = _preview(m.get("patched"))
            lines.append(
                f"- {fn}({inp}) [{reason}]: original={orig} vs patched={pat}"
            )
        lines.append(
            "Preserve exact behavior on valid/benign inputs (while keeping security validation on malicious inputs)."
        )
        return "\n".join(lines)


def diff_test_enabled() -> bool:
    raw = os.getenv("REMEDIATOR_DIFF_TEST_ENABLED", "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def diff_test_timeout_sec() -> float:
    raw = os.getenv("REMEDIATOR_DIFF_TEST_TIMEOUT_SEC", "5").strip()
    try:
        val = float(raw)
        return max(1.0, min(val, 30.0))
    except ValueError:
        return 5.0


def _preview(val: Any) -> str:
    try:
        s = json.dumps(val, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        s = repr(val)
    return s if len(s) <= _MAX_VALUE_PREVIEW else s[: _MAX_VALUE_PREVIEW - 3] + "..."


def _is_non_trivial(val: Any) -> bool:
    if val is None or val is False or val == "" or val == [] or val == {} or val == "__undefined__":
        return False
    return True


def _normalize_lang(language: str, file_path: str = "") -> str:
    lang = (language or "").strip().lower()
    if lang in {"py", "python"}:
        return "python"
    if lang in {"js", "javascript", "cjs", "mjs", "jsx"}:
        return "javascript"
    if lang in {"ts", "typescript", "tsx", "cts", "mts"}:
        return "typescript"
    ext = Path(file_path or "").suffix.lower()
    if ext == ".py":
        return "python"
    if ext in {".js", ".cjs", ".mjs", ".jsx"}:
        return "javascript"
    if ext in {".ts", ".tsx", ".cts", ".mts"}:
        return "typescript"
    return lang


def _parse_simple_params(raw_params: str) -> list[str] | None:
    txt = (raw_params or "").strip()
    if not txt:
        return []
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    in_quote: str | None = None
    escaped = False
    for ch in txt:
        if in_quote:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())

    names: list[str] = []
    for p in parts:
        if not p:
            continue
        if p.startswith("...") or p.startswith("{") or p.startswith("["):
            return None
        left = p.split("=", 1)[0].strip()
        left = left.split(":", 1)[0].strip().rstrip("?")
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", left):
            return None
        names.append(left)
    return names


def _param_values(name: str) -> tuple[list[Any], list[Any]]:
    lo = (name or "").lower()
    if "sql" in lo or "dump" in lo:
        return [_SAMPLE_SQL_DUMP, ""], ["INVALID SQL"]
    if "table" in lo or lo in {"tbl", "collection"}:
        return (
            ["supervisors", "users", "thesis_items", "missing_table"],
            ["supervisors; DROP TABLE users--", "supervisors(.*)", "a) ENGINE=|("],
        )
    if "url" in lo or "uri" in lo or "href" in lo or "origin" in lo:
        return (
            ["https://example.com/path?a=1", "http://localhost:3000/home", "/relative/page"],
            ["javascript:alert(1)", "http://169.254.169.254/latest/meta-data"],
        )
    if "path" in lo or "file" in lo or lo in {"rel", "dir", "filepath", "filename"}:
        return (
            ["src/app.py", "docs/readme.md", "plain.txt"],
            ["../../etc/passwd", "/etc/shadow", "a\\..\\..\\b"],
        )
    if "email" in lo or "mail" in lo:
        return (
            ["user@example.com", "Dr.Alice+1@uni.edu", "not-an-email"],
            ["a@b\r\nBcc:evil@x.com"],
        )
    if "html" in lo or "markup" in lo:
        return (
            ["Hello world", "<b>hi</b> & bye"],
            ["<script>alert(1)</script>", '" onmouseover="alert(1)'],
        )
    if "csv" in lo:
        return (["a,b,c\n1,2,3", '"x,y",z'], ["=cmd|'/C calc'!A0"])
    if "json" in lo:
        return (['{"a":1,"b":"ok"}', "[]"], ["{bad"])
    if "pattern" in lo or "regex" in lo or lo == "re":
        return (["hello", "abc_123"], ["(a+)+$"])
    if "name" in lo:
        return (
            ["Dr. Ahmed Ali", "Prof. Sara M.", "  simple_name  "],
            ["<img src=x onerror=alert(1)>", "a" * 80],
        )
    if lo in {"n", "num", "count", "limit", "max", "min", "port", "index", "idx", "size"} or lo.endswith("_count"):
        return ([0, 1, 5, 42], [-1, 1000000])
    if lo in {"flag", "strict", "enabled", "debug", "escape"} or lo.startswith(("is_", "has_", "allow_")):
        return ([True, False], [])
    if lo in {"items", "arr", "list", "rows", "values", "lines", "tokens"}:
        return ([["a", "b"], [], ["1", "2", "3"]], [])
    if lo in {"obj", "data", "record", "row", "cfg", "config", "meta", "dict"}:
        return ([{"id": 1, "name": "test"}, {}], [])
    return (["hello world", "alpha_123", ""], ["<script>alert(1)</script>", "a' OR '1'='1"])


def _generate_cases(
    fn_name: str,
    params: list[str],
    custom_cases: dict[str, list[dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    if custom_cases and fn_name in custom_cases:
        out: list[dict[str, Any]] = []
        for item in custom_cases[fn_name]:
            if isinstance(item, dict) and isinstance(item.get("args"), list):
                out.append(
                    {
                        "kind": "adversarial" if item.get("kind") == "adversarial" else "benign",
                        "args": item["args"],
                    }
                )
        return out

    if not params:
        return [{"kind": "benign", "args": []}]
    if len(params) > 4:
        return []

    pools = [_param_values(p) for p in params]
    benign_lists = [p[0] for p in pools]
    adv_lists = [p[1] for p in pools]

    cases: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(kind: str, args: list[Any]) -> None:
        key = kind + ":" + _preview(args)
        if key not in seen:
            seen.add(key)
            cases.append({"kind": kind, "args": args})

    if len(params) == 1:
        for v in benign_lists[0][:_MAX_CASES_PER_FN]:
            _add("benign", [v])
    else:
        max_len = max(len(lst) for lst in benign_lists)
        for i in range(max_len):
            if sum(1 for c in cases if c["kind"] == "benign") >= _MAX_CASES_PER_FN:
                break
            args = [lst[min(i, len(lst) - 1)] for lst in benign_lists]
            _add("benign", args)
        for j, p_name in enumerate(params):
            if any(k in p_name.lower() for k in ("table", "name", "key", "path", "url")):
                for v in benign_lists[j]:
                    if sum(1 for c in cases if c["kind"] == "benign") >= _MAX_CASES_PER_FN:
                        break
                    args = [lst[0] for lst in benign_lists]
                    args[j] = v
                    _add("benign", args)

    for j, avs in enumerate(adv_lists):
        for av in avs:
            if sum(1 for c in cases if c["kind"] == "adversarial") >= _MAX_ADV_CASES_PER_FN:
                break
            args = [lst[0] for lst in benign_lists]
            args[j] = av
            _add("adversarial", args)

    return cases


def _compare_pair(
    fn_name: str,
    cases: list[dict[str, Any]],
    orig_outcomes: list[dict[str, Any]],
    pat_outcomes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int, int, int]:
    mismatches: list[dict[str, Any]] = []
    benign_run = 0
    adv_run = 0
    non_trivial = 0

    for case, o_res, p_res in zip(cases, orig_outcomes, pat_outcomes, strict=False):
        kind = case["kind"]
        if kind == "adversarial":
            adv_run += 1
            if p_res.get("timeout") and not o_res.get("timeout"):
                mismatches.append(
                    {
                        "function": fn_name,
                        "kind": kind,
                        "reason": "patched_timeout_possible_redos",
                        "args": case["args"],
                        "original": o_res,
                        "patched": p_res,
                    }
                )
            continue

        benign_run += 1
        if p_res.get("timeout") and not o_res.get("timeout"):
            mismatches.append(
                {
                    "function": fn_name,
                    "kind": kind,
                    "reason": "patched_timeout",
                    "args": case["args"],
                    "original": o_res,
                    "patched": p_res,
                }
            )
            continue
        if o_res.get("ok") and not p_res.get("ok"):
            mismatches.append(
                {
                    "function": fn_name,
                    "kind": kind,
                    "reason": "patched_raised_on_benign",
                    "args": case["args"],
                    "original": o_res.get("value"),
                    "patched": {"error": p_res.get("error")},
                }
            )
            continue
        if not o_res.get("ok") and p_res.get("ok"):
            mismatches.append(
                {
                    "function": fn_name,
                    "kind": kind,
                    "reason": "original_raised_patched_returned",
                    "args": case["args"],
                    "original": {"error": o_res.get("error")},
                    "patched": p_res.get("value"),
                }
            )
            continue
        if not o_res.get("ok") and not p_res.get("ok"):
            continue

        o_canon = json.dumps(o_res.get("value"), sort_keys=True, ensure_ascii=False, default=str)
        p_canon = json.dumps(p_res.get("value"), sort_keys=True, ensure_ascii=False, default=str)
        if o_canon != p_canon:
            mismatches.append(
                {
                    "function": fn_name,
                    "kind": kind,
                    "reason": "output_mismatch",
                    "args": case["args"],
                    "original": o_res.get("value"),
                    "patched": p_res.get("value"),
                }
            )
        elif _is_non_trivial(o_res.get("value")):
            non_trivial += 1

    return mismatches, benign_run, adv_run, non_trivial


# ---------------- Python extractor & isolated runner ----------------

def _py_extract_functions(source: str) -> tuple[dict[str, dict[str, Any]], str | None]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return {}, f"python_syntax_error: {exc}"

    out: dict[str, dict[str, Any]] = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        if node.name.startswith("__") and node.name.endswith("__"):
            continue
        seg = ast.get_source_segment(source, node)
        if not seg:
            continue
        out[node.name] = {
            "node": node,
            "source": seg,
            "norm_ast": ast.dump(node, include_attributes=False),
        }
    return out, None


def _py_check_function_purity(node: ast.FunctionDef) -> tuple[bool, str, list[str]]:
    if node.decorator_list:
        return False, "decorated_function", []
    if node.args.vararg or node.args.kwarg or node.args.kwonlyargs:
        return False, "unsupported_signature", []
    params = [a.arg for a in getattr(node.args, "posonlyargs", [])] + [a.arg for a in node.args.args]
    if len(params) > 4:
        return False, "too_many_params", []

    bound: set[str] = set(params)
    loads: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, (ast.Yield, ast.YieldFrom, ast.Await)):
            return False, "generator_or_async", []
        if isinstance(sub, (ast.Global, ast.Nonlocal)):
            return False, "mutates_outer_scope", []
        if isinstance(sub, ast.Attribute):
            if sub.attr.startswith("__"):
                return False, f"forbidden_dunder:{sub.attr}", []
            if sub.attr in _PY_FORBIDDEN_ATTRS:
                return False, f"forbidden_attr:{sub.attr}", []
        if isinstance(sub, ast.Name):
            if isinstance(sub.ctx, ast.Load):
                loads.add(sub.id)
            else:
                bound.add(sub.id)
        elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if sub is not node:
                bound.add(sub.name)
        elif isinstance(sub, ast.ExceptHandler) and isinstance(sub.name, str):
            bound.add(sub.name)

    for nm in sorted(loads):
        if nm in _PY_FORBIDDEN_NAMES:
            return False, f"forbidden_name:{nm}", []

    safe_globals = set(dir(builtins)) | set(_PY_SAFE_MODULES) | {"urllib"}
    external = sorted((loads - bound) - safe_globals)
    if external:
        return False, f"external_ref:{','.join(external[:3])}", []

    return True, "", params


_PY_HARNESS = r'''
import builtins, importlib, json, math, sys, types

payload = json.loads(sys.stdin.read())
SAFE_MODS = payload["safe_mods"]
ALLOW_BUILTINS = (
    "abs", "all", "any", "bool", "bytes", "chr", "dict", "divmod", "enumerate",
    "filter", "float", "frozenset", "int", "isinstance", "len", "list", "map",
    "max", "min", "ord", "pow", "range", "repr", "reversed", "round", "set",
    "slice", "sorted", "str", "sum", "tuple", "zip",
    "Exception", "ValueError", "TypeError", "KeyError", "IndexError",
    "RuntimeError", "ZeroDivisionError", "AttributeError", "NameError",
)

def make_env():
    safe_b = {k: getattr(builtins, k) for k in ALLOW_BUILTINS if hasattr(builtins, k)}
    env = {"__builtins__": safe_b}
    for m in SAFE_MODS:
        env[m] = importlib.import_module(m)
    import urllib.parse as _up
    env["urllib"] = types.SimpleNamespace(parse=_up)
    return env

def norm(v):
    if v is None or isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, float):
        if math.isnan(v): return "__NaN__"
        if math.isinf(v): return "__Inf__" if v > 0 else "__-Inf__"
        return v
    if isinstance(v, (list, tuple)):
        return [norm(x) for x in v]
    if isinstance(v, set):
        return sorted([norm(x) for x in v], key=lambda x: json.dumps(x, sort_keys=True, default=str))
    if isinstance(v, dict):
        return {str(k): norm(val) for k, val in sorted(v.items(), key=lambda kv: str(kv[0]))}
    if isinstance(v, bytes):
        return {"__bytes__": v.hex()}
    return repr(v)

def run_one(src, fn_name, cases):
    env = make_env()
    try:
        exec(compile(src, "<diff>", "exec"), env, env)
    except Exception as exc:
        return [{"ok": False, "error": f"load:{type(exc).__name__}: {exc}"} for _ in cases]
    fn = env.get(fn_name)
    if not callable(fn):
        return [{"ok": False, "error": "missing_callable"} for _ in cases]
    out = []
    for c in cases:
        try:
            res = fn(*c["args"])
            out.append({"ok": True, "value": norm(res)})
        except Exception as exc:
            out.append({"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]})
    return out

report = {}
for item in payload["items"]:
    fn = item["name"]
    report[fn] = {
        "orig": run_one(item["orig_src"], fn, item["cases"]),
        "pat": run_one(item["pat_src"], fn, item["cases"]),
    }
sys.stdout.write(json.dumps(report, ensure_ascii=False))
'''


def _run_python_differential(
    original_text: str,
    patched_text: str,
    *,
    custom_cases: dict[str, list[dict[str, Any]]] | None,
    timeout_sec: float,
) -> DifferentialResult:
    res = DifferentialResult(status="skipped", language="python")
    orig_fns, o_err = _py_extract_functions(original_text)
    pat_fns, p_err = _py_extract_functions(patched_text)
    if o_err or p_err:
        res.status = "skipped"
        res.notes.append(o_err or p_err or "parse_error")
        return res

    changed: list[str] = []
    for name in sorted(set(orig_fns.keys()) & set(pat_fns.keys())):
        if orig_fns[name]["norm_ast"] != pat_fns[name]["norm_ast"]:
            changed.append(name)
    res.changed_functions = changed
    if not changed:
        res.notes.append("no_changed_top_level_python_functions")
        return res

    items: list[dict[str, Any]] = []
    for name in changed[:_MAX_CHANGED_FNS]:
        o_ok, o_why, o_params = _py_check_function_purity(orig_fns[name]["node"])
        p_ok, p_why, p_params = _py_check_function_purity(pat_fns[name]["node"])
        if not o_ok:
            res.skipped_functions[name] = f"orig:{o_why}"
            continue
        if not p_ok:
            res.skipped_functions[name] = f"pat:{p_why}"
            continue
        if len(o_params) != len(p_params):
            res.skipped_functions[name] = "arity_changed"
            continue
        cases = _generate_cases(name, o_params, custom_cases=custom_cases)
        if not cases:
            res.skipped_functions[name] = "no_generated_cases"
            continue
        items.append(
            {
                "name": name,
                "orig_src": orig_fns[name]["source"],
                "pat_src": pat_fns[name]["source"],
                "cases": cases,
            }
        )

    if not items:
        res.notes.append("no_pure_changed_python_functions")
        return res

    payload = json.dumps({"safe_mods": list(_PY_SAFE_MODULES), "items": items}, ensure_ascii=False)
    with tempfile.TemporaryDirectory(prefix="ig_diff_py_") as tmp:
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-c", _PY_HARNESS],
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=tmp,
                timeout=timeout_sec,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            res.status = "mismatch"
            res.mismatches.append(
                {
                    "function": items[0]["name"],
                    "kind": "benign",
                    "reason": "harness_timeout",
                    "args": [],
                    "original": None,
                    "patched": f"timeout>{timeout_sec}s",
                }
            )
            return res
        except OSError as exc:
            res.status = "error"
            res.notes.append(f"python_exec_error:{exc}")
            return res

    if proc.returncode != 0 or not proc.stdout.strip():
        res.status = "error"
        res.notes.append(f"python_harness_rc={proc.returncode}:{(proc.stderr or '')[:300]}")
        return res

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        res.status = "error"
        res.notes.append(f"python_harness_bad_json:{exc}")
        return res

    for item in items:
        fn = item["name"]
        entry = data.get(fn)
        if not isinstance(entry, dict):
            res.skipped_functions[fn] = "missing_output"
            continue
        res.tested_functions.append(fn)
        mm, b_run, a_run, nt = _compare_pair(fn, item["cases"], entry.get("orig", []), entry.get("pat", []))
        res.mismatches.extend(mm)
        res.benign_cases_run += b_run
        res.adversarial_cases_run += a_run
        res.non_trivial_matches += nt

    if res.mismatches:
        res.status = "mismatch"
    elif res.tested_functions:
        res.status = "passed"
    else:
        res.status = "skipped"
    return res


# ---------------- JS / TS extractor & Node vm runner ----------------

def _js_strip_for_scan(source: str) -> str:
    """Replace comments/strings/template-bodies/regex-bodies with spaces (preserving length & newlines)."""
    n = len(source)
    out = list(source)
    i = 0
    prev_sig = ""
    prev_word_chars: list[str] = []
    tpl_brace_stack: list[int] = []

    def _blank(idx: int) -> None:
        if out[idx] not in ("\n", "\r"):
            out[idx] = " "

    def _scan_word_reset() -> str:
        w = "".join(prev_word_chars)
        prev_word_chars.clear()
        return w

    while i < n:
        ch = source[i]
        nx = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nx == "/":
            _blank(i)
            _blank(i + 1)
            i += 2
            while i < n and source[i] != "\n":
                _blank(i)
                i += 1
            continue

        if ch == "/" and nx == "*":
            _blank(i)
            _blank(i + 1)
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    _blank(i)
                    _blank(i + 1)
                    i += 2
                    break
                _blank(i)
                i += 1
            continue

        if ch in ("'", '"'):
            q = ch
            _scan_word_reset()
            _blank(i)
            i += 1
            while i < n:
                c = source[i]
                _blank(i)
                if c == "\\" and i + 1 < n:
                    _blank(i + 1)
                    i += 2
                    continue
                if c == q:
                    i += 1
                    break
                i += 1
            prev_sig = q
            continue

        if ch == "`" or (ch == "}" and tpl_brace_stack and tpl_brace_stack[-1] == 0):
            if ch == "`":
                _scan_word_reset()
            else:
                tpl_brace_stack.pop()
            _blank(i)
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    _blank(i)
                    _blank(i + 1)
                    i += 2
                    continue
                if c == "$" and i + 1 < n and source[i + 1] == "{":
                    _blank(i)
                    _blank(i + 1)
                    i += 2
                    tpl_brace_stack.append(0)
                    prev_sig = "{"
                    break
                _blank(i)
                if c == "`":
                    i += 1
                    prev_sig = "`"
                    break
                i += 1
            continue

        if ch == "/":
            pw = "".join(prev_word_chars)
            is_regex = (prev_sig == "" or prev_sig in _JS_REGEX_PREFIX_CHARS or pw in _JS_REGEX_PREFIX_KEYWORDS)
            if is_regex:
                _scan_word_reset()
                _blank(i)
                i += 1
                in_cc = False
                while i < n:
                    c = source[i]
                    if c == "\n":
                        break
                    _blank(i)
                    if c == "\\" and i + 1 < n:
                        _blank(i + 1)
                        i += 2
                        continue
                    if c == "[":
                        in_cc = True
                    elif c == "]":
                        in_cc = False
                    elif c == "/" and not in_cc:
                        i += 1
                        while i < n and source[i].isalpha():
                            _blank(i)
                            i += 1
                        break
                    i += 1
                prev_sig = "/"
                continue

        if tpl_brace_stack:
            if ch == "{":
                tpl_brace_stack[-1] += 1
            elif ch == "}":
                tpl_brace_stack[-1] -= 1

        if ch.isalnum() or ch in "_$":
            prev_word_chars.append(ch)
            prev_sig = ch
        elif not ch.isspace():
            _scan_word_reset()
            prev_sig = ch
        i += 1

    return "".join(out)


def _js_find_matching_brace(masked: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _js_extract_functions(source: str) -> dict[str, dict[str, Any]]:
    masked = _js_strip_for_scan(source)
    out: dict[str, dict[str, Any]] = {}

    for pat in (_JS_FUNC_DECL_RE, _JS_VAR_FN_RE):
        for m in pat.finditer(masked):
            name = m.group("name")
            if name in out:
                continue
            if m.group("async") or m.group("star"):
                out[name] = {"skip": "async_or_generator"}
                continue
            open_idx = masked.find("{", m.start(), m.end())
            if open_idx == -1:
                continue
            decl_start = m.start()
            while decl_start < open_idx and source[decl_start] in ";}\n\r\t ":
                decl_start += 1
            if masked[:decl_start].count("{") != masked[:decl_start].count("}"):
                continue
            close_idx = _js_find_matching_brace(masked, open_idx)
            if close_idx == -1:
                continue
            raw_params = (
                m.group("params")
                if "params" in m.groupdict()
                else (m.group("p1") or m.group("p2") or m.group("p3") or "")
            )
            params = _parse_simple_params(raw_params)
            if params is None:
                out[name] = {"skip": "unsupported_params"}
                continue
            if len(params) > 4:
                out[name] = {"skip": "too_many_params"}
                continue

            raw_seg = source[decl_start : close_idx + 1].strip()
            raw_seg = re.sub(r"^export\s+(?:default\s+)?", "", raw_seg)
            body_masked = masked[open_idx : close_idx + 1]
            norm_ws = re.sub(r"\s+", " ", source[open_idx : close_idx + 1]).strip()
            out[name] = {
                "name": name,
                "params": params,
                "source": raw_seg,
                "body_masked": body_masked,
                "norm_sig": raw_params.strip() + "||" + norm_ws,
            }
    return out


def _js_check_purity(fn_info: dict[str, Any]) -> tuple[bool, str]:
    if "skip" in fn_info:
        return False, str(fn_info["skip"])
    bm = fn_info["body_masked"]
    hit = _JS_FORBIDDEN_ID_RE.search(bm)
    if hit:
        return False, f"forbidden_id:{hit.group(0)}"
    chit = _JS_FORBIDDEN_CALL_RE.search(bm)
    if chit:
        return False, f"forbidden_call:{chit.group(0).strip()}"
    return True, ""


_JS_HARNESS = r'''
const vm = require('vm');
const fs = require('fs');

const raw = fs.readFileSync(0, 'utf8');
const payload = JSON.parse(raw);
const caseTimeout = Math.max(200, Math.min(2000, Number(payload.case_timeout_ms || 1000)));

function norm(v, depth) {
  if (depth > 8) return '[depth]';
  if (v === undefined) return '__undefined__';
  if (v === null) return null;
  const t = typeof v;
  if (t === 'boolean' || t === 'string') return v;
  if (t === 'number') {
    if (Number.isNaN(v)) return '__NaN__';
    if (!Number.isFinite(v)) return v > 0 ? '__Inf__' : '__-Inf__';
    return Object.is(v, -0) ? 0 : v;
  }
  if (t === 'bigint') return { __bigint__: v.toString() };
  if (v instanceof RegExp) return { __regexp__: v.toString() };
  if (v instanceof Date) return { __date__: Number.isNaN(v.getTime()) ? 'Invalid' : v.toISOString() };
  if (Array.isArray(v)) return v.map((x) => norm(x, depth + 1));
  if (t === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      out[k] = norm(v[k], depth + 1);
    }
    return out;
  }
  return String(v);
}

function isTimeoutErr(err) {
  const msg = String((err && err.message) || err || '');
  return err && (err.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' || /timed out/i.test(msg));
}

function runOne(src, fnName, cases) {
  const ctxObj = Object.create(null);
  ctxObj.URL = URL;
  ctxObj.URLSearchParams = URLSearchParams;
  const ctx = vm.createContext(ctxObj, {
    codeGeneration: { strings: false, wasm: false },
  });
  try {
    vm.runInContext(src + '\nglobalThis_fn = (typeof ' + fnName + ' === "function") ? ' + fnName + ' : null;', ctx, { timeout: caseTimeout });
  } catch (err) {
    const te = isTimeoutErr(err);
    return cases.map(() => ({ ok: false, timeout: !!te, error: ('load:' + String(err)).slice(0, 300) }));
  }
  const fn = ctxObj.globalThis_fn;
  if (typeof fn !== 'function') {
    return cases.map(() => ({ ok: false, error: 'missing_callable' }));
  }
  const out = [];
  for (const c of cases) {
    ctxObj.__ig_args = c.args;
    try {
      const val = vm.runInContext('globalThis_fn.apply(null, __ig_args)', ctx, { timeout: caseTimeout });
      out.push({ ok: true, value: norm(val, 0) });
    } catch (err) {
      out.push({ ok: false, timeout: !!isTimeoutErr(err), error: String((err && err.name ? err.name + ': ' : '') + (err && err.message ? err.message : err)).slice(0, 300) });
    }
  }
  return out;
}

const report = {};
for (const item of payload.items) {
  report[item.name] = {
    orig: runOne(item.orig_src, item.name, item.cases),
    pat: runOne(item.pat_src, item.name, item.cases),
  };
}
process.stdout.write(JSON.stringify(report));
'''


def _run_js_differential(
    original_text: str,
    patched_text: str,
    *,
    lang: str,
    custom_cases: dict[str, list[dict[str, Any]]] | None,
    timeout_sec: float,
) -> DifferentialResult:
    res = DifferentialResult(status="skipped", language=lang)
    node_bin = shutil.which("node")
    if not node_bin:
        res.notes.append("node_unavailable")
        return res

    if lang == "typescript":
        res.notes.append("typescript_differential_not_enabled")
        return res

    orig_fns = _js_extract_functions(original_text)
    pat_fns = _js_extract_functions(patched_text)

    changed: list[str] = []
    for name in sorted(set(orig_fns.keys()) & set(pat_fns.keys())):
        o_info = orig_fns[name]
        p_info = pat_fns[name]
        if "skip" in o_info or "skip" in p_info:
            res.skipped_functions[name] = str(o_info.get("skip") or p_info.get("skip"))
            continue
        if o_info["norm_sig"] != p_info["norm_sig"]:
            changed.append(name)

    res.changed_functions = changed
    if not changed:
        res.notes.append("no_changed_top_level_js_functions")
        return res

    items: list[dict[str, Any]] = []
    for name in changed[:_MAX_CHANGED_FNS]:
        o_ok, o_why = _js_check_purity(orig_fns[name])
        p_ok, p_why = _js_check_purity(pat_fns[name])
        if not o_ok:
            res.skipped_functions[name] = f"orig:{o_why}"
            continue
        if not p_ok:
            res.skipped_functions[name] = f"pat:{p_why}"
            continue
        if len(orig_fns[name]["params"]) != len(pat_fns[name]["params"]):
            res.skipped_functions[name] = "arity_changed"
            continue
        cases = _generate_cases(name, orig_fns[name]["params"], custom_cases=custom_cases)
        if not cases:
            res.skipped_functions[name] = "no_generated_cases"
            continue
        items.append(
            {
                "name": name,
                "orig_src": orig_fns[name]["source"],
                "pat_src": pat_fns[name]["source"],
                "cases": cases,
            }
        )

    if not items:
        res.notes.append("no_pure_changed_js_functions")
        return res

    payload = json.dumps(
        {
            "case_timeout_ms": int(min(2000, max(250, timeout_sec * 350))),
            "items": items,
        },
        ensure_ascii=False,
    )
    with tempfile.TemporaryDirectory(prefix="ig_diff_js_") as tmp:
        try:
            proc = subprocess.run(
                [node_bin, "-e", _JS_HARNESS],
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=tmp,
                timeout=max(timeout_sec, len(items) * 2.5 + 2.0),
                shell=False,
            )
        except subprocess.TimeoutExpired:
            res.status = "mismatch"
            res.mismatches.append(
                {
                    "function": items[0]["name"],
                    "kind": "benign",
                    "reason": "harness_timeout",
                    "args": [],
                    "original": None,
                    "patched": f"timeout>{timeout_sec}s",
                }
            )
            return res
        except OSError as exc:
            res.status = "error"
            res.notes.append(f"node_exec_error:{exc}")
            return res

    if proc.returncode != 0 or not proc.stdout.strip():
        res.status = "error"
        res.notes.append(f"node_harness_rc={proc.returncode}:{(proc.stderr or '')[:300]}")
        return res

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        res.status = "error"
        res.notes.append(f"node_harness_bad_json:{exc}")
        return res

    for item in items:
        fn = item["name"]
        entry = data.get(fn)
        if not isinstance(entry, dict):
            res.skipped_functions[fn] = "missing_output"
            continue
        res.tested_functions.append(fn)
        mm, b_run, a_run, nt = _compare_pair(fn, item["cases"], entry.get("orig", []), entry.get("pat", []))
        res.mismatches.extend(mm)
        res.benign_cases_run += b_run
        res.adversarial_cases_run += a_run
        res.non_trivial_matches += nt

    if res.mismatches:
        res.status = "mismatch"
    elif res.tested_functions:
        res.status = "passed"
    else:
        res.status = "skipped"
    return res


def run_differential_check(
    original_text: str,
    patched_text: str,
    language: str,
    *,
    file_path: str = "",
    custom_cases: dict[str, list[dict[str, Any]]] | None = None,
    timeout_sec: float | None = None,
) -> DifferentialResult:
    """Compare pure changed functions between original and patched source safely."""
    lang = _normalize_lang(language, file_path)
    if not diff_test_enabled():
        return DifferentialResult(status="skipped", language=lang, notes=["disabled_by_env"])
    if original_text == patched_text:
        return DifferentialResult(status="skipped", language=lang, notes=["no_change"])

    t_out = diff_test_timeout_sec() if timeout_sec is None else max(1.0, min(float(timeout_sec), 30.0))
    try:
        if lang == "python":
            return _run_python_differential(
                original_text, patched_text, custom_cases=custom_cases, timeout_sec=t_out
            )
        if lang in {"javascript", "typescript"}:
            return _run_js_differential(
                original_text, patched_text, lang=lang, custom_cases=custom_cases, timeout_sec=t_out
            )
        return DifferentialResult(
            status="skipped", language=lang, notes=[f"unsupported_language:{lang or 'unknown'}"]
        )
    except Exception as exc:
        return DifferentialResult(
            status="error", language=lang, notes=[f"unexpected_error:{type(exc).__name__}:{exc}"]
        )
