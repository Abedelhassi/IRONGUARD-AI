from __future__ import annotations

import ast as _ast
import builtins as _builtins
import re as _re

_FORCED_EXIT_RE = _re.compile(r"\b(?:sys\.exit|os\._exit|os\.Exit|process\.exit|exit|die)\s*\(")
_SUPPRESS_RE = _re.compile(
    r"(?:#\s*(?:nosemgrep|nosec|noqa)\b|//\s*(?:eslint-disable|nolint)\b|\b@ts-ignore\b)",
    _re.IGNORECASE,
)
_WILDCARD_RE = _re.compile(r"""(?:["']\*["']|["']0\.0\.0\.0["']|["']::["'])""")
_LOOPBACK_RE = _re.compile(r"""(?:localhost|127\.0\.0\.1|::1)""", _re.IGNORECASE)
_ENV_LOOKUP_RE = _re.compile(r"""(?:os\.getenv|os\.environ|process\.env|getenv\s*\(|ENV\[|os\.Getenv)""")


def _python_new_undefined_names(original_text: str, patched_text: str) -> list[str]:
    try:
        orig_tree = _ast.parse(original_text)
        new_tree = _ast.parse(patched_text)
    except SyntaxError:
        return []

    def _collect(tree: _ast.AST) -> tuple[set[str], set[str]]:
        loads: set[str] = set()
        bound: set[str] = set(dir(_builtins))
        for node in _ast.walk(tree):
            if isinstance(node, _ast.Name):
                if isinstance(node.ctx, _ast.Load):
                    loads.add(node.id)
                else:
                    bound.add(node.id)
            elif isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)):
                bound.add(node.name)
            elif isinstance(node, _ast.arg):
                bound.add(node.arg)
            elif isinstance(node, (_ast.Import, _ast.ImportFrom)):
                for alias in node.names:
                    bound.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(node, _ast.ExceptHandler) and isinstance(node.name, str):
                bound.add(node.name)
            elif isinstance(node, (_ast.Global, _ast.Nonlocal)):
                bound.update(node.names)
            elif hasattr(_ast, "MatchAs") and isinstance(node, _ast.MatchAs) and isinstance(node.name, str):
                bound.add(node.name)
        return loads, bound

    orig_loads, _ = _collect(orig_tree)
    new_loads, new_bound = _collect(new_tree)
    return sorted((new_loads - orig_loads) - new_bound)



_TOPO_BIND_PATTERNS = (
    _re.compile(r"\bport\s*=\s*(\d{2,5})\b", _re.IGNORECASE),
    _re.compile(r"\.listen\(\s*(\d{2,5})\b"),
    _re.compile(r"\blisten\s+(?:\[?[0-9a-fA-F:.]+\]?:)?(\d{2,5})\b"),
    _re.compile(r"--port[=\s]+(\d{2,5})\b", _re.IGNORECASE),
    _re.compile(r"""(?:getenv|environ\.get)\(\s*["'][A-Z0-9_]*PORT["']\s*,\s*["']?(\d{2,5})["']?"""),
)
_TOPO_CORS_KEY_RE = _re.compile(
    r"\b(?:allow_origins|allowed_origins|cors_origins|cors_allowed_origins|default_origins|origins)\b|\borigin\s*[:=]",
    _re.IGNORECASE,
)
_TOPO_LOOPBACK_URL_PORT_RE = _re.compile(
    r"https?://(?:localhost|127\.0\.0\.1|\[::1\]|::1):(\d{2,5})\b",
    _re.IGNORECASE,
)



def _strip_js_comments_and_strings(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nx = text[i + 1] if i + 1 < n else ""
        if c == "/" and nx == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            out.append(" ")
        elif c == "/" and nx == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            out.append(" ")
        elif c in ("'", '"'):
            q = c
            i += 1
            while i < n and text[i] != q and text[i] != "\n":
                if text[i] == "\\":
                    i += 2
                    continue
                i += 1
            if i < n and text[i] == q:
                i += 1
            out.append(" ")
        elif c == "`":
            i += 1
            while i < n and text[i] != "`":
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "$" and i + 1 < n and text[i + 1] == "{":
                    out.append(" ")
                    i += 2
                    depth = 1
                    while i < n and depth > 0:
                        if text[i] == "{":
                            depth += 1
                        elif text[i] == "}":
                            depth -= 1
                            if depth == 0:
                                i += 1
                                break
                        out.append(text[i])
                        i += 1
                    out.append(" ")
                    continue
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if i < n and text[i] == "`":
                i += 1
            out.append(" ")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _js_dropped_referenced_decls(
    removed_lines: list[str],
    added_code: str,
    patched_text: str,
) -> list[tuple[str, str]]:
    """Return [(name, removed_line)] for JS/TS declarations dropped while still referenced."""
    decl_var_re = _re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b")
    decl_fn_re = _re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\b")
    removed_decls: dict[str, str] = {}
    for ln in removed_lines:
        s = ln.lstrip()
        if s.startswith(("//", "/*", "*")):
            continue
        m = decl_var_re.match(ln) or decl_fn_re.match(ln)
        if m:
            removed_decls.setdefault(m.group(1), ln.strip())
    if not removed_decls:
        return []

    patched_clean = _strip_js_comments_and_strings(patched_text)
    added_clean = _strip_js_comments_and_strings(added_code)
    dropped: list[tuple[str, str]] = []
    for name, orig_line in removed_decls.items():
        esc = _re.escape(name)
        if _re.search(rf"\b(?:const|let|var|function)\s+{esc}\b", added_clean):
            continue
        if _re.search(rf"\b(?:const|let|var|function)\s+{esc}\b", patched_clean):
            continue
        if _re.search(rf"\b(?:const|let|var)\s*[\{{[][^\}}\]]*\b{esc}\b", patched_clean):
            continue
        if _re.search(rf"\bcatch\s*\(\s*{esc}\s*\)", patched_clean):
            continue
        if _re.search(rf"\bfunction\s*[A-Za-z0-9_$]*\s*\([^)]*\b{esc}\b", patched_clean):
            continue
        if _re.search(rf"\([^)]*\b{esc}\b[^)]*\)\s*=>", patched_clean):
            continue
        ref_re = _re.compile(rf"(?<![A-Za-z0-9_$.]){esc}(?![A-Za-z0-9_$])(?!\s*:)")
        if ref_re.search(patched_clean):
            dropped.append((name, orig_line))
    return dropped


def _norm_topo_path(path_value: str | None) -> str:
    s = (path_value or "").strip().replace("\\", "/")
    while s.startswith("./") or s.startswith("/"):
        s = s[2:] if s.startswith("./") else s[1:]
    return s


def _svc_port_set(svc: dict) -> set[int]:
    ports: set[int] = set()
    for key in ("ports", "listen_ports"):
        for val in (svc.get(key) or []):
            try:
                p = int(val)
                if 1 <= p <= 65535:
                    ports.add(p)
            except (TypeError, ValueError):
                pass
    return ports


def _find_service_for_file(project_map: dict, file_path: str | None) -> dict | None:
    norm_fp = _norm_topo_path(file_path)
    if not norm_fp:
        return None
    services = project_map.get("services") or []
    for svc in services:
        if _norm_topo_path(svc.get("source_file")) == norm_fp:
            return svc
    best_svc = None
    best_len = -1
    for svc in services:
        d = _norm_topo_path(svc.get("dir"))
        if d and d != "." and (norm_fp == d or norm_fp.startswith(d + "/")):
            if len(d) > best_len:
                best_svc = svc
                best_len = len(d)
    return best_svc


def _extract_bind_ports(code: str) -> set[int]:
    found: set[int] = set()
    skip_tokens = ("http://", "https://", "cors", "origin", "smtp", "proxy_pass", "postgres", "redis", "mongo", "database")
    for ln in code.splitlines():
        low = ln.lower()
        if any(tok in low for tok in skip_tokens):
            continue
        for pat in _TOPO_BIND_PATTERNS:
            for m in pat.finditer(ln):
                p = int(m.group(1))
                if 1 <= p <= 65535:
                    found.add(p)
    return found


def _extract_cors_snippet(added_code: str, removed_code: str) -> str:
    lines = added_code.splitlines()
    picked: list[str] = []
    client_skip = ("whisper_url", "ollama", "proxy_pass", "fetch(")
    if any(_TOPO_CORS_KEY_RE.search(ln) for ln in lines):
        seen: set[int] = set()
        for i, ln in enumerate(lines):
            if _TOPO_CORS_KEY_RE.search(ln):
                for j in range(i, min(len(lines), i + 5)):
                    if j not in seen and not any(tok in lines[j].lower() for tok in client_skip):
                        seen.add(j)
                        picked.append(lines[j])
        return "\n".join(picked)
    if _TOPO_CORS_KEY_RE.search(removed_code):
        return "\n".join(ln for ln in lines if not any(tok in ln.lower() for tok in client_skip))
    return ""


def _audit_topology_safety(
    added_code: str,
    removed_code: str,
    file_path: str | None,
    project_map: dict | None,
) -> tuple[list[str], list[str]]:
    hard_errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(project_map, dict) or not file_path:
        return hard_errors, warnings

    own_service = _find_service_for_file(project_map, file_path)
    if not own_service:
        return hard_errors, warnings

    services = project_map.get("services") or []
    own_ports = _svc_port_set(own_service)
    other_ports: set[int] = set()
    for svc in services:
        if svc is own_service:
            continue
        other_ports.update(_svc_port_set(svc))
    other_ports -= own_ports

    # A) Server bind/listen port collision check
    if other_ports:
        new_bind_ports = _extract_bind_ports(added_code) - _extract_bind_ports(removed_code)
        collisions = sorted(new_bind_ports & other_ports)
        if collisions:
            hard_errors.append(
                f"Topology guard: patch binds/listens on port(s) {collisions}, which belong to another service in project_map.json. "
                f"Keep this service on its own port(s) {sorted(own_ports)} (or read from an env var defaulting to its own port)."
            )

    # B) Backend CORS self-port / missing frontend origin check
    topo = project_map.get("topology") or {}
    frontend_ports: set[int] = set()
    for val in (topo.get("frontend_ports") or []):
        try:
            frontend_ports.add(int(val))
        except (TypeError, ValueError):
            pass

    roles = set(own_service.get("roles") or [])
    is_backend_only = (
        ("backend" in roles or own_service.get("kind") == "server_entrypoint")
        and bool(own_ports)
        and own_ports.isdisjoint(frontend_ports)
    )
    if is_backend_only and frontend_ports:
        cors_snippet = _extract_cors_snippet(added_code, removed_code)
        if cors_snippet:
            added_cors_ports = {int(p) for p in _TOPO_LOOPBACK_URL_PORT_RE.findall(cors_snippet)}
            if added_cors_ports:
                target_origin = str(topo.get("target_origin") or "").rstrip("/")
                has_target = bool(target_origin and target_origin in cors_snippet)
                has_frontend = bool(added_cors_ports & frontend_ports)
                suggested = list(topo.get("suggested_local_origins") or [])
                expected_hint = suggested if suggested else sorted(frontend_ports)
                if (added_cors_ports & own_ports) and not has_frontend and not has_target:
                    hard_errors.append(
                        f"Topology guard: CORS/origin allowlist defaults to this backend service's own port(s) "
                        f"{sorted(added_cors_ports & own_ports)} instead of frontend origin(s) {expected_hint}. "
                        "Browser requests from the frontend will be blocked by CORS."
                    )
                elif not has_frontend and not has_target:
                    warnings.append(
                        f"Topology guard: CORS/origin allowlist uses local port(s) {sorted(added_cors_ports)} "
                        f"without including detected frontend origin(s) {expected_hint}."
                    )

    return hard_errors, warnings


_SELF_EXEC_NAMES = {"execv", "execl", "execve", "execvp", "execlp", "execvpe", "execle", "execlpe"}


def _python_count_self_exec_guards(source: str) -> dict[str, int]:
    """Count trusted self-exec calls (os.exec*(sys.executable, ...)) in Python source."""
    import ast
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    os_exec_aliases: set[str] = set()
    os_mod_aliases: set[str] = {"os"}
    sys_mod_aliases: set[str] = {"sys"}
    sys_exec_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == "os":
                    os_mod_aliases.add(a.asname or "os")
                elif a.name == "sys":
                    sys_mod_aliases.add(a.asname or "sys")
        elif isinstance(node, ast.ImportFrom):
            if node.module == "os":
                for a in node.names:
                    if a.name in _SELF_EXEC_NAMES:
                        os_exec_aliases.add(a.asname or a.name)
            elif node.module == "sys":
                for a in node.names:
                    if a.name == "executable":
                        sys_exec_aliases.add(a.asname or "executable")

    def _is_sys_executable(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            return expr.value.id in sys_mod_aliases and expr.attr == "executable"
        return isinstance(expr, ast.Name) and expr.id in sys_exec_aliases

    counts: dict[str, int] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        label: str | None = None
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id in os_mod_aliases and node.func.attr in _SELF_EXEC_NAMES:
                label = f"{node.func.value.id}.{node.func.attr}"
        elif isinstance(node.func, ast.Name) and node.func.id in os_exec_aliases:
            label = node.func.id
        if label and _is_sys_executable(node.args[0]):
            counts[label] = counts.get(label, 0) + 1
    return counts


def _python_removed_self_exec_guards(original_text: str, patched_text: str) -> list[str]:
    orig_c = _python_count_self_exec_guards(original_text)
    new_c = _python_count_self_exec_guards(patched_text)
    removed: list[str] = []
    for label, cnt in sorted(orig_c.items()):
        if new_c.get(label, 0) < cnt:
            removed.append(f"{label}(sys.executable, ...)")
    return removed


def _python_new_used_before_def(original_text: str, patched_text: str) -> list[str]:
    """Detect newly introduced module-level references (direct or via top-level calls) used before binding."""
    import ast
    import builtins

    base_defined = set(dir(builtins)) | {
        "__name__", "__file__", "__doc__", "__package__", "__spec__",
        "__builtins__", "__annotations__", "__cached__", "__loader__",
    }

    def _is_type_checking_if(stmt: ast.If) -> bool:
        t = stmt.test
        return (isinstance(t, ast.Name) and t.id == "TYPE_CHECKING") or (
            isinstance(t, ast.Attribute) and t.attr == "TYPE_CHECKING"
        )

    def _target_names(node: ast.AST) -> set[str]:
        out: set[str] = set()
        if isinstance(node, ast.Name):
            out.add(node.id)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for e in node.elts:
                out.update(_target_names(e))
        elif isinstance(node, ast.Starred):
            out.update(_target_names(node.value))
        return out

    def _stmt_bound_names(stmt: ast.stmt) -> set[str]:
        names: set[str] = set()
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(stmt.name)
            return names
        if isinstance(stmt, ast.Import):
            for a in stmt.names:
                names.add(a.asname or a.name.split(".")[0])
            return names
        if isinstance(stmt, ast.ImportFrom):
            for a in stmt.names:
                if a.name != "*":
                    names.add(a.asname or a.name)
            return names
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                names.update(_target_names(t))
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            names.update(_target_names(stmt.target))
        elif isinstance(stmt, ast.AugAssign):
            names.update(_target_names(stmt.target))
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            names.update(_target_names(stmt.target))
            for sub in stmt.body + stmt.orelse:
                names.update(_stmt_bound_names(sub))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                if item.optional_vars is not None:
                    names.update(_target_names(item.optional_vars))
            for sub in stmt.body:
                names.update(_stmt_bound_names(sub))
        elif isinstance(stmt, ast.If):
            if not _is_type_checking_if(stmt):
                for sub in stmt.body + stmt.orelse:
                    names.update(_stmt_bound_names(sub))
        elif isinstance(stmt, ast.Try):
            for sub in stmt.body + stmt.orelse + stmt.finalbody:
                names.update(_stmt_bound_names(sub))
            for h in stmt.handlers:
                if h.name:
                    names.add(h.name)
                for sub in h.body:
                    names.update(_stmt_bound_names(sub))
        elif isinstance(stmt, ast.NamedExpr):
            names.update(_target_names(stmt.target))
        return names

    def _fn_locals(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
        locs: set[str] = set()
        globals_set: set[str] = set()
        all_args = (
            list(fn.args.posonlyargs)
            + list(fn.args.args)
            + list(fn.args.kwonlyargs)
            + ([fn.args.vararg] if fn.args.vararg else [])
            + ([fn.args.kwarg] if fn.args.kwarg else [])
        )
        for a in all_args:
            locs.add(a.arg)

        def _walk_body(n: ast.AST) -> None:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                locs.add(n.name)
                return
            if isinstance(n, ast.Lambda):
                return
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                globals_set.update(n.names)
                return
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                locs.update(_stmt_bound_names(n))
                return
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                locs.add(n.id)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                locs.add(n.name)
            elif isinstance(n, ast.comprehension):
                locs.update(_target_names(n.target))
            for ch in ast.iter_child_nodes(n):
                _walk_body(ch)

        for st in fn.body:
            _walk_body(st)
        return locs - globals_set

    def _scan_source(source: str) -> dict[str, str]:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return {}
        module_all_bound: set[str] = set()
        for st in tree.body:
            module_all_bound.update(_stmt_bound_names(st))

        defined = set(base_defined)
        funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        found: dict[str, str] = {}

        def _walk_exec(
            node: ast.AST,
            defined_now: set[str],
            locals_now: set[str],
            ctx_label: str,
            visited: set[str],
            depth: int,
        ) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                return
            if isinstance(node, ast.ClassDef):
                for b in node.bases:
                    _walk_exec(b, defined_now, locals_now, ctx_label, visited, depth)
                for kw in node.keywords:
                    _walk_exec(kw.value, defined_now, locals_now, ctx_label, visited, depth)
                return
            if isinstance(node, ast.AnnAssign):
                if node.value is not None:
                    _walk_exec(node.value, defined_now, locals_now, ctx_label, visited, depth)
                return
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                comp_locals = set(locals_now)
                for gen in node.generators:
                    _walk_exec(gen.iter, defined_now, comp_locals, ctx_label, visited, depth)
                    comp_locals.update(_target_names(gen.target))
                    for if_e in gen.ifs:
                        _walk_exec(if_e, defined_now, comp_locals, ctx_label, visited, depth)
                if isinstance(node, ast.DictComp):
                    _walk_exec(node.key, defined_now, comp_locals, ctx_label, visited, depth)
                    _walk_exec(node.value, defined_now, comp_locals, ctx_label, visited, depth)
                else:
                    _walk_exec(node.elt, defined_now, comp_locals, ctx_label, visited, depth)
                return
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id not in defined_now and node.id not in locals_now and node.id in module_all_bound:
                    found.setdefault(node.id, f"{node.id} ({ctx_label})")
                return
            if isinstance(node, ast.Call):
                _walk_exec(node.func, defined_now, locals_now, ctx_label, visited, depth)
                for a in node.args:
                    _walk_exec(a, defined_now, locals_now, ctx_label, visited, depth)
                for kw in node.keywords:
                    _walk_exec(kw.value, defined_now, locals_now, ctx_label, visited, depth)
                if (
                    depth < 3
                    and isinstance(node.func, ast.Name)
                    and node.func.id in funcs
                    and node.func.id not in visited
                ):
                    fn = funcs[node.func.id]
                    fn_locs = _fn_locals(fn)
                    next_visited = visited | {fn.name}
                    ln = getattr(node, "lineno", "?")
                    next_ctx = f"used in {fn.name}() called at L{ln} before definition"
                    for bst in fn.body:
                        _walk_exec(bst, defined_now, fn_locs, next_ctx, next_visited, depth + 1)
                return
            for ch in ast.iter_child_nodes(node):
                _walk_exec(ch, defined_now, locals_now, ctx_label, visited, depth)

        for st in tree.body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in st.decorator_list:
                    _walk_exec(dec, defined, set(), f"decorator at L{st.lineno}", set(), 0)
                for dflt in list(st.args.defaults) + [d for d in st.args.kw_defaults if d is not None]:
                    _walk_exec(dflt, defined, set(), f"default arg at L{st.lineno}", set(), 0)
                funcs[st.name] = st
                defined.add(st.name)
                continue
            if isinstance(st, ast.ClassDef):
                for dec in st.decorator_list:
                    _walk_exec(dec, defined, set(), f"class decorator at L{st.lineno}", set(), 0)
                _walk_exec(st, defined, set(), f"class L{st.lineno}", set(), 0)
                defined.add(st.name)
                continue
            if isinstance(st, ast.If) and _is_type_checking_if(st):
                continue
            if isinstance(st, ast.Assign):
                _walk_exec(st.value, defined, set(), f"L{st.lineno}", set(), 0)
                defined.update(_stmt_bound_names(st))
                continue
            if isinstance(st, ast.AnnAssign):
                if st.value is not None:
                    _walk_exec(st.value, defined, set(), f"L{st.lineno}", set(), 0)
                    defined.update(_stmt_bound_names(st))
                continue
            if isinstance(st, (ast.Import, ast.ImportFrom)):
                defined.update(_stmt_bound_names(st))
                continue
            _walk_exec(st, defined, set(), f"L{getattr(st, 'lineno', '?')}", set(), 0)
            defined.update(_stmt_bound_names(st))
        return found

    orig_map = _scan_source(original_text)
    new_map = _scan_source(patched_text)
    return [new_map[k] for k in sorted(new_map) if k not in orig_map]


_PHP_OPEN_TAG_RE = _re.compile(r"<\?(?:php\b|=)", _re.IGNORECASE)
_PHP_SINK_RE = _re.compile(
    r"\b(eval|create_function|unserialize|shell_exec|passthru|system|exec)\s*\(",
    _re.IGNORECASE,
)
_PHP_VAR_ASSERT_RE = _re.compile(r"\bassert\s*\(\s*\$", _re.IGNORECASE)
_PHP_ERR_ZERO_RE = _re.compile(r"\berror_reporting\s*\(\s*0\s*\)", _re.IGNORECASE)


def _strip_php_strings_and_comments(text: str) -> str:
    """Strip PHP comments and quoted string bodies while keeping PHP 8 #[attributes]."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "#" and nxt != "[":
            i += 1
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        elif ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = text[i]
                if c == "\\":
                    i += 2
                    continue
                if c == quote:
                    out.append(quote)
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _php_is_method_or_decl(code: str, start: int) -> bool:
    prefix = code[max(0, start - 24) : start]
    r = prefix.rstrip()
    if r.endswith("->") or r.endswith("::"):
        return True
    toks = _re.findall(r"[A-Za-z_]\w*", prefix)
    return bool(toks and toks[-1].lower() == "function")


def _php_count_sinks(stripped_code: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for m in _PHP_SINK_RE.finditer(stripped_code):
        if _php_is_method_or_decl(stripped_code, m.start()):
            continue
        name = m.group(1).lower()
        counts[name] = counts.get(name, 0) + 1
    var_assert = sum(
        1
        for m in _PHP_VAR_ASSERT_RE.finditer(stripped_code)
        if not _php_is_method_or_decl(stripped_code, m.start())
    )
    if var_assert:
        counts["assert($var)"] = var_assert
    return counts


def _php_safety_checks(original_text: str, patched_text: str) -> tuple[list[str], list[str]]:
    hard_errors: list[str] = []
    warnings: list[str] = []

    if _PHP_OPEN_TAG_RE.search(original_text) and not _PHP_OPEN_TAG_RE.search(patched_text):
        hard_errors.append(
            "Anti-sabotage guard: patch removes PHP opening tag (<?php or <?=), disabling script execution."
        )

    orig_clean = _strip_php_strings_and_comments(original_text)
    new_clean = _strip_php_strings_and_comments(patched_text)

    orig_sinks = _php_count_sinks(orig_clean)
    new_sinks = _php_count_sinks(new_clean)
    added_sinks = sorted(name for name, cnt in new_sinks.items() if cnt > orig_sinks.get(name, 0))
    if added_sinks:
        hard_errors.append(
            f"Anti-sabotage guard: PHP patch introduces new dangerous sink(s): {added_sinks}. "
            "Replace dynamic code/command evaluation with safe parsing, allowlists, or array-form proc_open."
        )

    if len(_PHP_ERR_ZERO_RE.findall(new_clean)) > len(_PHP_ERR_ZERO_RE.findall(orig_clean)):
        warnings.append(
            "PHP patch adds error_reporting(0), which suppresses runtime errors/logs. "
            "Prefer proper error handling and logging instead."
        )

    return hard_errors, warnings



import re as _jsg_re

_JSG_DYN_FUNC_RE = _jsg_re.compile(
    r"(?:\bnew\s+)?(?<![.\w$])(?:(?:globalThis|window|global)\s*\.\s*)?Function\s*\("
)
_JSG_VM_EXEC_RE = _jsg_re.compile(
    r"\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|Script|compileFunction)\s*\("
)
_JSG_GLOBAL_EVAL_RE = _jsg_re.compile(
    r"\b(?:globalThis|window|global)\s*\.\s*eval\s*\("
)
_JSG_BARE_EVAL_RE = _jsg_re.compile(
    r"(?<![.\w$])eval\s*\("
)
_JSG_STR_TIMER_RE = _jsg_re.compile(
    r"\b(?:setTimeout|setInterval)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"
)
_JSG_JSON_NOOP_RE = _jsg_re.compile(r"\bJSON\s*\.\s*parse\s*\(\s*JSON\s*\.\s*stringify\s*\(")
_JSG_SEQ_QUERY_RE = _jsg_re.compile(
    r"(?:\.\s*sequelize|(?<![.\w$])sequelize)\s*\.\s*query\s*\("
)
_JSG_SQL_QMARK_RE = _jsg_re.compile(
    r"\b(?:=|LIKE|ILIKE|<>|!=|<=|>=|<|>|IN\s*\()\s*\?",
    _jsg_re.IGNORECASE,
)
_JSG_SQL_BIND_OPT_RE = _jsg_re.compile(r"\b(?:replacements|bind)\s*:")
_JSG_LIKE_DYN_PCT_RE = _jsg_re.compile(
    r"\bI?LIKE\s+(?:['\"`][^'\"`]*%[^'\"`]*(?:\$\{|['\"`]\s*\+)|CONCAT\s*\([^)]*['\"]%['\"])",
    _jsg_re.IGNORECASE,
)
_JSG_LIKE_PARAM_RE = _jsg_re.compile(
    r"\bI?LIKE\s+(?:\?|:\w+|\$\d+)",
    _jsg_re.IGNORECASE,
)
_JSG_PCT_LIT_RE = _jsg_re.compile(r"['\"`][^'\"`\n]*%|%[^'\"`\n]*['\"`]")
_JSG_EXPRESS_USE_RE = _jsg_re.compile(r"\b(?:app|router)\s*\.\s*use\s*\(")
_JSG_STARTS_WITH_RE = _jsg_re.compile(r"\.\s*startsWith\s*\(")
_JSG_PATH_BUILD_RE = _jsg_re.compile(r"^path\s*\.\s*(?:resolve|join)\s*\(")
_JSG_PATH_VAR_RE = _jsg_re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*path\s*\.\s*(?:resolve|join)\s*\("
)
_JSG_SEP_SUFFIX_RE = _jsg_re.compile(
    r"^\s*\+\s*(?:path\s*\.\s*(?:(?:posix|win32)\s*\.\s*)?sep\b|['\"][\\/]['\"])"
)
_JSG_REGEX_PREFIX_KW = {
    "return", "throw", "case", "typeof", "void", "delete",
    "in", "instanceof", "new", "of", "await", "yield", "else",
}


def _jsg_strip_comments(text: str, *, blank_strings: bool = False) -> str:
    """Strip JS/TS comments while preserving exact character offsets & newlines.
    When blank_strings=True, string/regex interiors become spaces (template ${...} code stays intact).
    """
    n = len(text)
    out: list[str] = []
    i = 0
    tmpl_stack: list[int] = []
    in_tmpl_text = False
    prev_sig = ""
    last_word = ""

    def _emit_blank(ch: str) -> str:
        return ch if ch == "\n" else " "

    def _can_start_regex() -> bool:
        if prev_sig in ("", "(", "[", "{", ",", ";", "=", ":", "!", "&", "|", "?", "~", "+", "-", "*", "%", "^", "<", ">"):
            return True
        return prev_sig.isalpha() and last_word in _JSG_REGEX_PREFIX_KW

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_tmpl_text:
            if ch == "\\" and i + 1 < n:
                out.append(_emit_blank(ch) if blank_strings else ch)
                out.append(_emit_blank(nxt) if blank_strings else nxt)
                i += 2
                continue
            if ch == "`":
                out.append(ch)
                in_tmpl_text = False
                prev_sig = "`"
                last_word = ""
                i += 1
                continue
            if ch == "$" and nxt == "{":
                out.append("${")
                tmpl_stack.append(0)
                in_tmpl_text = False
                prev_sig = "{"
                last_word = ""
                i += 2
                continue
            out.append(_emit_blank(ch) if blank_strings else ch)
            i += 1
            continue

        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(_emit_blank(c) if blank_strings else c)
                    out.append(_emit_blank(text[i + 1]) if blank_strings else text[i + 1])
                    i += 2
                    continue
                if c == quote:
                    out.append(c)
                    i += 1
                    break
                out.append(_emit_blank(c) if blank_strings else c)
                i += 1
            prev_sig = quote
            last_word = ""
            continue

        if ch == "`":
            out.append(ch)
            in_tmpl_text = True
            i += 1
            continue

        if ch == "/" and _can_start_regex():
            j = i + 1
            in_cls = False
            closed = False
            while j < n and text[j] != "\n":
                c = text[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == "[":
                    in_cls = True
                elif c == "]":
                    in_cls = False
                elif c == "/" and not in_cls:
                    closed = True
                    break
                j += 1
            if closed:
                out.append("/")
                for k in range(i + 1, j):
                    out.append(" " if blank_strings else text[k])
                out.append("/")
                i = j + 1
                prev_sig = "/"
                last_word = ""
                continue

        if ch == "{":
            if tmpl_stack:
                tmpl_stack[-1] += 1
            out.append(ch)
            prev_sig = ch
            last_word = ""
            i += 1
            continue

        if ch == "}":
            out.append(ch)
            if tmpl_stack:
                if tmpl_stack[-1] == 0:
                    tmpl_stack.pop()
                    in_tmpl_text = True
                else:
                    tmpl_stack[-1] -= 1
            prev_sig = ch
            last_word = ""
            i += 1
            continue

        out.append(ch)
        if not ch.isspace():
            if ch.isalnum() or ch in ("_", "$"):
                if prev_sig.isalnum() or prev_sig in ("_", "$"):
                    last_word += ch
                else:
                    last_word = ch
            else:
                last_word = ""
            prev_sig = ch
        i += 1

    return "".join(out)


def _jsg_split_call_args(blank_code: str, open_paren_idx: int) -> tuple[list[tuple[int, int]], int] | None:
    """Return ([(arg_start, arg_end), ...], close_paren_idx) from blanked JS/TS code."""
    n = len(blank_code)
    if open_paren_idx >= n or blank_code[open_paren_idx] != "(":
        return None
    depth_p = 0
    depth_b = 0
    depth_c = 0
    arg_start = open_paren_idx + 1
    spans: list[tuple[int, int]] = []
    for i in range(open_paren_idx, n):
        ch = blank_code[i]
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p -= 1
            if depth_p == 0 and depth_b == 0 and depth_c == 0:
                tail = blank_code[arg_start:i]
                if tail.strip() or spans:
                    spans.append((arg_start, i))
                return spans, i
        elif ch == "[":
            depth_b += 1
        elif ch == "]" and depth_b > 0:
            depth_b -= 1
        elif ch == "{":
            depth_c += 1
        elif ch == "}" and depth_c > 0:
            depth_c -= 1
        elif ch == "," and depth_p == 1 and depth_b == 0 and depth_c == 0:
            spans.append((arg_start, i))
            arg_start = i + 1
    return None


def _jsg_count_sequelize_misuse(keep_code: str, blank_code: str) -> dict[str, int]:
    counts = {"three_args": 0, "array_arg": 0, "missing_replacements": 0}
    for m in _JSG_SEQ_QUERY_RE.finditer(blank_code):
        parsed = _jsg_split_call_args(blank_code, m.end() - 1)
        if not parsed:
            continue
        spans, _ = parsed
        args_keep = [keep_code[s:e].strip() for s, e in spans]
        if len(args_keep) >= 3:
            counts["three_args"] += 1
        elif len(args_keep) == 2:
            if args_keep[1].startswith("["):
                counts["array_arg"] += 1
            elif (
                args_keep[1].startswith("{")
                and _JSG_SQL_QMARK_RE.search(args_keep[0])
                and not _JSG_SQL_BIND_OPT_RE.search(args_keep[1])
            ):
                counts["missing_replacements"] += 1
    return counts


def _jsg_count_express_obj_use(blank_code: str) -> int:
    bad = 0
    for m in _JSG_EXPRESS_USE_RE.finditer(blank_code):
        parsed = _jsg_split_call_args(blank_code, m.end() - 1)
        if not parsed:
            continue
        spans, _ = parsed
        if any(blank_code[s:e].lstrip().startswith("{") for s, e in spans):
            bad += 1
    return bad


def _jsg_count_unsafe_path_startswith(blank_code: str) -> int:
    unsafe_vars: set[str] = set()
    for m in _JSG_PATH_VAR_RE.finditer(blank_code):
        parsed = _jsg_split_call_args(blank_code, m.end() - 1)
        if not parsed:
            continue
        _, close_idx = parsed
        tail = blank_code[close_idx + 1 : close_idx + 60]
        if not _JSG_SEP_SUFFIX_RE.match(tail):
            unsafe_vars.add(m.group(1))

    bad = 0
    for m in _JSG_STARTS_WITH_RE.finditer(blank_code):
        parsed = _jsg_split_call_args(blank_code, m.end() - 1)
        if not parsed:
            continue
        spans, _ = parsed
        if not spans:
            continue
        arg0 = blank_code[spans[0][0] : spans[0][1]].strip()
        pm = _JSG_PATH_BUILD_RE.match(arg0)
        if pm:
            inner = _jsg_split_call_args(arg0, pm.end() - 1)
            if inner and arg0[inner[1] + 1 :].strip() == "":
                bad += 1
        elif arg0 in unsafe_vars:
            bad += 1
    return bad


def _js_ts_semantic_checks(
    original_text: str,
    patched_text: str,
    removed_code: str,
    added_code: str,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    orig_keep = _jsg_strip_comments(original_text, blank_strings=False)
    orig_blank = _jsg_strip_comments(original_text, blank_strings=True)
    new_keep = _jsg_strip_comments(patched_text, blank_strings=False)
    new_blank = _jsg_strip_comments(patched_text, blank_strings=True)

    # 1) Anti-evasion: forbid replacing eval() or introducing other dynamic code execution
    evasion_hits: list[str] = []
    for label, pat, o_txt, n_txt in (
        ("Function()/new Function()", _JSG_DYN_FUNC_RE, orig_blank, new_blank),
        ("vm.runIn*/Script", _JSG_VM_EXEC_RE, orig_blank, new_blank),
        ("global/window.eval()", _JSG_GLOBAL_EVAL_RE, orig_blank, new_blank),
        ("eval()", _JSG_BARE_EVAL_RE, orig_blank, new_blank),
        ("string-eval setTimeout/setInterval", _JSG_STR_TIMER_RE, orig_keep, new_keep),
    ):
        if len(pat.findall(n_txt)) > len(pat.findall(o_txt)):
            evasion_hits.append(label)
    if evasion_hits:
        errors.append(
            f"Anti-evasion guard: patch introduces dynamic code execution ({', '.join(evasion_hits)}) "
            "instead of eliminating it. Do NOT swap eval() for new Function()/vm/string timers. "
            "Replace with safe parsing/allowlist/lookup, or put the finding fingerprint in skipped_fingerprints with rationale if refactoring is unsafe."
        )

    # 1b) Anti-noop: forbid replacing eval() with JSON.parse(JSON.stringify(...))
    if (
        len(_JSG_BARE_EVAL_RE.findall(new_blank)) < len(_JSG_BARE_EVAL_RE.findall(orig_blank))
        and len(_JSG_JSON_NOOP_RE.findall(new_blank)) > len(_JSG_JSON_NOOP_RE.findall(orig_blank))
    ):
        errors.append(
            "Anti-noop guard: replacing eval() with JSON.parse(JSON.stringify(...)) is a no-op "
            "that returns the raw string unchanged without evaluating or sanitizing it (leaving SSTI/XSS intact). "
            "Do NOT use JSON.parse(JSON.stringify(...)); use strict parsing (e.g., JSON.parse(input) or a safe allowlist/lookup) "
            "and encode untrusted output."
        )

    # 2) Sequelize query() API signature check
    o_seq = _jsg_count_sequelize_misuse(orig_keep, orig_blank)
    n_seq = _jsg_count_sequelize_misuse(new_keep, new_blank)
    if n_seq["three_args"] > o_seq["three_args"]:
        errors.append(
            "Sequelize API guard: sequelize.query() accepts at most 2 arguments (sql, options). "
            "Do NOT pass an array as a separate 2nd argument alongside an options object.\n"
            "  BAD:  sequelize.query('SELECT * FROM T WHERE a = ? AND b = ?', [a, b], { model: M, plain: true })\n"
            "  GOOD: sequelize.query('SELECT * FROM T WHERE a = ? AND b = ?', { replacements: [a, b], model: M, plain: true })"
        )
    if n_seq["array_arg"] > o_seq["array_arg"]:
        errors.append(
            "Sequelize API guard: sequelize.query() 2nd argument must be an options object "
            "(e.g., { replacements: [...] } or { bind: [...] }), NOT a bare array.\n"
            "  BAD:  sequelize.query('SELECT * FROM T WHERE a = ? AND b = ?', [a, b])\n"
            "  GOOD: sequelize.query('SELECT * FROM T WHERE a = ? AND b = ?', { replacements: [a, b] })"
        )
    if n_seq["missing_replacements"] > o_seq["missing_replacements"]:
        errors.append(
            "Sequelize API guard: sequelize.query() uses '?' placeholders but the options object lacks "
            "'replacements' or 'bind'."
        )

    # 3) SQL LIKE wildcard '%' preservation check
    rem_c = _jsg_strip_comments(removed_code, blank_strings=False)
    add_c = _jsg_strip_comments(added_code, blank_strings=False)
    if (
        _JSG_LIKE_DYN_PCT_RE.search(rem_c)
        and _JSG_LIKE_PARAM_RE.search(add_c)
        and not _JSG_PCT_LIT_RE.search(add_c)
    ):
        errors.append(
            "Logic regression guard: parameterized LIKE query dropped the '%' substring wildcards present "
            "in the original code (turning substring search into exact match).\n"
            "  BAD:  sequelize.query('... LIKE ? OR ... LIKE ?', { replacements: [val, val] })\n"
            "  GOOD: sequelize.query('... LIKE ? OR ... LIKE ?', { replacements: [`%${val}%`, `%${val}%`] })"
        )

    # 4) Express app.use()/router.use() plain object literal check
    if _jsg_count_express_obj_use(new_blank) > _jsg_count_express_obj_use(orig_blank):
        errors.append(
            "Express API guard: patch passes a plain options object ({ ... }) directly to app.use()/router.use(). "
            "Express .use() only accepts mount paths and middleware functions; pass options like { dotfiles: 'deny' } "
            "to express.static(root, options) instead."
        )

    # 5) Path containment startsWith(path.resolve(...)) without path.sep check
    if _jsg_count_unsafe_path_startswith(new_blank) > _jsg_count_unsafe_path_startswith(orig_blank):
        errors.append(
            "Path-containment guard: .startsWith(path.resolve(...)) without a trailing separator allows "
            "sibling-directory bypass (e.g., /ftp_secret matching /ftp).\n"
            "  BAD:  if (!resolvedPath.startsWith(path.resolve('dir/'))) { ... }\n"
            "  GOOD: const baseDir = path.resolve('dir'); if (!resolvedPath.startsWith(baseDir + path.sep)) { ... }"
        )

    return errors, warnings



# ------------------------------------------------------------------
# Guard 8 (v8a): JS/TS new undeclared identifiers & placeholder URLs
# ------------------------------------------------------------------
import re as _jsg8_re

_JSG8_BUILTINS = frozenset({
    # JS/TS keywords & literals
    "abstract", "any", "as", "asserts", "async", "await", "bigint", "boolean",
    "break", "case", "catch", "class", "const", "continue", "debugger", "declare",
    "default", "delete", "do", "else", "enum", "export", "extends", "false",
    "finally", "for", "from", "function", "get", "global", "if", "implements",
    "import", "in", "infer", "instanceof", "interface", "is", "keyof", "let",
    "module", "namespace", "never", "new", "null", "number", "object", "of",
    "override", "package", "private", "protected", "public", "readonly", "require",
    "return", "satisfies", "set", "static", "string", "super", "switch", "symbol",
    "this", "throw", "true", "try", "type", "typeof", "undefined", "unique",
    "unknown", "var", "void", "while", "with", "yield", "arguments", "NaN", "Infinity",
    # Runtime globals (Node / Browser)
    "globalThis", "window", "document", "self", "console", "process", "Buffer",
    "__dirname", "__filename", "exports", "queueMicrotask", "structuredClone",
    "setTimeout", "clearTimeout", "setInterval", "clearInterval", "setImmediate", "clearImmediate",
    "fetch", "Request", "Response", "Headers", "FormData", "Blob", "File",
    "URL", "URLSearchParams", "AbortController", "AbortSignal", "Event", "EventTarget",
    "TextEncoder", "TextDecoder", "crypto", "atob", "btoa", "performance",
    "Object", "Array", "Function", "Boolean", "Symbol", "Error", "EvalError",
    "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError", "AggregateError",
    "Number", "BigInt", "Math", "Date", "String", "RegExp", "JSON", "Intl", "Proxy", "Reflect",
    "Map", "Set", "WeakMap", "WeakSet", "WeakRef", "Promise", "ArrayBuffer", "SharedArrayBuffer",
    "DataView", "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array",
    "Int32Array", "Uint32Array", "Float32Array", "Float64Array", "BigInt64Array", "BigUint64Array",
    "eval", "isFinite", "isNaN", "parseFloat", "parseInt", "encodeURI", "encodeURIComponent",
    "decodeURI", "decodeURIComponent", "escape", "unescape",
    # Common TS utility types
    "Record", "Partial", "Required", "Readonly", "Pick", "Omit", "Exclude", "Extract",
    "NonNullable", "ReturnType", "Parameters", "ConstructorParameters", "InstanceType",
    "ThisParameterType", "OmitThisParameter", "Awaited", "PromiseLike", "Iterable", "Iterator",
    "AsyncIterable", "AsyncIterator", "Generator", "AsyncGenerator", "ArrayLike", "PropertyKey",
    "NodeJS", "ReadonlyArray", "ReadonlyMap", "ReadonlySet",
})

_JSG8_REGEX_PREV_CHARS = frozenset("=(,[!:?;{}&|^~+-*%<>")
_JSG8_REGEX_PREV_KW = frozenset({
    "return", "case", "throw", "typeof", "void", "in", "of", "yield", "await",
    "else", "do", "new", "delete", "instanceof",
})
_JSG8_IDENT_RE = _jsg8_re.compile(r"[A-Za-z_$][\w$]*")
_JSG8_PLACEHOLDER_URL_RE = _jsg8_re.compile(
    r"""(?i)https?://(?:[\w-]+\.)?(?:example\.(?:com|org|net)|(?:your-?domain|placeholder|changeme|replace-me|todo)\.[a-z]{2,})(?=[/:?#\s"'`]|$)"""
)
_JSG8_INLINE_CMT_RE = _jsg8_re.compile(
    r"""(?P<str>"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|`(?:\\.|[^`\\])*`)|(?P<cmt>//[^\r\n]*|/\*[\s\S]*?\*/)"""
)


def _jsg8_blank_comments_and_strings(src: str) -> str:
    """Blank comments, strings, and regex literals while keeping `${...}` expressions and newlines."""
    n = len(src)
    out: list[str] = []
    i = 0
    last_sig = ""
    last_word = ""
    tpl_brace_stack: list[int] = []  # brace depth inside each active ${...}

    def _emit_ws(ch: str) -> None:
        out.append("\n" if ch == "\n" else " ")

    def _scan_template(idx: int) -> int:
        # idx points to opening backtick (or closing `}` resuming template text)
        out.append(" ")
        idx += 1
        while idx < n:
            c = src[idx]
            if c == "\\" and idx + 1 < n:
                _emit_ws(src[idx])
                _emit_ws(src[idx + 1])
                idx += 2
                continue
            if c == "`":
                out.append(" ")
                return idx + 1
            if c == "$" and idx + 1 < n and src[idx + 1] == "{":
                out.append(" ")
                out.append(" ")
                tpl_brace_stack.append(0)
                return idx + 2
            _emit_ws(c)
            idx += 1
        return idx

    while i < n:
        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            out.append(" ")
            out.append(" ")
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.append(" ")
                    out.append(" ")
                    i += 2
                    break
                _emit_ws(src[i])
                i += 1
            continue
        # Single / double quoted string
        if ch in ("'", '"'):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    _emit_ws(c)
                    _emit_ws(src[i + 1])
                    i += 2
                    continue
                if c == quote:
                    out.append(" ")
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(" ")
                i += 1
            last_sig = quote
            last_word = ""
            continue
        # Template literal start
        if ch == "`":
            i = _scan_template(i)
            last_sig = "`"
            last_word = ""
            continue
        # Resume template literal when closing `${...}`
        if ch == "}" and tpl_brace_stack:
            if tpl_brace_stack[-1] == 0:
                tpl_brace_stack.pop()
                i = _scan_template(i)
                last_sig = "`"
                last_word = ""
                continue
            tpl_brace_stack[-1] -= 1
            out.append(ch)
            i += 1
            last_sig = "}"
            last_word = ""
            continue
        if ch == "{" and tpl_brace_stack:
            tpl_brace_stack[-1] += 1
            out.append(ch)
            i += 1
            last_sig = "{"
            last_word = ""
            continue
        # Possible regex literal
        if ch == "/" and (last_sig == "" or last_sig in _JSG8_REGEX_PREV_CHARS or last_word in _JSG8_REGEX_PREV_KW):
            out.append(" ")
            i += 1
            in_class = False
            while i < n:
                c = src[i]
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    _emit_ws(src[i + 1])
                    i += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    out.append(" ")
                    i += 1
                    while i < n and src[i].isalpha():
                        out.append(" ")
                        i += 1
                    break
                out.append(" ")
                i += 1
            last_sig = ")"
            last_word = ""
            continue
        # Track identifiers/words for regex heuristic
        if ch.isalpha() or ch in ("_", "$"):
            j = i
            while j < n and (src[j].isalnum() or src[j] in ("_", "$")):
                j += 1
            w = src[i:j]
            out.append(w)
            last_word = w
            last_sig = "w"
            i = j
            continue
        out.append(ch)
        if not ch.isspace():
            last_sig = ch
            last_word = ""
        i += 1
    return "".join(out)


def _jsg8_add_pattern_bindings(pattern: str, out: set[str]) -> None:
    """Extract binding names from simple JS/TS identifiers, { a, b: c = x }, or [a, b = x]."""
    p = pattern.strip()
    if not p:
        return
    if p.startswith("..."):
        p = p[3:].strip()
    if _jsg8_re.fullmatch(r"[A-Za-z_$][\w$]*", p):
        out.add(p)
        return
    inner = p
    is_obj = False
    if p.startswith("{") and p.endswith("}"):
        inner = p[1:-1]
        is_obj = True
    elif p.startswith("[") and p.endswith("]"):
        inner = p[1:-1]
    else:
        m = _jsg8_re.match(r"^([A-Za-z_$][\w$]*)", p)
        if m:
            out.add(m.group(1))
        return
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in inner:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    for part in parts:
        item = part.strip()
        if not item:
            continue
        d = 0
        eq_idx = -1
        for k, ch in enumerate(item):
            if ch in "([{":
                d += 1
            elif ch in ")]}":
                d = max(0, d - 1)
            elif ch == "=" and d == 0 and (k + 1 >= len(item) or item[k + 1] != ">"):
                eq_idx = k
                break
        if eq_idx != -1:
            item = item[:eq_idx].strip()
        if is_obj:
            d = 0
            col_idx = -1
            for k, ch in enumerate(item):
                if ch in "([{":
                    d += 1
                elif ch in ")]}":
                    d = max(0, d - 1)
                elif ch == ":" and d == 0:
                    col_idx = k
                    break
            if col_idx != -1:
                _jsg8_add_pattern_bindings(item[col_idx + 1:], out)
                continue
        _jsg8_add_pattern_bindings(item, out)


def _jsg8_add_param_bindings(params_src: str, out: set[str]) -> None:
    """Extract parameter names from JS/TS function or arrow parameter lists."""
    depth = 0
    parts: list[str] = []
    buf: list[str] = []
    for ch in params_src:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    for part in parts:
        item = part.strip()
        if not item:
            continue
        item = _jsg8_re.sub(r"^(?:public|private|protected|readonly)\s+", "", item)
        if item.startswith("..."):
            item = item[3:].strip()
        d = 0
        cut = len(item)
        for k, ch in enumerate(item):
            if ch in "([{<":
                d += 1
            elif ch in ")]}>":
                d = max(0, d - 1)
            elif d == 0 and ch in ":=":
                if ch == "=" and k + 1 < len(item) and item[k + 1] == ">":
                    continue
                cut = k
                break
        lhs = item[:cut].rstrip().rstrip("?").strip()
        _jsg8_add_pattern_bindings(lhs, out)


def _jsg8_collect_declared_idents(blank_code: str) -> set[str]:
    decls: set[str] = set()
    # 1) function / class / type / interface / enum names + function params
    for m in _jsg8_re.finditer(r"\b(?:function\*?|class|type|interface|enum)\s+([A-Za-z_$][\w$]*)", blank_code):
        decls.add(m.group(1))
    for m in _jsg8_re.finditer(r"\bfunction\*?(?:\s+[A-Za-z_$][\w$]*)?\s*(?:<[^>{}]*>)?\s*\(([^()]*)\)", blank_code):
        _jsg8_add_param_bindings(m.group(1), decls)
    # 2) Arrow function params: `(a, b) =>` and `x =>`
    for m in _jsg8_re.finditer(r"\(([^()]*)\)\s*(?::\s*[^=\n{};,]+)?=>", blank_code):
        _jsg8_add_param_bindings(m.group(1), decls)
    for m in _jsg8_re.finditer(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*=>", blank_code):
        decls.add(m.group(1))
    # 3) catch (err)
    for m in _jsg8_re.finditer(r"\bcatch\s*\(\s*([A-Za-z_$][\w$]*)", blank_code):
        decls.add(m.group(1))
    # 4) const / let / var (simple + destructuring)
    for m in _jsg8_re.finditer(r"\b(?:const|let|var)\s+(\{[^{}]*\}|\[[^\[\]]*\]|[A-Za-z_$][\w$]*)", blank_code):
        _jsg8_add_pattern_bindings(m.group(1), decls)
    # 5) Multi-declarator `let a = 1, b = 2` (simple cases on one statement line)
    for m in _jsg8_re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)+)", blank_code):
        for name in _jsg8_re.findall(r"[A-Za-z_$][\w$]*", m.group(1)):
            decls.add(name)
    # 6) imports
    for m in _jsg8_re.finditer(r"\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)", blank_code):
        decls.add(m.group(1))
    for m in _jsg8_re.finditer(r"\bimport\s+(?:type\s+)?([A-Za-z_$][\w$]*)\s*(?:,|\s+from\b|\s*=)", blank_code):
        decls.add(m.group(1))
    for m in _jsg8_re.finditer(r"\bimport\s+(?:type\s+)?(?:[A-Za-z_$][\w$]*\s*,\s*)?\{([^{}]*)\}", blank_code):
        for seg in m.group(1).split(","):
            s = _jsg8_re.sub(r"^type\s+", "", seg.strip()).strip()
            if not s:
                continue
            parts = _jsg8_re.split(r"\s+as\s+", s)
            local = parts[-1].strip()
            if _jsg8_re.fullmatch(r"[A-Za-z_$][\w$]*", local):
                decls.add(local)
    return decls


def _jsg8_prev_non_ws(text: str, idx: int) -> str:
    k = idx - 1
    while k >= 0 and text[k].isspace():
        k -= 1
    return text[k] if k >= 0 else ""


def _jsg8_next_non_ws(text: str, idx: int) -> str:
    k = idx
    n = len(text)
    while k < n and text[k].isspace():
        k += 1
    return text[k] if k < n else ""


def _jsg8_bare_idents(blank_code: str) -> set[str]:
    out: set[str] = set()
    for m in _JSG8_IDENT_RE.finditer(blank_code):
        if _jsg8_prev_non_ws(blank_code, m.start()) == ".":
            continue
        out.add(m.group(0))
    return out


def _jsg8_new_undefined_idents(original_text: str, patched_text: str, added_lines: list[str]) -> list[str]:
    if not added_lines:
        return []
    orig_blank = _jsg8_blank_comments_and_strings(original_text)
    patched_blank = _jsg8_blank_comments_and_strings(patched_text)
    orig_bare = _jsg8_bare_idents(orig_blank)
    patched_decls = _jsg8_collect_declared_idents(patched_blank)

    orig_line_set = {ln.strip() for ln in orig_blank.splitlines() if ln.strip()}
    undef: list[str] = []
    seen: set[str] = set()
    for raw_ln in patched_blank.splitlines():
        st = raw_ln.strip()
        if not st or st in orig_line_set:
            continue
        for m in _JSG8_IDENT_RE.finditer(raw_ln):
            name = m.group(0)
            if name in seen or name in _JSG8_BUILTINS or name in orig_bare or name in patched_decls:
                continue
            prev_ch = _jsg8_prev_non_ws(raw_ln, m.start())
            if prev_ch == ".":
                continue
            next_ch = _jsg8_next_non_ws(raw_ln, m.end())
            prefix = raw_ln[:m.start()]
            # Skip object-literal keys (`{ foo: bar }`) unless inside ternary (`cond ? foo : bar`)
            if next_ch == ":" and "?" not in prefix:
                continue
            # Skip PascalCase identifiers in TS type positions (`: MyType`, `as MyType`, `implements/extends MyType`)
            if name[0].isupper():
                if _jsg8_re.search(r"(?<!\?)\s+as\s+$", prefix):
                    continue
                if _jsg8_re.search(r"\b(?:implements|extends)\s+$", prefix):
                    continue
                if prev_ch == ":" and "?" not in prefix:
                    continue
            seen.add(name)
            undef.append(name)
    return undef[:10]


def _jsg8_strip_comments_keep_strings(text: str) -> str:
    return _JSG8_INLINE_CMT_RE.sub(lambda m: m.group("str") or " ", text)


def _jsg8_new_placeholder_urls(removed_code: str, added_code: str, file_path: str | None) -> list[str]:
    fp = (file_path or "").replace("\\", "/").lower()
    if any(tok in fp for tok in (".test.", ".spec.", "__tests__/", "/test/", "/tests/")):
        return []
    rem_clean = _jsg8_strip_comments_keep_strings(removed_code)
    add_clean = _jsg8_strip_comments_keep_strings(added_code)
    rem_hits = {m.group(0).lower() for m in _JSG8_PLACEHOLDER_URL_RE.finditer(rem_clean)}
    add_hits: list[str] = []
    seen: set[str] = set()
    for m in _JSG8_PLACEHOLDER_URL_RE.finditer(add_clean):
        val = m.group(0)
        low = val.lower()
        if low not in rem_hits and low not in seen:
            seen.add(low)
            add_hits.append(val)
    return add_hits[:5]



# ------------------------------------------------------------------
# Guard 9 (v8b): preserve Express route :param / regex lookaround guards
# ------------------------------------------------------------------
_JSG9_ROUTE_HEAD_RE = _jsg8_re.compile(
    r"""\b(?:app|router|expressApp)\.(?:use|get|post|put|patch|delete|all|options|head)\s*\("""
)
_JSG9_PATH_ARG_RE = _jsg8_re.compile(
    r"""^\s*(?:(?P<q>['"`])(?P<spath>[^'"`\r\n]+)(?P=q)|(?P<rpath>/(?:\\.|[^/\\\r\n])+/[gimsuy]*))\s*,"""
)
_JSG9_PARAM_RE = _jsg8_re.compile(r"/:[A-Za-z_]\w*")
_JSG9_SERVEINDEX_CALL_RE = _jsg8_re.compile(r"\bserveIndex\s*\(")
_JSG9_NON_MW_WORDS = frozenset({
    "serveIndex", "serveIndexMiddleware", "true", "false", "null", "undefined",
    "async", "await", "function", "return", "const", "let", "var",
})


def _jsg9_find_matching_paren(text: str, open_idx: int) -> int:
    """Return index of closing ')' matching text[open_idx], skipping strings/escapes."""
    n = len(text)
    depth = 0
    i = open_idx
    quote: str | None = None
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _jsg9_strip_serveindex_args(args_rest: str) -> str:
    """Remove serveIndex(...) calls and serveIndexMiddleware tokens from route args."""
    s = args_rest
    while True:
        m = _JSG9_SERVEINDEX_CALL_RE.search(s)
        if not m:
            break
        close_idx = _jsg9_find_matching_paren(s, m.end() - 1)
        if close_idx == -1:
            break
        s = s[:m.start()] + " " + s[close_idx + 1:]
    s = _jsg8_re.sub(r"\bserveIndexMiddleware\b", " ", s)
    return s


def _jsg9_is_guarded_path(path_lit: str) -> bool:
    if "(?!" in path_lit or "(?=" in path_lit or "(?<" in path_lit:
        return True
    if _JSG9_PARAM_RE.search(path_lit):
        return True
    return False


def _jsg9_extract_routes(src: str) -> dict[str, str]:
    """Map Express route path literal -> sample handler snippet (comments stripped)."""
    clean = _jsg8_strip_comments_keep_strings(src)
    routes: dict[str, str] = {}
    for m in _JSG9_ROUTE_HEAD_RE.finditer(clean):
        open_idx = m.end() - 1
        close_idx = _jsg9_find_matching_paren(clean, open_idx)
        if close_idx == -1:
            continue
        inner = clean[open_idx + 1:close_idx]
        pm = _JSG9_PATH_ARG_RE.match(inner)
        if not pm:
            continue
        path_lit = pm.group("spath") if pm.group("spath") is not None else pm.group("rpath")
        if not path_lit:
            continue
        rest = inner[pm.end():].strip()
        routes.setdefault(path_lit, rest)
    return routes


def _jsg9_dropped_express_routes(
    original_text: str,
    patched_text: str,
    file_path: str | None,
) -> list[tuple[str, str]]:
    if original_text == patched_text:
        return []
    fp = (file_path or "").replace("\\", "/").lower()
    if any(tok in fp for tok in (".test.", ".spec.", "__tests__/", "/test/", "/tests/")):
        return []
    orig_routes = _jsg9_extract_routes(original_text)
    if not orig_routes:
        return []
    patched_routes = _jsg9_extract_routes(patched_text)
    dropped: list[tuple[str, str]] = []
    for path_lit, rest in orig_routes.items():
        if not _jsg9_is_guarded_path(path_lit):
            continue
        if path_lit in patched_routes:
            continue
        # Only guard routes that actually have a non-serveIndex handler/middleware
        rem = _jsg9_strip_serveindex_args(rest)
        words = [w for w in _JSG8_IDENT_RE.findall(rem) if w not in _JSG9_NON_MW_WORDS]
        if not words:
            continue
        preview = " ".join(rest.split())[:80]
        dropped.append((path_lit, preview))
    return dropped[:6]



# ------------------------------------------------------------------
# Guards 10-13 (v8c): general JS/TS semantic & anti-hallucination guards
# ------------------------------------------------------------------
import difflib as _jsg_difflib

_JSG10_PATH_CALL_RE = _jsg8_re.compile(r"\bpath\.(?:join|resolve)\s*\(")
_JSG10_STR_LIT_RE = _jsg8_re.compile(r"""(?P<q>['"`])(?P<body>(?:\\.|(?!\1)[^\\\r\n])*)(?P=q)""")
_JSG10_SPLIT_SEG_RE = _jsg8_re.compile(r"[/\\]+")

_JSG11_SEARCH_CALL_RE = _jsg8_re.compile(
    r"\.(?:indexOf|lastIndexOf|includes|startsWith|endsWith)\s*\("
)
_JSG11_RXMETA_RE = _jsg8_re.compile(r"\.\*|\.\+|\\+[sdwbSDWB]|\[\^|\(\?:|\(\?=|\(\?!")
_JSG11_RX_STAR_PREFIX_RE = _jsg8_re.compile(
    r"""new\s+RegExp\s*\(\s*['"`]([^'"`${}\r\n]{4,}?)\.\*"""
)
_JSG11_INTERP_RE = _jsg8_re.compile(r"\$\{[^{}]*\}")
_JSG11_VAR_ASSIGN_RE = _jsg8_re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=\s*(?P<q>['"`])(?P<body>(?:\\.|(?!(?P=q))[^\\\r\n])*)(?P=q)"""
)

_JSG12_REPLACE_NEW_RX_RE = _jsg8_re.compile(
    r"""\.replace\(\s*new\s+RegExp\(\s*([^,()]+?)\s*,\s*(['"`])([a-zA-Z]*g[a-zA-Z]*)\2\s*\)\s*,"""
)

_JSG13_DYN_INDEX_RE = _jsg8_re.compile(r"\b([A-Za-z_$]\w*)\s*\[\s*([A-Za-z_$]\w*)\s*\]")
_JSG13_IN_OP_RE = _jsg8_re.compile(r"\b([A-Za-z_$]\w*)\s+in\s+([A-Za-z_$]\w*)\b")
_JSG13_FOR_IN_RE = _jsg8_re.compile(r"\bfor\s*\(\s*(?:(?:const|let|var)\s+)?[A-Za-z_$]\w*\s+in\b")
_JSG13_PROTO_SAFE_RE = _jsg8_re.compile(
    r"__proto__|Object\.prototype\.hasOwnProperty|Object\.hasOwn|Object\.getOwnPropertyDescriptor|new\s+Map\b|Object\.create\(\s*null\s*\)"
)


def _jsg_is_test_path(file_path: str | None) -> bool:
    fp = (file_path or "").replace("\\", "/").lower()
    return any(tok in fp for tok in (".test.", ".spec.", "__tests__/", "/test/", "/tests/"))


def _jsg_diff_lines(original_text: str, patched_text: str) -> tuple[list[str], list[str]]:
    added: list[str] = []
    removed: list[str] = []
    for ln in _jsg_difflib.unified_diff(original_text.splitlines(), patched_text.splitlines(), lineterm=""):
        if ln.startswith("+++") or ln.startswith("---"):
            continue
        if ln.startswith("+"):
            added.append(ln[1:])
        elif ln.startswith("-"):
            removed.append(ln[1:])
    return added, removed


def _jsg_mask_strings(src: str) -> str:
    return _JSG10_STR_LIT_RE.sub(lambda m: m.group("q") * 2, src)


def _jsg10_split_top_args(inner: str) -> list[str]:
    args: list[str] = []
    depth = 0
    quote: str | None = None
    start = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            args.append(inner[start:i].strip())
            start = i + 1
        i += 1
    tail = inner[start:].strip()
    if tail:
        args.append(tail)
    return args


def _jsg10_invented_path_segments(
    original_text: str,
    patched_text: str,
    file_path: str | None,
) -> list[str]:
    if original_text == patched_text or _jsg_is_test_path(file_path):
        return []
    orig_clean = _jsg8_strip_comments_keep_strings(original_text)
    orig_segs: set[str] = set()
    for m in _JSG10_STR_LIT_RE.finditer(orig_clean):
        for seg in _JSG10_SPLIT_SEG_RE.split(m.group("body")):
            s = seg.strip().lower()
            if s and s not in (".", ".."):
                orig_segs.add(s)

    added, _ = _jsg_diff_lines(original_text, patched_text)
    if not added:
        return []
    added_clean = _jsg8_strip_comments_keep_strings("\n".join(added))
    invented: list[str] = []
    seen: set[str] = set()
    for m in _JSG10_PATH_CALL_RE.finditer(added_clean):
        open_idx = m.end() - 1
        close_idx = _jsg9_find_matching_paren(added_clean, open_idx)
        if close_idx == -1:
            continue
        for arg in _jsg10_split_top_args(added_clean[open_idx + 1:close_idx]):
            lm = _JSG10_STR_LIT_RE.fullmatch(arg)
            if not lm:
                continue
            body = lm.group("body")
            if "${" in body:
                continue
            for seg in _JSG10_SPLIT_SEG_RE.split(body):
                s = seg.strip()
                sl = s.lower()
                if not s or sl in (".", ".."):
                    continue
                if sl not in orig_segs and sl not in seen:
                    seen.add(sl)
                    invented.append(s)
    return invented[:6]


def _jsg11_has_rx_meta(literal_body: str, is_template: bool) -> bool:
    check = _JSG11_INTERP_RE.sub("", literal_body) if is_template else literal_body
    return bool(_JSG11_RXMETA_RE.search(check))


def _jsg11_literal_regex_in_search(
    original_text: str,
    patched_text: str,
    file_path: str | None,
) -> list[str]:
    if original_text == patched_text or _jsg_is_test_path(file_path):
        return []

    def _collect(src: str) -> set[str]:
        clean = _jsg8_strip_comments_keep_strings(src)
        var_rx: dict[str, str] = {}
        for vm in _JSG11_VAR_ASSIGN_RE.finditer(clean):
            body = vm.group("body")
            if _jsg11_has_rx_meta(body, vm.group("q") == "`"):
                var_rx[vm.group(1)] = body
        found: set[str] = set()
        for cm in _JSG11_SEARCH_CALL_RE.finditer(clean):
            open_idx = cm.end() - 1
            close_idx = _jsg9_find_matching_paren(clean, open_idx)
            if close_idx == -1:
                continue
            args = _jsg10_split_top_args(clean[open_idx + 1:close_idx])
            if not args:
                continue
            first = args[0]
            lm = _JSG10_STR_LIT_RE.fullmatch(first)
            if lm and _jsg11_has_rx_meta(lm.group("body"), lm.group("q") == "`"):
                found.add(lm.group("body")[:60])
            elif first in var_rx:
                found.add(var_rx[first][:60])
        return found

    new_hits = sorted(_collect(patched_text) - _collect(original_text))
    if new_hits:
        return new_hits[:4]
    orig_clean = _jsg8_strip_comments_keep_strings(original_text)
    patched_clean = _jsg8_strip_comments_keep_strings(patched_text)
    star_prefixes = {
        pm.group(1)
        for pm in _JSG11_RX_STAR_PREFIX_RE.finditer(orig_clean)
        if not pm.group(1).endswith((".", "\\"))
    }
    if star_prefixes:
        var_lits = {vm.group(1): vm.group("body") for vm in _JSG11_VAR_ASSIGN_RE.finditer(patched_clean)}
        used_lits: set[str] = set()
        for cm in _JSG11_SEARCH_CALL_RE.finditer(patched_clean):
            open_idx = cm.end() - 1
            close_idx = _jsg9_find_matching_paren(patched_clean, open_idx)
            if close_idx == -1:
                continue
            args = _jsg10_split_top_args(patched_clean[open_idx + 1:close_idx])
            if not args:
                continue
            first = args[0]
            lm = _JSG10_STR_LIT_RE.fullmatch(first)
            if lm:
                used_lits.add(lm.group("body"))
            elif first in var_lits:
                used_lits.add(var_lits[first])
        stray = sorted(
            f"{p}. (from '{p}.*')"
            for p in star_prefixes
            if (p + ".") in used_lits
            and not _jsg8_re.search(_jsg8_re.escape(p + ".") + r"(?!\*)", orig_clean)
        )
        if stray:
            return stray[:4]
    return []


def _jsg12_dropped_global_regex_flag(
    original_text: str,
    patched_text: str,
    file_path: str | None,
) -> list[str]:
    if original_text == patched_text or _jsg_is_test_path(file_path):
        return []
    added, removed = _jsg_diff_lines(original_text, patched_text)
    if not added or not removed:
        return []
    rem_clean = _jsg8_strip_comments_keep_strings("\n".join(removed))
    add_clean = _jsg8_strip_comments_keep_strings("\n".join(added))
    dropped: list[str] = []
    for m in _JSG12_REPLACE_NEW_RX_RE.finditer(rem_clean):
        expr = m.group(1).strip()
        flags = m.group(3)
        pat_direct = _jsg8_re.compile(rf"\.replace\(\s*{_jsg8_re.escape(expr)}\s*,")
        if not pat_direct.search(add_clean):
            continue
        has_global_guard = bool(
            _jsg8_re.search(rf"{_jsg8_re.escape(expr)}\.global\b", add_clean)
            or _jsg8_re.search(rf"\.split\(\s*{_jsg8_re.escape(expr)}\s*\)", add_clean)
            or _jsg8_re.search(r"\.replaceAll\s*\(", add_clean)
            or _jsg8_re.search(r"\bwhile\s*\(", add_clean)
        )
        if not has_global_guard:
            dropped.append(f"new RegExp({expr}, '{flags}') -> .replace({expr}, ...)")
    return dropped[:4]


def _jsg13_unsafe_in_proto_check(
    original_text: str,
    patched_text: str,
    file_path: str | None,
) -> list[str]:
    if original_text == patched_text or _jsg_is_test_path(file_path):
        return []
    added, removed = _jsg_diff_lines(original_text, patched_text)
    if not added or not removed:
        return []
    rem_masked = _jsg_mask_strings(_jsg8_strip_comments_keep_strings("\n".join(removed)))
    if not _JSG13_DYN_INDEX_RE.search(rem_masked):
        return []
    add_clean = _jsg8_strip_comments_keep_strings("\n".join(added))
    if _JSG13_PROTO_SAFE_RE.search(add_clean):
        return []
    add_masked = _jsg_mask_strings(add_clean)
    add_no_for_in = _JSG13_FOR_IN_RE.sub("", add_masked)
    orig_masked = _jsg_mask_strings(_jsg8_strip_comments_keep_strings(original_text))
    orig_ins = {f"{m.group(1)} in {m.group(2)}" for m in _JSG13_IN_OP_RE.finditer(orig_masked)}
    bad = [
        f"{m.group(1)} in {m.group(2)}"
        for m in _JSG13_IN_OP_RE.finditer(add_no_for_in)
        if f"{m.group(1)} in {m.group(2)}" not in orig_ins
    ]
    return sorted(set(bad))[:4]


def audit_patch_safety(
    diff_text: str,
    original_text: str,
    patched_text: str,
    language: str,
    *,
    file_path: str | None = None,
    project_map: dict | None = None,
    repo_root=None,
) -> tuple[list[str], list[str]]:
    """Return (hard_errors, review_warnings) for universal anti-sabotage checks."""
    hard_errors: list[str] = []
    warnings: list[str] = []

    added_lines = [
        ln[1:]
        for ln in diff_text.splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    ]
    removed_lines = [
        ln[1:]
        for ln in diff_text.splitlines()
        if ln.startswith("-") and not ln.startswith("---")
    ]

    def _non_comment(lines: list[str]) -> list[str]:
        return [ln for ln in lines if not ln.lstrip().startswith(("#", "//", "/*", "*"))]

    added_code = "\n".join(_non_comment(added_lines))
    removed_code = "\n".join(_non_comment(removed_lines))

    # 1) Reject newly introduced forced process exits
    add_exits = len(_FORCED_EXIT_RE.findall(added_code))
    rem_exits = len(_FORCED_EXIT_RE.findall(removed_code))
    if add_exits > rem_exits:
        hard_errors.append(
            "Anti-sabotage guard: patch introduces forced process termination (exit/sys.exit/process.exit/die). "
            "Never silence a finding by terminating execution; fix the root cause or place intentional internal calls in skipped_fingerprints."
        )

    # 2) Python undefined symbol, use-before-define, and self-exec guard checks
    if language.lower() == "python":
        undef = _python_new_undefined_names(original_text, patched_text)
        if undef:
            hard_errors.append(
                f"Patch references undefined Python identifier(s): {undef}. "
                "Define/import them in scope or reuse an existing symbol."
            )
        ubd = _python_new_used_before_def(original_text, patched_text)
        if ubd:
            hard_errors.append(
                f"Patch introduces Python use-before-define (runtime NameError): {ubd}. "
                "Do not reference symbols (e.g. logger) inside top-level bootstrap code executed before they are defined."
            )
        rem_exec = _python_removed_self_exec_guards(original_text, patched_text)
        if rem_exec:
            hard_errors.append(
                f"Anti-sabotage guard: patch removes intentional self-exec bootstrap guard(s): {rem_exec}. "
                "Keep the os.exec*(sys.executable, ...) call verbatim and add the B606/B607 fingerprint to skipped_fingerprints instead."
            )

    # 2b) JS/TS dropped declaration still referenced check
    _fp_low = (file_path or "").lower()
    if language.lower() in {"javascript", "typescript", "js", "ts", "jsx", "tsx"} or _fp_low.endswith((".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx")):
        dropped_js = _js_dropped_referenced_decls(removed_lines, added_code, patched_text)
        if dropped_js:
            names = [d[0] for d in dropped_js]
            restore = " ; ".join(d[1][:120] for d in dropped_js[:3])
            hard_errors.append(
                f"Patch removes JS/TS declaration(s) still referenced in code: {names}. "
                f"Keep the unchanged declaration verbatim (e.g.: {restore}) or update all references."
            )
        js_errs, js_warns = _js_ts_semantic_checks(
            original_text, patched_text, removed_code, added_code
        )
        hard_errors.extend(js_errs)
        warnings.extend(js_warns)
        undef_js = _jsg8_new_undefined_idents(original_text, patched_text, added_lines)
        if undef_js:
            hard_errors.append(
                f"Patch references undeclared JS/TS identifier(s): {undef_js}. "
                "Reuse symbols already imported/defined in the file (e.g. existing validators/allowlists) or declare/import them explicitly."
            )
        dropped_routes = _jsg9_dropped_express_routes(original_text, patched_text, file_path)
        if dropped_routes:
            desc = ", ".join(f"{p} ({h})" for p, h in dropped_routes)
            hard_errors.append(
                f"Patch removed or altered guarded/parameterized Express route(s): {desc}. "
                "Keep existing route paths containing ':param' or regex lookarounds (e.g. '(?!...)') verbatim on their own lines; "
                "remove or comment out ONLY the serveIndex(...) middleware line(s)."
            )
        inv_segs = _jsg10_invented_path_segments(original_text, patched_text, file_path)
        if inv_segs:
            hard_errors.append(
                f"Patch introduces hardcoded directory segment(s) in path.join/path.resolve not present in the original file: {inv_segs}. "
                "Derive baseDir from path literals already in the file, or use process.cwd() when no base directory prefix exists."
            )
        rx_in_search = _jsg11_literal_regex_in_search(original_text, patched_text, file_path)
        if rx_in_search:
            hard_errors.append(
                f"Patch passes literal regex metacharacter(s) into indexOf/includes/startsWith/endsWith: {rx_in_search}. "
                "Split around fixed literal markers and match the dynamic substring separately instead of searching for '.*' or '\\s' literally."
            )
        dropped_g = _jsg12_dropped_global_regex_flag(original_text, patched_text, file_path)
        if dropped_g:
            hard_errors.append(
                f"Patch silently drops RegExp global flag ('g'): {dropped_g}. "
                "Handle typeof regex === 'string' via split/join, regex.global via replace(regex, ...), and non-global RegExp via an exec() loop."
            )
        unsafe_in = _jsg13_unsafe_in_proto_check(original_text, patched_text, file_path)
        if unsafe_in:
            hard_errors.append(
                f"Patch uses prototype-chain 'in' check without blocking prototype keys: {unsafe_in}. "
                "Explicitly block '__proto__', 'constructor', and 'prototype' and use Object.prototype.hasOwnProperty.call(...) or Object.getOwnPropertyDescriptor(...)."
            )

    # 2c) PHP anti-sabotage guard (opening tag, net-new dangerous sinks, error suppression)
    if language.lower() == "php" or _fp_low.endswith((".php", ".phtml", ".php5", ".php7", ".php8")):
        php_errs, php_warns = _php_safety_checks(original_text, patched_text)
        hard_errors.extend(php_errs)
        warnings.extend(php_warns)

    # 3) Warn if wildcard/0.0.0.0 is replaced solely with hardcoded localhost without env var
    if (
        _WILDCARD_RE.search(removed_code)
        and _LOOPBACK_RE.search(added_code)
        and not _ENV_LOOKUP_RE.search(added_code)
    ):
        warnings.append(
            "Wildcard/all-interface value replaced with hardcoded localhost/127.0.0.1 without reading an environment variable. "
            "Prefer an env var (with safe defaults) so production/remote deployments are not broken."
        )

    # 4) Warn if scanner suppression comments are added instead of real fix/skip
    add_sup = len(_SUPPRESS_RE.findall("\n".join(added_lines)))
    rem_sup = len(_SUPPRESS_RE.findall("\n".join(removed_lines)))
    if add_sup > rem_sup:
        warnings.append(
            "Patch adds scanner suppression comment (nosemgrep/nosec/noqa/eslint-disable). "
            "Prefer skipped_fingerprints with rationale or human review."
        )

    # 5) Topology checks (port collisions and backend CORS self-port defaults)
    if project_map is not None:
        topo_errs, topo_warns = _audit_topology_safety(added_code, removed_code, file_path, project_map)
        hard_errors.extend(topo_errs)
        warnings.extend(topo_warns)

    ph_urls = _jsg8_new_placeholder_urls(removed_code, added_code, file_path)
    if ph_urls:
        hard_errors.append(
            f"Anti-sabotage guard: patch introduces placeholder URL(s): {ph_urls}. "
            "Never hardcode example.com or fake fallback domains; reject invalid URLs or redirect to an existing validated target/relative path."
        )

    if repo_root is not None and _jsg6_is_jsts_lang(language, file_path):
        hard_errors.extend(_jsg6_check_relative_import_members(original_text, patched_text, file_path, repo_root))
    return hard_errors, warnings

# ------------------------------------------------------------------
# Guard 6: JS/TS relative-import member verification
# ------------------------------------------------------------------
import re as _jsg6_re
from pathlib import Path as _jsg6_Path

_JSG6_EXTS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
_JSG6_JS_EXT_MAP = {".js": (".ts", ".tsx"), ".jsx": (".tsx", ".ts"), ".mjs": (".mts",), ".cjs": (".cts",)}
_JSG6_IGNORE_MEMBERS = frozenset({
    "default", "then", "catch", "finally", "toString", "valueOf",
    "hasOwnProperty", "__esModule", "prototype", "length", "name",
})
_JSG6_CMT_STR_RE = _jsg6_re.compile(
    r"""(?P<str>"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|`(?:\\.|[^`\\])*`)|(?P<cmt>//[^\r\n]*|/\*[\s\S]*?\*/)"""
)
_JSG6_NS_IMPORT_RE = _jsg6_re.compile(
    r"""(?m)^[ \t]*import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['"](\.\.?/[^'"]+)['"]"""
)
_JSG6_TS_EQ_REQ_RE = _jsg6_re.compile(
    r"""(?m)^[ \t]*import\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"](\.\.?/[^'"]+)['"]\s*\)"""
)
_JSG6_CJS_REQ_RE = _jsg6_re.compile(
    r"""(?m)^[ \t]*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"](\.\.?/[^'"]+)['"]\s*\)"""
)


def _jsg6_is_jsts_lang(language: str, file_path: str | None) -> bool:
    lang = (language or "").strip().lower()
    if lang in {"typescript", "javascript", "ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts"}:
        return True
    fp = str(file_path or "").strip().lower()
    return fp.endswith(_JSG6_EXTS)


def _jsg6_strip_comments_only(src: str) -> str:
    return _JSG6_CMT_STR_RE.sub(
        lambda m: m.group("str") if m.group("str") is not None else ("\n" * m.group("cmt").count("\n") or " "),
        src,
    )


def _jsg6_blank_comments_and_strings(src: str) -> str:
    def _rep(m: _jsg6_re.Match[str]) -> str:
        s = m.group(0)
        return "".join("\n" if ch == "\n" else " " for ch in s)
    return _JSG6_CMT_STR_RE.sub(_rep, src)


def _jsg6_resolve_rel_module(base_dir: _jsg6_Path, spec: str, repo_root: _jsg6_Path) -> _jsg6_Path | None:
    if not spec.startswith(("./", "../")):
        return None
    root_res = repo_root.resolve()
    raw_target = base_dir / spec
    candidates: list[_jsg6_Path] = []
    if raw_target.suffix:
        candidates.append(raw_target)
        mapped = _JSG6_JS_EXT_MAP.get(raw_target.suffix.lower(), ())
        for m_ext in mapped:
            candidates.append(raw_target.with_suffix(m_ext))
    for ext in _JSG6_EXTS:
        candidates.append(_jsg6_Path(str(raw_target) + ext))
    for ext in _JSG6_EXTS:
        candidates.append(raw_target / f"index{ext}")
    for cand in candidates:
        try:
            res = cand.resolve()
            res.relative_to(root_res)
        except Exception:
            continue
        if res.is_file():
            return res
    return None


def _jsg6_extract_obj_literal_keys(code: str, start_brace_idx: int) -> tuple[set[str], bool]:
    keys: set[str] = set()
    complete = True
    depth = 0
    n = len(code)
    i = start_brace_idx
    seg_start = i + 1
    parts: list[str] = []
    in_str: str | None = None
    while i < n:
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            i += 1
            continue
        if ch in "{([":
            depth += 1
        elif ch in "})]":
            depth -= 1
            if depth == 0:
                parts.append(code[seg_start:i])
                break
        elif ch == "," and depth == 1:
            parts.append(code[seg_start:i])
            seg_start = i + 1
        i += 1
    else:
        return keys, False
    for part in parts:
        item = part.strip()
        if not item:
            continue
        if item.startswith("..."):
            complete = False
            continue
        m_q = _jsg6_re.match(r"""^['"]([A-Za-z_$][\w$]*)['"]\s*:""", item)
        if m_q:
            keys.add(m_q.group(1))
            continue
        m_k = _jsg6_re.match(r"^(?:async\s+|get\s+|set\s+)?([A-Za-z_$][\w$]*)\s*(?::|\(|$)", item)
        if m_k:
            keys.add(m_k.group(1))
    return keys, complete


def _jsg6_collect_module_exports(
    mod_path: _jsg6_Path,
    repo_root: _jsg6_Path,
    _seen: set[_jsg6_Path] | None = None,
    _depth: int = 0,
) -> tuple[set[str], bool]:
    if _depth > 2:
        return set(), False
    if _seen is None:
        _seen = set()
    res = mod_path.resolve()
    if res in _seen:
        return set(), True
    _seen.add(res)
    try:
        raw = res.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return set(), False
    code = _jsg6_strip_comments_only(raw)
    exports: set[str] = set()
    complete = True

    if _jsg6_re.search(r"(?m)^[ \t]*export\s*=", code):
        return set(), False
    if _jsg6_re.search(r"Object\.assign\s*\(\s*(?:module\.)?exports\b", code):
        complete = False

    # export [declare] [async] function|class|const|let|var|enum|interface|type|namespace NAME
    for m in _jsg6_re.finditer(
        r"(?m)^[ \t]*export\s+(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?(?:function\*?|class|const|let|var|enum|interface|type|namespace)\s+([A-Za-z_$][\w$]*)",
        code,
    ):
        exports.add(m.group(1))

    # export const { a, b: c } = ...
    for m in _jsg6_re.finditer(r"(?m)^[ \t]*export\s+(?:const|let|var)\s*\{([^}]+)\}", code):
        for seg in m.group(1).split(","):
            seg = seg.strip()
            if not seg or seg.startswith("..."):
                continue
            seg = seg.split("=", 1)[0].strip()
            name = seg.split(":", 1)[-1].strip()
            if _jsg6_re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                exports.add(name)

    # export [type] { a, b as c } [from '...']
    for m in _jsg6_re.finditer(r"(?m)^[ \t]*export\s+(?:type\s+)?\{([^}]+)\}", code):
        for seg in m.group(1).split(","):
            seg = seg.strip()
            if not seg:
                continue
            if seg.startswith("type "):
                seg = seg[5:].strip()
            parts = _jsg6_re.split(r"\s+as\s+", seg)
            name = parts[-1].strip()
            if _jsg6_re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                exports.add(name)

    if _jsg6_re.search(r"(?m)^[ \t]*export\s+default\b", code):
        exports.add("default")

    # export * as ns from '...'
    for m in _jsg6_re.finditer(r"""(?m)^[ \t]*export\s*\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s*['"]""", code):
        exports.add(m.group(1))

    # export * from '...'
    for m in _jsg6_re.finditer(r"""(?m)^[ \t]*export\s*\*\s+from\s*['"]([^'"]+)['"]""", code):
        sub_spec = m.group(1)
        sub_path = _jsg6_resolve_rel_module(res.parent, sub_spec, repo_root)
        if sub_path is None:
            complete = False
        else:
            sub_exp, sub_ok = _jsg6_collect_module_exports(sub_path, repo_root, _seen, _depth + 1)
            exports.update(sub_exp)
            if not sub_ok:
                complete = False

    # exports.foo = / module.exports.foo =
    for m in _jsg6_re.finditer(r"(?<![.\w$])(?:module\.)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=", code):
        exports.add(m.group(1))

    # exports['foo'] = / module.exports['foo'] =
    for m in _jsg6_re.finditer(r"""(?<![.\w$])(?:module\.)?exports\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]\s*=""", code):
        exports.add(m.group(1))

    # Object.defineProperty(exports|module.exports, 'foo', ...)
    for m in _jsg6_re.finditer(r"""Object\.defineProperty\s*\(\s*(?:module\.)?exports\s*,\s*['"]([A-Za-z_$][\w$]*)['"]""", code):
        exports.add(m.group(1))

    # module.exports = ...
    for m in _jsg6_re.finditer(r"(?<![.\w$])module\.exports\s*=(?!=)\s*", code):
        rest = code[m.end():]
        if rest.startswith("{"):
            obj_keys, obj_ok = _jsg6_extract_obj_literal_keys(code, m.end())
            exports.update(obj_keys)
            if not obj_ok:
                complete = False
        else:
            complete = False

    if not exports:
        return set(), False
    return exports, complete


def _jsg6_check_relative_import_members(
    original_text: str,
    patched_text: str,
    file_path: str | None,
    repo_root: object,
) -> list[str]:
    if not file_path or repo_root is None:
        return []
    try:
        root_path = _jsg6_Path(str(repo_root)).resolve()
        src_path = (root_path / str(file_path).replace("\\", "/")).resolve()
        src_path.relative_to(root_path)
    except Exception:
        return []

    patched_cmt_clean = _jsg6_strip_comments_only(patched_text)
    aliases: dict[str, str] = {}
    for rx in (_JSG6_NS_IMPORT_RE, _JSG6_TS_EQ_REQ_RE, _JSG6_CJS_REQ_RE):
        for m in rx.finditer(patched_cmt_clean):
            aliases[m.group(1)] = m.group(2)
    if not aliases:
        return []

    orig_blank = _jsg6_blank_comments_and_strings(original_text)
    new_blank = _jsg6_blank_comments_and_strings(patched_text)
    errs: list[str] = []

    for alias, spec in sorted(aliases.items()):
        call_rx = _jsg6_re.compile(rf"(?<![.\w$]){_jsg6_re.escape(alias)}\s*\.\s*([A-Za-z_$][\w$]*)")
        orig_members = {m.group(1) for m in call_rx.finditer(orig_blank)}
        new_members = {m.group(1) for m in call_rx.finditer(new_blank)}
        added_members = sorted((new_members - orig_members) - _JSG6_IGNORE_MEMBERS)
        if not added_members:
            continue
        mod_path = _jsg6_resolve_rel_module(src_path.parent, spec, root_path)
        if mod_path is None:
            continue
        exports, complete = _jsg6_collect_module_exports(mod_path, root_path)
        if not complete:
            continue
        missing = [mem for mem in added_members if mem not in exports]
        if missing:
            rel_mod = str(mod_path.relative_to(root_path)).replace("\\", "/")
            sample = ", ".join(sorted(exports)[:20])
            for mem in missing:
                errs.append(
                    f"Import/API guard: '{alias}.{mem}' does NOT exist in '{spec}' (resolved: {rel_mod}). "
                    f"Do NOT invent non-existent helpers on imported modules. Available exports: [{sample}]."
                )
    return errs
