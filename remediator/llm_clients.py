from __future__ import annotations

import contextlib
import contextvars
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any


class NonRetryableLLMError(RuntimeError):
    """Raised for auth, billing, config, or daily-quota errors that must abort retries immediately."""


_OLLAMA_MODEL_OVERRIDE: contextvars.ContextVar[str | None] = contextvars.ContextVar("ollama_model_override", default=None)
_OLLAMA_NUM_CTX_OVERRIDE: contextvars.ContextVar[int | None] = contextvars.ContextVar("ollama_num_ctx_override", default=None)
_OLLAMA_TIMEOUT_OVERRIDE: contextvars.ContextVar[int | None] = contextvars.ContextVar("ollama_timeout_override", default=None)


@contextlib.contextmanager
def override_ollama_config(*, model: str | None = None, num_ctx: int | None = None, timeout_sec: int | None = None) -> Iterator[None]:
    toks = []
    if model is not None:
        toks.append((_OLLAMA_MODEL_OVERRIDE, _OLLAMA_MODEL_OVERRIDE.set(model.strip())))
    if num_ctx is not None:
        toks.append((_OLLAMA_NUM_CTX_OVERRIDE, _OLLAMA_NUM_CTX_OVERRIDE.set(int(num_ctx))))
    if timeout_sec is not None:
        toks.append((_OLLAMA_TIMEOUT_OVERRIDE, _OLLAMA_TIMEOUT_OVERRIDE.set(int(timeout_sec))))
    try:
        yield
    finally:
        for var, tok in reversed(toks):
            var.reset(tok)


def _load_dotenv_if_present(dotenv_path: Path) -> None:
    if not dotenv_path.is_file():
        return
    try:
        for line in dotenv_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


class _HTTPStatusError(RuntimeError):
    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"HTTP {status_code}: {detail}")


class _TransientNetworkError(RuntimeError):
    pass


def _http_post_json(url: str, body: dict[str, Any], headers: dict[str, str], timeout: int) -> dict[str, Any]:
    req_headers = dict(headers)
    if not any(k.lower() == "connection" for k in req_headers):
        req_headers["Connection"] = "close"
    req = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_text = resp.read().decode("utf-8", errors="replace").strip()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise _HTTPStatusError(exc.code, detail) from exc
    except http.client.IncompleteRead as exc:
        raise _TransientNetworkError(
            f"IncompleteRead({len(exc.partial)} bytes read, expected {exc.expected})"
        ) from exc
    except (http.client.HTTPException, urllib.error.URLError, TimeoutError, OSError) as exc:
        raise _TransientNetworkError(f"{type(exc).__name__}: {exc}") from exc

    if not raw_text:
        raise _TransientNetworkError("Empty HTTP response body.")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Non-JSON response: {raw_text[:300]}") from exc
    if not isinstance(data, dict):
        raise RuntimeError("Unexpected JSON envelope type.")
    return data


def _call_openrouter(system_prompt: str, user_prompt: str, timeout: int, *, temperature: float = 0.1) -> str:
    api_key = os.getenv("OPENROUTER_API_KEY", "").strip().strip('"').strip("'")
    if not api_key:
        raise RuntimeError("OPENROUTER_API_KEY is not set.")
    base = os.getenv("OPENROUTER_BASE_URL", "https" + "://openrouter.ai/api/v1").strip().rstrip("/")
    primary_model = os.getenv("OPENROUTER_MODEL", "").strip().strip('"').strip("'")
    if not primary_model:
        raise RuntimeError("OPENROUTER_MODEL is not set.")

    models: list[str] = [primary_model]
    for item in os.getenv("OPENROUTER_FALLBACK_MODELS", "").split(","):
        m = item.strip().strip('"').strip("'")
        if m and m not in models:
            models.append(m)

    max_tokens = int(os.getenv("OPENROUTER_MAX_TOKENS", "4096"))
    default_json_mode = _env_bool("OPENROUTER_JSON_MODE", True)
    disable_reasoning = _env_bool("OPENROUTER_DISABLE_REASONING", True)
    reasoning_effort = os.getenv("OPENROUTER_REASONING_EFFORT", "").strip().lower()
    reasoning_max_raw = os.getenv("OPENROUTER_REASONING_MAX_TOKENS", "").strip()

    headers: dict[str, str] = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "IronGuard-Remediator/0.2",
        "X-Title": "IronGuard Remediator",
    }
    site_url = os.getenv("OPENROUTER_SITE_URL", "").strip()
    if site_url:
        headers["HTTP-Referer"] = site_url

    base_body: dict[str, Any] = {
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }

    errors: list[str] = []
    last_error = ""

    skip_free_models = False
    for m_idx, model in enumerate(models):
        if skip_free_models and model.strip().lower().endswith(":free"):
            continue
        body = dict(base_body)
        body["model"] = model
        if default_json_mode:
            body["response_format"] = {"type": "json_object"}
        if disable_reasoning:
            body["reasoning"] = {"enabled": False}
        elif reasoning_max_raw.isdigit() and int(reasoning_max_raw) > 0:
            body["reasoning"] = {"max_tokens": int(reasoning_max_raw)}
        elif reasoning_effort in {"none", "minimal", "low", "medium", "high"}:
            body["reasoning"] = {"effort": reasoning_effort}

        stripped_reasoning = False
        stripped_json_mode = False
        transient_tries = 0
        max_transient_tries = 2

        while True:
            try:
                data = _http_post_json(f"{base}/chat/completions", body, headers, timeout)
                err_obj = data.get("error")
                if isinstance(err_obj, dict):
                    raw_code = err_obj.get("code")
                    try:
                        err_code = int(raw_code) if raw_code is not None else 502
                    except (TypeError, ValueError):
                        err_code = 502
                    err_msg = str(err_obj.get("message") or err_obj)[:500]
                    raise _HTTPStatusError(err_code, err_msg)
            except _HTTPStatusError as exc:
                detail_low = exc.detail.lower()
                if exc.status_code in {401, 402, 403}:
                    raise NonRetryableLLMError(f"OpenRouter non-retryable error (HTTP {exc.status_code}): {exc.detail}") from exc

                if (
                    exc.status_code in {400, 422}
                    and "reasoning" in body
                    and not stripped_reasoning
                    and any(k in detail_low for k in ("reasoning", "effort", "unknown", "unsupported"))
                ):
                    body.pop("reasoning", None)
                    stripped_reasoning = True
                    continue

                if (
                    exc.status_code in {400, 422}
                    and "response_format" in body
                    and not stripped_json_mode
                    and any(k in detail_low for k in ("response_format", "json_object", "structured"))
                ):
                    body.pop("response_format", None)
                    stripped_json_mode = True
                    continue

                if exc.status_code == 429 and "free-models-per-day" in detail_low:
                    last_error = f"OpenRouter daily free-model limit reached for {model} (HTTP 429): {exc.detail}"
                    errors.append(last_error)
                    has_paid_fallback = any(not m.strip().lower().endswith(":free") for m in models[m_idx + 1:])
                    if not has_paid_fallback:
                        raise NonRetryableLLMError(last_error) from exc
                    skip_free_models = True
                    break

                if exc.status_code in {429, 500, 502, 503, 504} and transient_tries + 1 < max_transient_tries:
                    transient_tries += 1
                    time.sleep(1.5 * transient_tries)
                    continue

                last_error = f"OpenRouter HTTP {exc.status_code} ({model}): {exc.detail}"
                errors.append(last_error)
                break
            except _TransientNetworkError as exc:
                if transient_tries + 1 < max_transient_tries:
                    transient_tries += 1
                    time.sleep(1.5 * transient_tries)
                    continue
                last_error = f"OpenRouter network error ({model}): {exc}"
                errors.append(last_error)
                break

            choices = data.get("choices") or []
            if not choices:
                last_error = f"OpenRouter returned empty choices ({model}): {str(data)[:300]}"
                errors.append(last_error)
                break
            first = choices[0] if isinstance(choices[0], dict) else {}
            msg_obj = first.get("message") if isinstance(first.get("message"), dict) else {}
            content = str(msg_obj.get("content") or "")
            if not content.strip():
                finish_reason = first.get("finish_reason")
                if finish_reason == "length":
                    last_error = (
                        f"OpenRouter model {model} hit max_tokens ({max_tokens}) before emitting content; "
                        "increase OPENROUTER_MAX_TOKENS."
                    )
                else:
                    last_error = f"OpenRouter returned empty content ({model}, finish_reason={finish_reason})."
                errors.append(last_error)
                break
            return content

    raise RuntimeError(" | ".join(errors[-3:]) if errors else (last_error or "OpenRouter request failed."))


def _call_gemini(system_prompt: str, user_prompt: str, timeout: int, *, temperature: float = 0.1) -> str:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise NonRetryableLLMError("GEMINI_API_KEY is not set.")
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
    base = os.getenv("GEMINI_API_BASE", "https" + "://generativelanguage.googleapis.com/v1beta").rstrip("/")
    url = f"{base}/models/{model}:generateContent"
    body = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": temperature,
            "responseMimeType": "application/json",
        },
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "x-goog-api-key": api_key,
    }
    data = _http_post_json(url, body, headers, timeout)
    candidates = data.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"Gemini returned empty candidates: {str(data)[:300]}")
    parts = ((candidates[0].get("content") or {}).get("parts")) or []
    return "".join(str(p.get("text") or "") for p in parts)


def _call_ollama(system_prompt: str, user_prompt: str, timeout: int, *, temperature: float = 0.1) -> str:
    base = os.getenv("OLLAMA_BASE_URL", "http" + "://127.0.0.1:11434").strip().rstrip("/")
    model = (_OLLAMA_MODEL_OVERRIDE.get() or os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")).strip()
    if not model:
        raise NonRetryableLLMError("OLLAMA_MODEL is not set.")
    _ctx_ov = _OLLAMA_NUM_CTX_OVERRIDE.get()
    if _ctx_ov is not None and _ctx_ov > 0:
        num_ctx = _ctx_ov
    else:
        try:
            num_ctx = int(os.getenv("OLLAMA_NUM_CTX", "8192"))
        except ValueError:
            num_ctx = 8192
    try:
        num_predict = int(os.getenv("OLLAMA_NUM_PREDICT", "4096"))
    except ValueError:
        num_predict = 4096
    try:
        env_timeout = int(os.getenv("OLLAMA_TIMEOUT_SEC", "180"))
    except ValueError:
        env_timeout = 180
    _to_ov = _OLLAMA_TIMEOUT_OVERRIDE.get()
    eff_timeout = max(int(timeout), env_timeout, int(_to_ov) if _to_ov else 0)

    body: dict[str, Any] = {
        "model": model,
        "stream": False,
        "keep_alive": os.getenv("OLLAMA_KEEP_ALIVE", "30m").strip() or "30m",
        "format": "json",
        "options": {
            "temperature": temperature,
            "num_ctx": num_ctx,
            "num_predict": num_predict,
        },
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    try:
        data = _http_post_json(f"{base}/api/chat", body, headers, eff_timeout)
    except _HTTPStatusError as exc:
        raise RuntimeError(f"Ollama HTTP {exc.status_code} ({model}): {exc.detail}") from exc
    except _TransientNetworkError as exc:
        raise RuntimeError(f"Ollama network error ({model} @ {base}): {exc}") from exc

    if data.get("error"):
        raise RuntimeError(f"Ollama error ({model}): {str(data.get('error'))[:500]}")
    done_reason = data.get("done_reason")
    pec = data.get("prompt_eval_count")
    ec = data.get("eval_count")
    ld = (data.get("load_duration") or 0) / 1e9
    pd = (data.get("prompt_eval_duration") or 0) / 1e9
    ed = (data.get("eval_duration") or 0) / 1e9
    p_tps = f"{pec / pd:.0f}" if isinstance(pec, int) and pd > 0 else "-"
    e_tps = f"{ec / ed:.1f}" if isinstance(ec, int) and ed > 0 else "-"
    if pec is not None or ec is not None:
        warn = " [NEAR_CTX_LIMIT]" if isinstance(pec, int) and pec >= num_ctx - 512 else ""
        print(
            f"[ollama] model={model} ctx={num_ctx} temp={temperature:.2f} load={ld:.2f}s "
            f"prefill={pec}/{pd:.2f}s({p_tps}t/s) gen={ec}/{ed:.2f}s({e_tps}t/s) "
            f"done={done_reason}{warn}",
            file=sys.stderr,
            flush=True,
        )
    if done_reason == "length":
        raise RuntimeError(
            f"Ollama output truncated ({model}, done_reason=length; "
            f"num_ctx={num_ctx}, num_predict={num_predict})."
        )
    content = str(((data.get("message") or {}).get("content")) or "")
    if not content.strip():
        raise RuntimeError(
            f"Ollama returned empty content ({model}, done_reason={done_reason})."
        )
    return content


def call_llm(
    provider: str,
    system_prompt: str,
    user_prompt: str,
    *,
    timeout: int = 120,
    temperature: float = 0.1,
) -> str:
    p = provider.strip().lower()
    if p == "openrouter":
        return _call_openrouter(system_prompt, user_prompt, timeout, temperature=temperature)
    if p == "gemini":
        return _call_gemini(system_prompt, user_prompt, timeout, temperature=temperature)
    if p == "ollama":
        return _call_ollama(system_prompt, user_prompt, timeout, temperature=temperature)
    raise ValueError(f"Unsupported provider '{provider}'. Use dry-run, openrouter, gemini, or ollama.")
