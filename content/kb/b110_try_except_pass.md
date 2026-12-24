---
id: b110_try_except_pass
title: Silent try/except/pass handling (B110)
rules: [B110]
tags: [python, logging, exception]
---

## incremental
B110 (try/except/pass): keep the try/except block and cleanup calls intact; replace ONLY `pass` with `logger.debug("<short msg>", exc_info=True)` if logger is in scope_header (or `logging.debug(...)` if logging is imported). Do NOT skip B110.

## agent
B110 (try/except/pass): keep try/except and cleanup calls; replace only pass with logger.debug(..., exc_info=True) (or matching logger). Do NOT skip.
