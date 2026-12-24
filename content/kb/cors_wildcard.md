---
id: cors_wildcard
title: Wildcard CORS origins hardening
rules: [cors, wildcard-cors, CWE-942]
tags: [cors, web, env]
---

## incremental
Wildcard CORS ('*'): read allowed origins from `os.getenv("ALLOWED_ORIGINS", "...").split(",")` without '*' as default. Copy literal frontend origin URL strings (e.g., "http://localhost:3000") from the deployment metadata JSON — NOT this backend's own port, and NEVER write metadata labels or `project_topology` as a variable name in code. Do NOT skip wildcard CORS.

## agent
Wildcard CORS: read allowed origins from env var defaulting to the frontend origin(s) in project_topology (never self-port only).
