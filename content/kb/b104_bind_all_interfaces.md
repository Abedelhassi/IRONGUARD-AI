---
id: b104_bind_all_interfaces
title: Bind address 0.0.0.0 hardening (B104)
rules: [B104]
tags: [python, network, bind]
---

## incremental
B104 (0.0.0.0 bind): bind via `os.getenv("HOST", "127.0.0.1")` without literal '0.0.0.0' as fallback. Do NOT skip B104.

## agent
B104 (0.0.0.0 bind): bind via os.getenv("HOST", "127.0.0.1") with no literal "0.0.0.0" fallback. Do NOT skip.
