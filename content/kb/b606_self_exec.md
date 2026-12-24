---
id: b606_self_exec
title: Trusted self-exec bootstrap guards (B606/B607)
rules: [B606, B607]
tags: [python, self-exec, skip]
---

## incremental
Intentional self-exec bootstrap guards (e.g., os.execv/os.execl using sys.executable with no untrusted input, rule B606): DO NOT edit or remove them; return hunks=[] and put the fingerprint in skipped_fingerprints with a brief reason.

## agent
Intentional trusted self-exec bootstrap guards (e.g., B606/B607 calling os.execv/os.execl with sys.executable): DO NOT edit; call skip_finding.
