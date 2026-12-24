---
id: dynamic_regexp
title: Avoid equivalent flagged APIs and dynamic RegExp
rules: [detect-non-literal-regexp, regexp]
tags: [javascript, typescript, regex]
---

## batch
NEVER swap a flagged API for an equally-flagged equivalent (e.g., os.execv -> os.execvp, eval -> new Function, or validated new RegExp(var) when a rule forbids non-literal RegExp). For dynamic RegExp rules, replace new RegExp(...) with deterministic string parsing (indexOf/slice/includes/startsWith) or hardcoded literal regexes.
