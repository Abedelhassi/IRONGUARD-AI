---
id: path_traversal_join
title: Syntactic path.join/path.resolve traversal rules
rules: [detect-non-literal-fs-filename, path-join, path-traversal]
tags: [javascript, typescript, path]
---

## batch
For syntactic path-join/resolve traversal rules (which often flag ANY non-literal argument passed to path.join/path.resolve even after basename/startsWith checks), pick the safest clean option: (a) if only a small fixed set of filenames is used, map keys to literal path.join(..., 'literal-file'); (b) for dynamic filenames or directory walkers, validate strictly first (non-empty string, not '.' or '..', no forward slash, backslash, or NUL character, and path.basename(name) === name -- do NOT use overly narrow regexes like /^[A-Za-z0-9._-]+$/ on general repo walkers because valid filenames can contain '[id]', '(group)', spaces, or Unicode), then construct (const base = path.normalize(dir); const prefix = base.endsWith(path.sep) ? base : base + path.sep; const target = path.normalize(prefix + safeName); if (!target.startsWith(prefix) ...) ) instead of passing the dynamic variable into path.join/path.resolve; (c) if the input is provably local/non-attacker-controlled (e.g., local fs.readdirSync script) and neither (a) nor (b) is appropriate, put it in skipped_fingerprints with a clear rationale.
