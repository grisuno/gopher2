# Second Brain

*Last synthesized: 2026-12-22 | 9 files | 3 concept pages | offline, zero tokens*

> Raw sources -> readmenator wiki -> links (Karpathy LLM Wiki Pattern, deterministic).
> Start here, then open one community page. Prefer grep over full reads.

## Vault Overview

The codebase centres on `tui.py`, `client.py`, `identity.py`. Architecturally it is 4 layers, dominant utility (5 files) across 3 import-based communities. Recorded risk surface: 0 security findings and 0 dependency cycles.

Surprising tissue lives between root: tui, root: server, orphans: 1 extracted cross-community imports and 6 inferred bridges. Follow `connections.json` sorted by strength before refactoring.

Open work clusters around documentation (89% file coverage), 0 security findings, 0 taint paths, and 5 suggested exploration questions in `queries.md`.

## Stats

| Metric | Value |
|--------|-------|
| Files | 9 |
| Symbols | 196 |
| Resolved imports | 14 |
| Languages | py, sh |
| Communities | 3 |
| Doc coverage | 89% (8/9 files) |
| Security findings | 0 |
| Estimated read cost | ~2338 tokens (chars/4, offline so $0) |

## Reading Order

1. Skim Stats and God Nodes below for blast radius.
2. Open the largest community page first, then follow Connections.
3. Use `queries.md` for the next question; log the answer there.

```
grep -rn '<keyword>' index.md community_*.md
readmenator query "<question>" --target gopher2
```

## Concept Wiki

- [root: tui (5 files, cohesion 0.60)](./community_0_root_tui.md)
- [root: server (3 files, cohesion 0.33)](./community_1_root_server.md)
- [orphans (1 files, cohesion 0.00)](./community_2_orphans.md)

## God Nodes

| File | Score |
|------|-------|
| `tui.py` | 16.4 |
| `client.py` | 11.4 |
| `identity.py` | 10.1 |
| `server.py` | 9.5 |
| `image_renderer.py` | 8.9 |

## Strongest Connections

- 0 -> 1: depends_on (strength 0.9, EXTRACTED)
- 1 -> 0: bridges (strength 0.7, INFERRED)
- 1 -> 0: bridges (strength 0.7, INFERRED)
- 1 -> 0: bridges (strength 0.7, INFERRED)
- 0 -> 1: bridges (strength 0.7, INFERRED)
- 1 -> 0: bridges (strength 0.6, INFERRED)
- 0 -> 2: shares_context (strength 0.5, INFERRED)

## Navigation Tips

- Obsidian Graph View works: every community page links back here.
- `connections.json` is machine-readable for GraphRAG pipelines.
- `REPORT.md` states what was extracted vs inferred and current limits.
- Regenerate offline: `readmenator . --rebuild` (no network, no tokens).
