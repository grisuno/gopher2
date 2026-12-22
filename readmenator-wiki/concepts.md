# Concepts

Second-brain semantic layer: nouns map atomically to file sets (EXTRACTED); verbs aggregate structural edges (INFERRED).

| Concept | Files | Mentions | Top Files |
|---------|-------|----------|-----------|
| `path` | 5 | 11 | `client.py`, `identity.py`, `image_renderer.py`, `server.py`, `tui.py` |
| `server` | 5 | 11 | `app.py`, `client.py`, `image_renderer.py`, `install.sh`, `server.py` |
| `public` | 4 | 12 | `client.py`, `identity.py`, `image_renderer.py`, `server.py` |
| `animation` | 4 | 9 | `client.py`, `image_renderer.py`, `tests/test_smoke.py`, `tui.py` |
| `get` | 4 | 8 | `client.py`, `identity.py`, `server.py`, `tui.py` |
| `split` | 4 | 6 | `client.py`, `image_renderer.py`, `server.py`, `tests/test_smoke.py` |
| `gopher` | 4 | 5 | `app.py`, `client.py`, `install.sh`, `tui.py` |
| `action` | 3 | 21 | `client.py`, `server.py`, `tui.py` |
| `ansi` | 3 | 14 | `ansi_widgets.py`, `image_renderer.py`, `server.py` |
| `key` | 3 | 12 | `ansi_widgets.py`, `client.py`, `server.py` |
| `width` | 3 | 10 | `client.py`, `image_renderer.py`, `server.py` |
| `frame` | 3 | 9 | `client.py`, `image_renderer.py`, `tui.py` |
| `load` | 3 | 8 | `identity.py`, `server.py`, `tui.py` |
| `render` | 3 | 8 | `image_renderer.py`, `server.py`, `tui.py` |
| `block` | 3 | 7 | `client.py`, `image_renderer.py`, `server.py` |
| `form` | 3 | 7 | `client.py`, `server.py`, `tui.py` |
| `identity` | 3 | 7 | `client.py`, `identity.py`, `tests/test_smoke.py` |
| `selector` | 3 | 7 | `client.py`, `server.py`, `tui.py` |
| `client` | 3 | 6 | `client.py`, `install.sh`, `server.py` |
| `links` | 3 | 6 | `client.py`, `server.py`, `tui.py` |
| `terminal` | 3 | 6 | `client.py`, `image_renderer.py`, `server.py` |
| `trust` | 3 | 6 | `identity.py`, `tests/test_smoke.py`, `tui.py` |
| `bytes` | 3 | 4 | `client.py`, `image_renderer.py`, `server.py` |
| `error` | 3 | 4 | `client.py`, `image_renderer.py`, `install.sh` |
| `gopher2` | 3 | 4 | `client.py`, `identity.py`, `image_renderer.py` |
| `verify` | 3 | 4 | `identity.py`, `server.py`, `tests/test_smoke.py` |
| `ask` | 3 | 3 | `client.py`, `server.py`, `tui.py` |
| `parse` | 3 | 3 | `image_renderer.py`, `server.py`, `tui.py` |
| `save` | 3 | 3 | `client.py`, `identity.py`, `tui.py` |
| `secure` | 3 | 3 | `client.py`, `server.py`, `tests/test_smoke.py` |
| `session` | 3 | 3 | `client.py`, `server.py`, `tests/test_smoke.py` |
| `image` | 2 | 9 | `image_renderer.py`, `server.py` |
| `fingerprint` | 2 | 7 | `client.py`, `identity.py` |
| `x1f` | 2 | 7 | `client.py`, `server.py` |
| `close` | 2 | 5 | `client.py`, `tui.py` |
| `decrypt` | 2 | 5 | `client.py`, `server.py` |
| `fetch` | 2 | 5 | `client.py`, `tui.py` |
| `frames` | 2 | 5 | `client.py`, `image_renderer.py` |
| `gif` | 2 | 5 | `image_renderer.py`, `server.py` |
| `open` | 2 | 5 | `client.py`, `tui.py` |
| `cache` | 2 | 4 | `image_renderer.py`, `server.py` |
| `content` | 2 | 4 | `client.py`, `tui.py` |
| `encrypt` | 2 | 4 | `client.py`, `server.py` |
| `inline` | 2 | 4 | `image_renderer.py`, `tests/test_smoke.py` |
| `over` | 2 | 4 | `image_renderer.py`, `server.py` |
| `renderer` | 2 | 4 | `image_renderer.py`, `server.py` |
| `return` | 2 | 4 | `client.py`, `image_renderer.py` |
| `returns` | 2 | 4 | `client.py`, `image_renderer.py` |
| `anim` | 2 | 3 | `client.py`, `image_renderer.py` |
| `animated` | 2 | 3 | `client.py`, `image_renderer.py` |

## Verb Edges

| Source | Verb | Target | Strength |
|--------|------|--------|----------|
| `animation` | `depends_on` | `gopher2` | 1.00 |
| `animation` | `depends_on` | `path` | 1.00 |
| `animation` | `depends_on` | `public` | 1.00 |
| `action` | `depends_on` | `gopher2` | 0.88 |
| `action` | `depends_on` | `path` | 0.88 |
| `action` | `depends_on` | `public` | 0.88 |
| `ask` | `depends_on` | `gopher2` | 0.88 |
| `ask` | `depends_on` | `path` | 0.88 |
| `ask` | `depends_on` | `public` | 0.88 |
| `form` | `depends_on` | `gopher2` | 0.88 |
| `form` | `depends_on` | `path` | 0.88 |
| `form` | `depends_on` | `public` | 0.88 |
| `get` | `depends_on` | `gopher2` | 0.88 |
| `get` | `depends_on` | `path` | 0.88 |
| `get` | `depends_on` | `public` | 0.88 |
| `links` | `depends_on` | `gopher2` | 0.88 |
| `links` | `depends_on` | `path` | 0.88 |
| `links` | `depends_on` | `public` | 0.88 |
| `path` | `depends_on` | `gopher2` | 0.88 |
| `path` | `depends_on` | `public` | 0.88 |
| `secure` | `depends_on` | `gopher2` | 0.88 |
| `secure` | `depends_on` | `path` | 0.88 |
| `secure` | `depends_on` | `public` | 0.88 |
| `selector` | `depends_on` | `gopher2` | 0.88 |
| `selector` | `depends_on` | `path` | 0.88 |
| `selector` | `depends_on` | `public` | 0.88 |
| `session` | `depends_on` | `gopher2` | 0.88 |
| `session` | `depends_on` | `path` | 0.88 |
| `session` | `depends_on` | `public` | 0.88 |
| `split` | `depends_on` | `gopher2` | 0.88 |
| `split` | `depends_on` | `path` | 0.88 |
| `split` | `depends_on` | `public` | 0.88 |
| `animation` | `depends_on` | `server` | 0.75 |
| `trust` | `depends_on` | `gopher2` | 0.75 |
| `trust` | `depends_on` | `path` | 0.75 |
| `trust` | `depends_on` | `public` | 0.75 |
| `action` | `depends_on` | `server` | 0.62 |
| `animation` | `depends_on` | `anim` | 0.62 |
| `animation` | `depends_on` | `animated` | 0.62 |
| `animation` | `depends_on` | `block` | 0.62 |
| `animation` | `depends_on` | `bytes` | 0.62 |
| `animation` | `depends_on` | `error` | 0.62 |
| `animation` | `depends_on` | `fingerprint` | 0.62 |
| `animation` | `depends_on` | `frame` | 0.62 |
| `animation` | `depends_on` | `frames` | 0.62 |
| `animation` | `depends_on` | `get` | 0.62 |
| `animation` | `depends_on` | `identity` | 0.62 |
| `animation` | `depends_on` | `return` | 0.62 |
| `animation` | `depends_on` | `returns` | 0.62 |
| `animation` | `depends_on` | `save` | 0.62 |

## Dialectic Prompts

- Thesis: `action` centralizes 3 files; Antithesis: `animation` pulls 4 files with 2 shared (Jaccard 0.40); Synthesis: should they merge, split by layer, or keep `depends_on` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `ask` pulls 3 files with 3 shared (Jaccard 1.00); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `block` pulls 3 files with 2 shared (Jaccard 0.50); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `bytes` pulls 3 files with 2 shared (Jaccard 0.50); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `client` pulls 3 files with 2 shared (Jaccard 0.50); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `close` pulls 2 files with 2 shared (Jaccard 0.67); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `content` pulls 2 files with 2 shared (Jaccard 0.67); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `decrypt` pulls 2 files with 2 shared (Jaccard 0.67); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `encrypt` pulls 2 files with 2 shared (Jaccard 0.67); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `action` centralizes 3 files; Antithesis: `fetch` pulls 2 files with 2 shared (Jaccard 0.67); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
