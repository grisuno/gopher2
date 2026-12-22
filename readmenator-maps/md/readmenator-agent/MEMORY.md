# Project Memory

> Cross-session context for agents. Sections 1-6 are regenerated from the source tree with zero LLM tokens: declared rules are quoted verbatim with `file:line`, measured baselines come from the scan. Section 7 is written by agents and humans and is preserved across rebuilds.

Generated from 9 files at commit `b79b10a184c0`. Read this first, then `readmenator-wiki/index.md`, then `readmenator . ask "<question>"` for anything specific.

## 1. Purpose and domain

- What it is: A minimalist protocol inspired by Gopher, but with: (`README.md:3`)
- Domain vocabulary (term, files): `path` (5), `server` (5), `public` (4), `animation` (4), `get` (4), `split` (4), `gopher` (4), `action` (3), `ansi` (3), `key` (3), `width` (3), `frame` (3), `load` (3), `render` (3), `block` (3)
- Subsystem `root: tui`: 5 files, core `tui.py`
- Subsystem `root: server`: 3 files, core `server.py`: split_request: Separa 'selector\x1fW=NN\x1fPK=..\x1fTS=..\x1fSIG=..' en (selector, campos).
- Business rules that the code cannot show live in section 7: record them there.

## 2. Workflow

Detected commands:
- `python -m pytest -q` (tests/ layout)
- `CI workflow github-actions-demo.yml` (workflows/github-actions-demo.yml)

Session protocol:
1. Start: read this file, then `readmenator . fresh` (exit 1 means run `readmenator . --rebuild`).
2. Orient: `readmenator-wiki/index.md`; for a question use `readmenator . ask "<question>"` (local = entities + sources, `--global` = community reports).
3. Before editing a file: `grep -n '<file>' readmenator-agent/GOTCHAS.md readmenator-agent/SECURITY.md`.
4. After the change: run the tests above, then `readmenator . --rebuild` so the maps, wiki, and this file stay true.
5. End: record decisions, business rules, and gotchas with `readmenator . remember "<note>" --kind decision`.

## 3. Rules and constraints

Declared:
- none declared in instruction files (add them to AGENTS.md or record them in section 7)

Measured baseline:
- Security findings at medium or above: 0 (see `readmenator-agent/SECURITY.md`); do not add new ones.
- Dependency cycles: 0; layer violations: 1 (see `readmenator-agent/GOTCHAS.md`).

## 4. Style norms

Declared:
- none declared in instruction files (add them to AGENTS.md or record them in section 7)

Measured baseline:
- py: 8 files, 194 symbols; docstrings on 17% of symbols; functions snake_case (100%); types PascalCase (100%); median file 206 lines, max 804.
- sh: 1 files, 2 symbols; docstrings on 0% of symbols; functions snake_case (100%); median file 77 lines, max 77.
- Tests: 1 files under tests; follow the existing naming (e.g. `test_smoke.py`).

## 5. Minimum deliverables

Declared:
- none declared in instruction files (add them to AGENTS.md or record them in section 7)

Measured baseline:
- Tests pass: `python -m pytest -q`.
- Docstring coverage stays at or above 17%.
- No new security findings at medium or above (current: 0).
- No new dependency cycles (current: 0).
- Files stay under 300 lines where possible (`readmenator . lint`).
- Docs refreshed: `readmenator . --rebuild`, and decisions recorded in section 7.

## 6. Risks to respect

- God nodes (changes ripple widely): `tui.py`, `client.py`, `identity.py`, `server.py`, `image_renderer.py`
- Hotspots (complex and central): `server.py`, `tui.py`, `client.py`, `image_renderer.py`, `identity.py`
- Full blast radius: `readmenator-agent/GOTCHAS.md`; findings: `readmenator-agent/SECURITY.md`.

## 7. Session log (preserved across rebuilds)

Append with `readmenator . remember "<note>" --kind <kind> --sem "synonym, synonym"` (kinds: business, decision, rule, workflow, style, deliverable, gotcha, todo, note) or the MCP tool `readmenator.remember`. Record business rules, decisions and their reasons, workflow changes, and anything the next session must not rediscover. `--sem` seeds 3-5 synonyms at write time so `readmenator . recall` finds the note without embeddings.

<!-- readmenator:memory:notes:begin -->
<!-- readmenator:memory:notes:end -->
