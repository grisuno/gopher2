# Polyglot Codebase Knowledge Graph

> Generated offline by **readmenator**. 9 files, 196 symbols, 97 imports. Supports C, C++, Python, Go, Rust, JS/TS, Java, C#, Shell, PHP, Dart, GDScript, Nim, ASM, Ruby, Swift, Kotlin, Scala, Lua, Elixir.
> No LLMs. No tokens. Pure static analysis. See more [here](https://github.com/grisuno/ReadMenator)

**Start here:** Statistics Dashboard for scope, God Nodes for blast radius, Architecture Reference for per-file API. Agents: prefer `readmenator-agent/INDEX.md` + `SYMBOLS.md`.

**Wiki:** prefer `readmenator-wiki/index.md` for progressive disclosure: one synthesis page per community, `connections.json` with EXTRACTED vs INFERRED confidence, `queries.md` log, `REPORT.md` audit.

**Confidence:** EXTRACTED = parsed from source, INFERRED = heuristic bridge, AMBIGUOUS = reported, never hidden. See `readmenator-wiki/REPORT.md`.

**Total Files Parsed:** 9 | **Total Symbols Extracted:** 196 | **Total Imports:** 97
 | **Resolved Imports:** 14

<!-- ranking_model: v1.0 | weights: {ppr:0.45,auth:0.2,test:0.15,doc:0.1,fresh:0.1} | alpha:0.85 | commit:b79b10a | date:2026-07-18 -->


## Table of Contents

1. [Statistics Dashboard](#statistics-dashboard)
2. [Architectural Layers](#architectural-layers)
3. [Architecture Overview](#architecture-overview)
4. [Execution Flows](#execution-flows)
5. [Ranked Context](#ranked-context)
6. [God Nodes](#god-nodes)
7. [Community Analysis](#community-analysis)
8. [Surprising Connections](#surprising-connections)
9. [Suggested Questions](#suggested-questions)
10. [Force-Graph Explorer](#force-graph-explorer)
11. [Corpus Analytics](#corpus-analytics)
12. [Hotspot Analysis](#hotspot-analysis)
13. [Change Impact Analysis](#change-impact-analysis)
14. [Architecture Violations](#architecture-violations)
15. [Suggested Linting Rules](#suggested-linting-rules)
16. [Dataflow Analysis](#dataflow-analysis)
17. [Concept Graph](#concept-graph)
18. [Orphans](#orphans)
19. [Query Recipes](#query-recipes)
20. [Structural Knowledge Map](#structural-knowledge-map)
21. [UML Class Diagram](#uml-class-diagram)
22. [Code Property Graph](#code-property-graph)
23. [Architecture Reference](#architecture-reference)
    - [PY (8 files)](#py-8-files)
    - [SH (1 files)](#sh-1-files)

---

## Statistics Dashboard

| Metric | Value |
|--------|-------|
| Total Files | 9 |
| Total Symbols | 196 |
| Total Imports | 97 |
| Call Edges | 1284 |
| Inheritance Edges | 2 |
| Languages | 2 |
| Avg Symbols/File | 21.8 |
| Avg Imports/File | 10.8 |
| Resolved Imports | 14 |

### Top Files by Import Count (Fan-Out)

| File | Imports | Symbols | Language |
|------|---------|---------|----------|
| `server.py` | 32 | 35 | py |
| `client.py` | 22 | 34 | py |
| `tui.py` | 18 | 84 | py |
| `image_renderer.py` | 9 | 9 | py |
| `identity.py` | 7 | 21 | py |
| `test_smoke.py` | 5 | 4 | py |
| `ansi_widgets.py` | 3 | 7 | py |
| `app.py` | 1 | 0 | py |

---

## Architectural Layers

Auto-detected from path patterns, naming conventions, and imported frameworks.

| Layer | Files |
|-------|-------|
| utility | 5 |
| presentation | 2 |
| infrastructure | 1 |
| testing | 1 |

### presentation

- `ansi_widgets.py` (py, 7 symbols)
- `image_renderer.py` (py, 9 symbols)

### utility

- `app.py` (py, 0 symbols)
- `identity.py` (py, 21 symbols)
- `install.sh` (sh, 2 symbols)
- `server.py` (py, 35 symbols)
- `tui.py` (py, 84 symbols)

### infrastructure

- `client.py` (py, 34 symbols)

### testing

- `test_smoke.py` (py, 4 symbols)

---

## Architecture Overview

3 components stacked in 2 dependency tiers (weighted Eades-Lin-Smyth ordering: arrows point from dependent to dependency, top to bottom). Labels are import counts, thick arrows the top quartile; 0 transitively implied edges are omitted. Dashed red arrows are upward dependencies: the smallest set of imports that closes every cycle and breaks the layering. Cyan components hold entry points. Interactive version: `readmenator-apidocs/index.html#/flows`.

Upward dependencies to fix first: `root: server` -> `root: tui` (1 imports)

```mermaid
flowchart TB
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    subgraph lane_0["Tier 1 - entry / orchestration"]
        direction LR
        n_c0["root: tui<br/>4 files, 139 symbols<br/>Core / utility"]:::entry
        n_d__root_["(root)<br/>1 files, 2 symbols<br/>Core / utility"]:::default
    end
    subgraph lane_1["Tier 2 - foundation"]
        direction LR
        n_c1["root: server<br/>3 files, 51 symbols<br/>Presentation / entry"]:::entry
    end
    n_c0 ==>|"2"| n_c1
    n_c0 <-.-|"1 upward"| n_c1
    linkStyle 1 stroke:#f87171,stroke-width:2px;
    n_c0 ~~~ n_c1
```

---

## Execution Flows

Entry points are scored from `__main__` guards, `main` functions, entry-style names and files, and call-graph sources. Each flow walks resolved calls in call-site order (depth <= 4, <= 40 steps); numbers give the call order, dashed arrows revisit an already expanded callee, red arrows are recursion. Interactive version with zoom and per-node docs: `readmenator-apidocs/index.html#/flows`.

### `server.main`

`server.py:712`, score 9: entry-style name `main`; defined in entry file `server.py`; called from the `__main__` guard.

Control flow:

```mermaid
flowchart TB
    classDef decision fill:#1e1b4b,stroke:#a78bfa,color:#ede9fe;
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_s1(["start server.main"]):::entry
    n_s2["load_selectors()"]:::default
    n_s3{"not QUIET?"}:::decision
    n_s4[/"try"/]:::default
    n_s5{{"while True"}}:::decision
    n_s6["close()"]:::default
    n_s7(["end"]):::entry
    n_s1 --> n_s2
    n_s2 --> n_s3
    n_s3 -->|"yes"| n_s4
    n_s3 -->|"no"| n_s4
    n_s4 --> n_s5
    n_s5 -.->|"each"| n_s5
    n_s5 -->|"done"| n_s6
    n_s4 -->|"except KeyboardInterrupt"| n_s6
    n_s6 --> n_s7
    linkStyle 5 stroke:#f87171,stroke-width:2px;
```

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_server_py__main["server.main<br/>server.py:712"]:::entry
    n_server_py__load_selectors["server.load_selectors<br/>server.py:302"]:::default
    n_server_py__main -->|"1"| n_server_py__load_selectors
```

### `client (__main__)`

`client.py:719`, score 8: `if __name__ == "__main__"` guard.

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    classDef external fill:#1a1530,stroke:#a78bfa,color:#ede9fe;
    n_client_py___main_["client (__main__)<br/>client.py"]:::entry
    n_client_py__main["client.main<br/>client.py:669"]:::default
    n_client_py__forget_server_fingerprint["client.forget_server_fingerprint<br/>client.py:141"]:::default
    n_client_py__get_known_hosts_path["client.get_known_hosts_path<br/>client.py:119"]:::default
    n_identity_py__gopher2_home["identity.gopher2_home<br/>identity.py:13"]:::external
    n_client_py__browse["client.browse<br/>Browser mode (no trackers): back/forward hist...<br/>client.py:569"]:::default
    n_client_py__fetch_gopher2["client.fetch_gopher2<br/>Return (content, host, port, connection) so a...<br/>client.py:341"]:::default
    n_client_py__Gopher2Connection["client.Gopher2Connection<br/>Persistent encrypted connection (X25519 + HKD...<br/>client.py:216"]:::default
    n_client_py___term_width["client._term_width<br/>client.py:155"]:::default
    n_client_py__play_animation_if_needed["client.play_animation_if_needed<br/>Play the animation if base_selector == '/anim'.<br/>client.py:364"]:::default
    n_client_py__SecureSession["client.SecureSession<br/>Negotiates an ephemeral AES key via ECDH (X25...<br/>client.py:26"]:::default
    n_client_py__get_public_key_bytes["client.SecureSession.get_public_key_bytes<br/>Return the serialized public key (32 bytes).<br/>client.py:49"]:::default
    n_client_py__get_saved_fingerprint["client.get_saved_fingerprint<br/>client.py:127"]:::default
    n_client_py__derive_shared_key["client.SecureSession.derive_shared_key<br/>Deriva la clave compartida usando ECDH + HKDF.<br/>client.py:56"]:::default
    n_client_py__encrypt["client.SecureSession.encrypt<br/>Encrypt plaintext -#gt; nonce (12) + ciphertext...<br/>client.py:77"]:::default
    n_client_py__decrypt["client.SecureSession.decrypt<br/>Decrypt nonce + ciphertext -#gt; plaintext.<br/>client.py:87"]:::default
    n_client_py__display_content["client.display_content<br/>Display content.<br/>client.py:503"]:::default
    n_client_py__extract_links["client.extract_links<br/>Split machine block LINKS:a|b -#gt; (clean text,...<br/>client.py:467"]:::default
    n_client_py__extract_forms["client.extract_forms<br/>Separa bloques FORM:{json} -#gt; (texto limpio,...<br/>client.py:477"]:::default
    n_client_py___navigate["client._navigate<br/>Resolve link (internal or gopher://) -#gt; (hist...<br/>client.py:543"]:::default
    n_client_py___submit_form["client._submit_form<br/>Ask field by field in the terminal.<br/>client.py:553"]:::default
    n_client_py__build_query["client.build_query<br/>action + dict -#gt; '/base?k=v&...' con quote.<br/>client.py:494"]:::default
    n_client_py___main_ -->|"1"| n_client_py__main
    n_client_py__main -->|"1"| n_client_py__forget_server_fingerprint
    n_client_py__forget_server_fingerprint -->|"1"| n_client_py__get_known_hosts_path
    n_client_py__get_known_hosts_path -->|"1"| n_identity_py__gopher2_home
    n_client_py__main -->|"2"| n_client_py__browse
    n_client_py__browse -->|"1"| n_client_py__fetch_gopher2
    n_client_py__fetch_gopher2 -->|"1"| n_client_py__Gopher2Connection
    n_client_py__fetch_gopher2 -->|"2"| n_client_py___term_width
    n_client_py__browse -->|"2"| n_client_py__play_animation_if_needed
    n_client_py__play_animation_if_needed -->|"1"| n_client_py__SecureSession
    n_client_py__play_animation_if_needed -->|"2"| n_client_py__get_public_key_bytes
    n_client_py__play_animation_if_needed -->|"3"| n_client_py__get_saved_fingerprint
    n_client_py__play_animation_if_needed -->|"4"| n_client_py__derive_shared_key
    n_client_py__play_animation_if_needed -->|"5"| n_client_py__encrypt
    n_client_py__play_animation_if_needed -->|"6"| n_client_py__decrypt
    n_client_py__browse -->|"3"| n_client_py__display_content
    n_client_py__display_content -->|"1"| n_client_py__extract_links
    n_client_py__display_content -->|"2"| n_client_py__extract_forms
    n_client_py__browse -->|"4"| n_client_py___navigate
    n_client_py__browse -->|"5"| n_client_py___submit_form
    n_client_py__browse -->|"6"| n_client_py__build_query
    n_client_py__main -.-> n_client_py__fetch_gopher2
    n_client_py__main -.-> n_client_py__play_animation_if_needed
    n_client_py__main -.-> n_client_py__display_content
```

Cross-file sequence:

```mermaid
sequenceDiagram
    autonumber
    participant p_client_py as client.py
    participant p_identity_py as identity.py
    p_client_py->>p_identity_py: gopher2_home()
```

### `identity (__main__)`

`identity.py:186`, score 8: `if __name__ == "__main__"` guard.

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_identity_py___main_["identity (__main__)<br/>identity.py"]:::entry
    n_identity_py__main["identity.main<br/>identity.py:150"]:::default
    n_identity_py__load_or_create["identity.Identity.load_or_create<br/>identity.py:37"]:::default
    n_identity_py__identity_path["identity.identity_path<br/>identity.py:17"]:::default
    n_identity_py__gopher2_home["identity.gopher2_home<br/>identity.py:13"]:::default
    n_identity_py__TrustStore["identity.TrustStore<br/>identity.py:78"]:::default
    n_identity_py__attest["identity.TrustStore.attest<br/>identity.py:114"]:::default
    n_identity_py__sign["identity.Identity.sign<br/>identity.py:65"]:::default
    n_identity_py__get["identity.TrustStore.get<br/>identity.py:98"]:::default
    n_identity_py___save["identity.TrustStore._save<br/>identity.py:91"]:::default
    n_identity_py__set_level["identity.TrustStore.set_level<br/>identity.py:106"]:::default
    n_identity_py__score["identity.TrustStore.score<br/>identity.py:137"]:::default
    n_identity_py__verify_attestation["identity.TrustStore.verify_attestation<br/>identity.py:130"]:::default
    n_identity_py__verify["identity.Identity.verify<br/>identity.py:69"]:::default
    n_identity_py___main_ -->|"1"| n_identity_py__main
    n_identity_py__main -->|"1"| n_identity_py__load_or_create
    n_identity_py__load_or_create -->|"1"| n_identity_py__identity_path
    n_identity_py__identity_path -->|"1"| n_identity_py__gopher2_home
    n_identity_py__main -->|"2"| n_identity_py__gopher2_home
    n_identity_py__main -->|"3"| n_identity_py__TrustStore
    n_identity_py__main -->|"4"| n_identity_py__attest
    n_identity_py__attest -->|"1"| n_identity_py__sign
    n_identity_py__attest -->|"2"| n_identity_py__get
    n_identity_py__attest -->|"3"| n_identity_py___save
    n_identity_py__main -->|"5"| n_identity_py__set_level
    n_identity_py__set_level -.-> n_identity_py__get
    n_identity_py__set_level -.-> n_identity_py___save
    n_identity_py__main -.-> n_identity_py__get
    n_identity_py__main -->|"6"| n_identity_py__score
    n_identity_py__score -.-> n_identity_py__get
    n_identity_py__score -->|"1"| n_identity_py__verify_attestation
    n_identity_py__verify_attestation -->|"1"| n_identity_py__verify
```

---

## Ranked Context

Files ranked by composite score for the current query context. The ranking combines Personalized PageRank (query relevance), global authority, test coverage, documentation coverage, and code freshness. Model: v1.0.

| Rank | File | Composite | PPR | Authority | Test | Doc |
|------|------|-----------|-----|-----------|------|-----|
| 1 | `image_renderer.py` | 0.2452 | 0.2235 | 0.2235 | 0.00 | 1.00 |
| 2 | `app.py` | 0.1667 | 0.1026 | 0.1026 | 0.00 | 1.00 |
| 3 | `client.py` | 0.1352 | 0.1265 | 0.1265 | 0.00 | 0.53 |
| 4 | `identity.py` | 0.1313 | 0.1947 | 0.1947 | 0.00 | 0.05 |
| 5 | `server.py` | 0.0807 | 0.0846 | 0.0846 | 0.00 | 0.26 |
| 6 | `ansi_widgets.py` | 0.0786 | 0.0990 | 0.0990 | 0.00 | 0.14 |
| 7 | `tui.py` | 0.0562 | 0.0846 | 0.0846 | 0.00 | 0.01 |
| 8 | `test_smoke.py` | 0.0550 | 0.0846 | 0.0846 | 0.00 | 0.00 |
| 9 | `install.sh` | 0.0500 | 0.0000 | 0.0000 | 0.00 | 0.50 |

---

## God Nodes

Most architecturally central files ranked by combined import/export degree and symbol richness.

| File | Score | Connections | PageRank |
|------|-------|-------------|----------|
| `tui.py` | 16.4 | | 0.0846 |
| `client.py` | 11.4 | | 0.1265 |
| `identity.py` | 10.1 | | 0.1947 |
| `server.py` | 9.5 | | 0.0846 |
| `image_renderer.py` | 8.9 | | 0.2235 |
| `test_smoke.py` | 6.4 | | 0.0846 |
| `ansi_widgets.py` | 2.7 | | 0.0990 |
| `app.py` | 2.0 | | 0.1026 |
| `install.sh` | 0.2 | | 0.0000 |

---

## Community Analysis

Files grouped by import-based community detection. Cohesion measures how tightly connected each community is internally.

### root: tui (Cohesion: 0.60)

**5 files** in this community:

- `app.py` (py, 0 symbols)
- `client.py` (py, 34 symbols)
- `identity.py` (py, 21 symbols)
- `test_smoke.py` (py, 4 symbols)
- `tui.py` (py, 84 symbols)

### root: server (Cohesion: 0.33)

**3 files** in this community:

- `ansi_widgets.py` (py, 7 symbols)
- `image_renderer.py` (py, 9 symbols)
- `server.py` (py, 35 symbols)

---

## Surprising Connections

Files in different communities connected through 3+ indirect hops.

- `ansi_widgets.py` <-> `app.py` (4 hops, across 2 communities)
- `ansi_widgets.py` <-> `client.py` (3 hops, across 2 communities)
- `ansi_widgets.py` <-> `test_smoke.py` (3 hops, across 2 communities)
- `ansi_widgets.py` <-> `tui.py` (3 hops, across 2 communities)
- `app.py` <-> `server.py` (3 hops, across 2 communities)

---

## Suggested Questions

Auto-generated exploration prompts based on graph structure:

- What does tui.py depend on, and what depends on it? (4 connections)
- What does client.py depend on, and what depends on it? (4 connections)
- What does identity.py depend on, and what depends on it? (4 connections)
- How are the 5 files in 'root: tui' related to each other?
- Why are ansi_widgets.py and app.py connected through 4 hops across 2 communities?

---

## Force-Graph Explorer

Heterogeneous explorer payload (files, communities, layers, externals) rendered with force-graph physics, stable family colors, log2 node sizing, and convex-hull community overlays. Open `readmenator-maps/graph-force.html` (linked from the maps gallery) or run `explorer`.

- Nodes: 47 (community: 2, external: 32, file: 9, layer: 4)
- Edges: 114

---

## Corpus Analytics

Attribution funnel and distributions for the explorer dashboard.

- Files: 9 | With symbols: 8 | Attributed: 8 | God nodes: 9 | Symbols: 196

- Layer `utility`: 5 files
- Layer `presentation`: 2 files
- Layer `infrastructure`: 1 files
- Layer `testing`: 1 files

- Language `py`: 8 files
- Language `sh`: 1 files

---

## Hotspot Analysis

Files ranked by combined complexity (symbol count) and centrality (connection count). High-scoring files are architecturally critical and may need refactoring attention.

| File | Complexity | Centrality | Combined | Symbols | Connections |
|------|-----------|------------|----------|---------|-------------|
| `image_renderer.py` | 0.107 | 0.405 | 0.286 | 9 | 15 |
| `app.py` | 0.000 | 0.054 | 0.032 | 0 | 2 |
| `client.py` | 0.405 | 0.703 | 0.584 | 34 | 26 |
| `identity.py` | 0.250 | 0.297 | 0.278 | 21 | 11 |
| `server.py` | 0.417 | 1.000 | 0.767 | 35 | 37 |
| `ansi_widgets.py` | 0.083 | 0.108 | 0.098 | 7 | 4 |
| `tui.py` | 1.000 | 0.595 | 0.757 | 84 | 22 |
| `test_smoke.py` | 0.048 | 0.216 | 0.149 | 4 | 8 |
| `install.sh` | 0.024 | 0.000 | 0.009 | 2 | 0 |

---

## Dataflow Analysis

Procedural intra-function dataflow findings (zero tokens, regex-based heuristics, all INFERRED). Each lead is grounded at file:line for manual review.

**3 findings** (UNCHECKED_ALLOC: 3).

| File | Function | Line | Kind | Variable | Description |
|------|----------|------|------|----------|-------------|
| `identity.py` | `load_or_create` | 50 | `UNCHECKED_ALLOC` | `fd` | Result of allocator stored in `fd` is never checked against NULL. |
| `server.py` | `load_server_key` | 103 | `UNCHECKED_ALLOC` | `fd` | Result of allocator stored in `fd` is never checked against NULL. |
| `server.py` | `main` | 719 | `UNCHECKED_ALLOC` | `sock` | Result of allocator stored in `sock` is never checked against NULL. |

---

## Concept Graph

Semantic second-brain layer: nouns are concept nodes, verbs are edges. Each noun maps atomically to a file set (EXTRACTED); each verb aggregates structural imports, calls, and inherits into consumes, invokes, extends, depends_on, or bridges (INFERRED).

**50 concepts, 100 relations.**

| Concept | Files | Mentions |
|---------|-------|----------|
| `path` | 5 | 11 |
| `server` | 5 | 11 |
| `public` | 4 | 12 |
| `animation` | 4 | 9 |
| `get` | 4 | 8 |
| `split` | 4 | 6 |
| `gopher` | 4 | 5 |
| `action` | 3 | 21 |
| `ansi` | 3 | 14 |
| `key` | 3 | 12 |
| `width` | 3 | 10 |
| `frame` | 3 | 9 |
| `load` | 3 | 8 |
| `render` | 3 | 8 |
| `block` | 3 | 7 |
| `form` | 3 | 7 |
| `identity` | 3 | 7 |
| `selector` | 3 | 7 |
| `client` | 3 | 6 |
| `links` | 3 | 6 |
| `terminal` | 3 | 6 |
| `trust` | 3 | 6 |
| `bytes` | 3 | 4 |
| `error` | 3 | 4 |
| `gopher2` | 3 | 4 |
| `verify` | 3 | 4 |
| `ask` | 3 | 3 |
| `parse` | 3 | 3 |
| `save` | 3 | 3 |
| `secure` | 3 | 3 |

### Verb Edges

| Source | Verb | Target | Strength | Evidence |
|--------|------|--------|----------|----------|
| `animation` | `depends_on` | `gopher2` | 1.00 | 8 |
| `animation` | `depends_on` | `path` | 1.00 | 8 |
| `animation` | `depends_on` | `public` | 1.00 | 8 |
| `action` | `depends_on` | `gopher2` | 0.88 | 7 |
| `action` | `depends_on` | `path` | 0.88 | 7 |
| `action` | `depends_on` | `public` | 0.88 | 7 |
| `ask` | `depends_on` | `gopher2` | 0.88 | 7 |
| `ask` | `depends_on` | `path` | 0.88 | 7 |
| `ask` | `depends_on` | `public` | 0.88 | 7 |
| `form` | `depends_on` | `gopher2` | 0.88 | 7 |
| `form` | `depends_on` | `path` | 0.88 | 7 |
| `form` | `depends_on` | `public` | 0.88 | 7 |
| `get` | `depends_on` | `gopher2` | 0.88 | 7 |
| `get` | `depends_on` | `path` | 0.88 | 7 |
| `get` | `depends_on` | `public` | 0.88 | 7 |
| `links` | `depends_on` | `gopher2` | 0.88 | 7 |
| `links` | `depends_on` | `path` | 0.88 | 7 |
| `links` | `depends_on` | `public` | 0.88 | 7 |
| `path` | `depends_on` | `gopher2` | 0.88 | 7 |
| `path` | `depends_on` | `public` | 0.88 | 7 |
| `secure` | `depends_on` | `gopher2` | 0.88 | 7 |
| `secure` | `depends_on` | `path` | 0.88 | 7 |
| `secure` | `depends_on` | `public` | 0.88 | 7 |
| `selector` | `depends_on` | `gopher2` | 0.88 | 7 |
| `selector` | `depends_on` | `path` | 0.88 | 7 |
| `selector` | `depends_on` | `public` | 0.88 | 7 |
| `session` | `depends_on` | `gopher2` | 0.88 | 7 |
| `session` | `depends_on` | `path` | 0.88 | 7 |
| `session` | `depends_on` | `public` | 0.88 | 7 |
| `split` | `depends_on` | `gopher2` | 0.88 | 7 |

### Dialectic Prompts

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

---

## Change Impact Analysis

Files sorted by how many other files would be affected if they changed. High-impact files should be changed with caution.

| File | Direct Dependents | Transitive Dependents | Total Impact |
|------|------------------|----------------------|--------------|
| `identity.py` | 4 | 0 | 4 |
| `image_renderer.py` | 4 | 0 | 4 |
| `client.py` | 2 | 0 | 2 |
| `ansi_widgets.py` | 1 | 0 | 1 |
| `app.py` | 1 | 0 | 1 |
| `install.sh` | 0 | 0 | 0 |
| `server.py` | 0 | 0 | 0 |
| `test_smoke.py` | 0 | 0 | 0 |
| `tui.py` | 0 | 0 | 0 |

---

## Architecture Violations

Violations of architectural layer rules detected in the import graph. **1 strict violations, 0 warnings.**

| Source | Source Layer | Target | Target Layer | Description | Severity |
|--------|-------------|--------|-------------|-------------|----------|
| `test_smoke.py` | testing | `image_renderer.py` | presentation | testing must not import presentation | strict |

---

## Suggested Linting Rules

Automatically suggested linting and security rules based on patterns detected in the codebase. These can be exported as Semgrep rules using the `--export-rules` flag.

| Rule ID | Severity | Description | Language | Matches |
|---------|----------|-------------|----------|---------|
| `RM001` | info | Large number of functions in py: 182 total | py | 182 |
| `RM002` | info | Print statement found (consider logging instead) | python | 36 |

---

## Orphans

Files with no documentation or low connectivity. These are candidates for documentation investment or cleanup.

- `test_smoke.py` (4 symbols, no doc)

---

## Query Recipes

Example queries you can run against this knowledge base using the ranking engine:

```
# Find files most relevant to a concept
readmenator query "Where is the import resolver implemented?"

# Rank files by relevance to a topic
readmenator query "How does documentation generation work?"

# Explain why a file ranks highly
readmenator query "explain readmenator/_documentation.py"

# Trace dependency paths with ranked context
readmenator query "path from CLI to exporter"
```

The ranking model uses the following signals:

- **Personalized PageRank** (45% weight): query-specific relevance via seed propagation
- **Global Authority** (20% weight): structural importance via standard PageRank
- **Test Coverage** (15% weight): fraction of symbols referenced in test files
- **Doc Coverage** (10% weight): presence of docstrings and file-level docs
- **Freshness** (10% weight): recent modification activity

Results include score decomposition and justification paths for each ranked item.

---

## Structural Knowledge Map

> **Note:** The visual graph below has been intelligently pruned to the top 300 most relevant nodes to prevent rendering crashes. Full details of all files are documented in the Architecture Reference.

```mermaid
graph LR
    classDef mod fill:#1e1e1e,stroke:#ff6666,stroke-width:2px,color:#fff;
    classDef cls fill:#2d2d2d,stroke:#4ec9b0,stroke-width:2px,color:#fff;
    classDef fn fill:#333,stroke:#dcdcaa,stroke-width:1px,color:#dcdcaa;
    classDef ext fill:#111,stroke:#666,stroke-dasharray:5 5,color:#aaa;
    subgraph community_1 ["root: server"]
    server_py["server.py (py)"]
    class server_py mod;
    server_py_SecureSession["SecureSession"]
    class server_py_SecureSession cls;
    server_py --> server_py_SecureSession
    server_py__server_key_path["_server_key_path"]
    class server_py__server_key_path fn;
    server_py --> server_py__server_key_path
    server_py_load_server_key["load_server_key"]
    class server_py_load_server_key fn;
    server_py --> server_py_load_server_key
    server_py_recv_exact["recv_exact"]
    class server_py_recv_exact fn;
    server_py --> server_py_recv_exact
    server_py__replay_seen["_replay_seen"]
    class server_py__replay_seen fn;
    server_py --> server_py__replay_seen
    end
    subgraph community_0 ["root: tui"]
    client_py["client.py (py)"]
    class client_py mod;
    tui_py["tui.py (py)"]
    class tui_py mod;
    image_renderer_py["image_renderer.py (py)"]
    class image_renderer_py mod;
    tests_test_smoke_py["test_smoke.py (py)"]
    class tests_test_smoke_py mod;
    identity_py["identity.py (py)"]
    class identity_py mod;
    ansi_widgets_py["ansi_widgets.py (py)"]
    class ansi_widgets_py mod;
    app_py["app.py (py)"]
    class app_py mod;
    install_sh["install.sh (sh)"]
    class install_sh mod;
    end
    client_py -- resolved_imports --> identity_py
    client_py -- resolved_imports --> image_renderer_py
    server_py -- resolved_imports --> ansi_widgets_py
    server_py -- resolved_imports --> identity_py
    server_py -- resolved_imports --> image_renderer_py
    server_py -- resolved_imports --> image_renderer_py
    server_py -- resolved_imports --> image_renderer_py
    tests_test_smoke_py -- resolved_imports --> identity_py
    tests_test_smoke_py -- resolved_imports --> image_renderer_py
    tests_test_smoke_py -- resolved_imports --> client_py
    tui_py -- resolved_imports --> app_py
    tui_py -- resolved_imports --> client_py
    tui_py -- resolved_imports --> identity_py
    tui_py -- resolved_imports --> image_renderer_py
    ext_time["time"]
    class ext_time ext;
    ansi_widgets_py -.->|imports| ext_time
    ext_math["math"]
    class ext_math ext;
    ansi_widgets_py -.->|imports| ext_math
    ext_typing["typing"]
    class ext_typing ext;
    ansi_widgets_py -.->|imports| ext_typing
    ext_os["os"]
    class ext_os ext;
    app_py -.->|imports| ext_os
    ext_socket["socket"]
    class ext_socket ext;
    client_py -.->|imports| ext_socket
    ext_sys["sys"]
    class ext_sys ext;
    client_py -.->|imports| ext_sys
    ext_base64["base64"]
    class ext_base64 ext;
    client_py -.->|imports| ext_base64
    ext_argparse["argparse"]
    class ext_argparse ext;
    client_py -.->|imports| ext_argparse
    ext_logging["logging"]
    class ext_logging ext;
    client_py -.->|imports| ext_logging
    ext_urllib_parse["urllib.parse"]
    class ext_urllib_parse ext;
    client_py -.->|imports| ext_urllib_parse
    ext_cryptography_hazmat_primitives_ciphers_aead["cryptography.hazmat.primitives.ciphers.aead"]
    class ext_cryptography_hazmat_primitives_ciphers_aead ext;
    client_py -.->|imports| ext_cryptography_hazmat_primitives_ciphers_aead
    ext_cryptography_exceptions["cryptography.exceptions"]
    class ext_cryptography_exceptions ext;
    client_py -.->|imports| ext_cryptography_exceptions
    client_py -.->|imports| ext_time
    ext_cryptography_hazmat_primitives_asymmetric["cryptography.hazmat.primitives.asymmetric"]
    class ext_cryptography_hazmat_primitives_asymmetric ext;
    client_py -.->|imports| ext_cryptography_hazmat_primitives_asymmetric
    ext_cryptography_hazmat_primitives["cryptography.hazmat.primitives"]
    class ext_cryptography_hazmat_primitives ext;
    client_py -.->|imports| ext_cryptography_hazmat_primitives
    ext_cryptography_hazmat_primitives_kdf_hkdf["cryptography.hazmat.primitives.kdf.hkdf"]
    class ext_cryptography_hazmat_primitives_kdf_hkdf ext;
    client_py -.->|imports| ext_cryptography_hazmat_primitives_kdf_hkdf
    client_py -.->|imports| ext_cryptography_hazmat_primitives_ciphers_aead
    client_py -.->|imports| ext_cryptography_hazmat_primitives
    client_py -.->|imports| ext_os
    client_py -.->|imports| ext_sys
    ext_identity["identity"]
    class ext_identity ext;
    client_py -.->|imports| ext_identity
    ext_json["json"]
    class ext_json ext;
    client_py -.->|imports| ext_json
    client_py -.->|imports| ext_urllib_parse
    ext_shutil["shutil"]
    class ext_shutil ext;
    client_py -.->|imports| ext_shutil
    ext_image_renderer["image_renderer"]
    class ext_image_renderer ext;
    client_py -.->|imports| ext_image_renderer
    ext_re["re"]
    class ext_re ext;
    client_py -.->|imports| ext_re
    identity_py -.->|imports| ext_argparse
    identity_py -.->|imports| ext_json
    identity_py -.->|imports| ext_os
    identity_py -.->|imports| ext_sys
    identity_py -.->|imports| ext_time
    identity_py -.->|imports| ext_cryptography_hazmat_primitives
    identity_py -.->|imports| ext_cryptography_hazmat_primitives_asymmetric
    image_renderer_py -.->|imports| ext_os
    image_renderer_py -.->|imports| ext_re
    image_renderer_py -.->|imports| ext_shutil
    ext_functools["functools"]
    class ext_functools ext;
    image_renderer_py -.->|imports| ext_functools
    image_renderer_py -.->|imports| ext_typing
    ext_PIL["PIL"]
    class ext_PIL ext;
    image_renderer_py -.->|imports| ext_PIL
    image_renderer_py -.->|imports| ext_PIL
    image_renderer_py -.->|imports| ext_PIL
    image_renderer_py -.->|imports| ext_PIL
    server_py -.->|imports| ext_socket
    ext_threading["threading"]
    class ext_threading ext;
    server_py -.->|imports| ext_threading
    server_py -.->|imports| ext_json
    server_py -.->|imports| ext_os
    server_py -.->|imports| ext_time
    server_py -.->|imports| ext_logging
    ext_io["io"]
    class ext_io ext;
    server_py -.->|imports| ext_io
    server_py -.->|imports| ext_sys
```

---

## UML Class Diagram

Auto-generated Mermaid class diagrams from parsed class-level symbols, split into groups of at most 6 classes so each diagram stays readable. Per-module class diagrams with exact members live in `readmenator-apidocs/modules/`.

#### `client.py`, `identity.py`, `server.py`

```mermaid
classDiagram
  direction LR
  class client_py_SecureSession {
    <<class>>
    +decrypt_response(b64_data)
    +get_known_hosts_path()
    +save_server_fingerprint(host, port, fingerprint)
    +get_saved_fingerprint(host, port)
    +forget_server_fingerprint(host, port)
    +_term_width(default)
    +recv_exact(sock, n)
    +socks5_connect(proxy, host, port, timeout)
    +get_identity()
    +fetch_frames(conn, base_selector, max_frames)
  }
  class client_py_Gopher2Connection {
    <<class>>
    +decrypt_response(b64_data)
    +get_known_hosts_path()
    +save_server_fingerprint(host, port, fingerprint)
    +get_saved_fingerprint(host, port)
    +forget_server_fingerprint(host, port)
    +_term_width(default)
    +recv_exact(sock, n)
    +socks5_connect(proxy, host, port, timeout)
    +get_identity()
    +fetch_frames(conn, base_selector, max_frames)
  }
  class identity_py_Identity {
    <<class>>
    +gopher2_home()
    +identity_path()
    +trust_path()
    +fingerprint(pub_hex)
    +main(argv)
    +__init__(self, private_key)
    +load_or_create(cls, path)
    +public_hex(self)
    +fingerprint(self)
    +sign(self, data)
  }
  class identity_py_TrustStore {
    <<class>>
    +gopher2_home()
    +identity_path()
    +trust_path()
    +fingerprint(pub_hex)
    +main(argv)
    +__init__(self, private_key)
    +load_or_create(cls, path)
    +public_hex(self)
    +fingerprint(self)
    +sign(self, data)
  }
  class server_py_SecureSession {
    <<class>>
    +_server_key_path()
    +load_server_key()
    +recv_exact(conn, n)
    +_replay_seen(sig_hex, ts)
    +load_authorized_keys()
    +split_request(selector)
    +verify_auth(base_selector, fields)
    +markdown_to_ansi(md_text)
    +load_selectors()
    +safe_print()
  }
```

#### `tui.py`

```mermaid
classDiagram
  direction LR
  class tui_py_Page {
    <<class>>
    +parse_url(url, default_host, default_port)
    +bookmarks_path()
    +load_bookmarks()
    +save_bookmarks(items)
    +main()
    +__init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)
    +__init__(self, host, port, selector)
    +selector(self)
    +__init__(self, host, port, fingerprint)
    +compose(self)
  }
  class tui_py_TabState {
    <<class>>
    +parse_url(url, default_host, default_port)
    +bookmarks_path()
    +load_bookmarks()
    +save_bookmarks(items)
    +main()
    +__init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)
    +__init__(self, host, port, selector)
    +selector(self)
    +__init__(self, host, port, fingerprint)
    +compose(self)
  }
  class tui_py_TrustScreen {
    <<class>>
    +parse_url(url, default_host, default_port)
    +bookmarks_path()
    +load_bookmarks()
    +save_bookmarks(items)
    +main()
    +__init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)
    +__init__(self, host, port, selector)
    +selector(self)
    +__init__(self, host, port, fingerprint)
    +compose(self)
  }
  class tui_py_FormScreen {
    <<class>>
    +parse_url(url, default_host, default_port)
    +bookmarks_path()
    +load_bookmarks()
    +save_bookmarks(items)
    +main()
    +__init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)
    +__init__(self, host, port, selector)
    +selector(self)
    +__init__(self, host, port, fingerprint)
    +compose(self)
  }
  class tui_py_BookmarksScreen {
    <<class>>
    +parse_url(url, default_host, default_port)
    +bookmarks_path()
    +load_bookmarks()
    +save_bookmarks(items)
    +main()
    +__init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)
    +__init__(self, host, port, selector)
    +selector(self)
    +__init__(self, host, port, fingerprint)
    +compose(self)
  }
  class tui_py_GopherCommands {
    <<class>>
    +parse_url(url, default_host, default_port)
    +bookmarks_path()
    +load_bookmarks()
    +save_bookmarks(items)
    +main()
    +__init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)
    +__init__(self, host, port, selector)
    +selector(self)
    +__init__(self, host, port, fingerprint)
    +compose(self)
  }
  class tui_py_GopherTUI {
    <<class>>
    +parse_url(url, default_host, default_port)
    +bookmarks_path()
    +load_bookmarks()
    +save_bookmarks(items)
    +main()
    +__init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)
    +__init__(self, host, port, selector)
    +selector(self)
    +__init__(self, host, port, fingerprint)
    +compose(self)
  }
```

---

## Code Property Graph

Machine-readable Code Property Graph (CPG) in JSON-LD format. This block allows AI agents to parse the full structural graph without additional file reads. Compatible with GraphRAG pipelines.

```json
{"@context": "https://schema.org", "analysis": {"communities": [{"cohesion": 0.6, "id": 0, "label": "root: tui", "size": 5}, {"cohesion": 0.333, "id": 1, "label": "root: server", "size": 3}], "god_nodes": [{"node_id": "tui.py", "score": 16.4}, {"node_id": "client.py", "score": 11.4}, {"node_id": "identity.py", "score": 10.1}, {"node_id": "server.py", "score": 9.5}, {"node_id": "image_renderer.py", "score": 8.9}, {"node_id": "tests/test_smoke.py", "score": 6.4}, {"node_id": "ansi_widgets.py", "score": 2.7}, {"node_id": "app.py", "score": 2.0}, {"node_id": "install.sh", "score": 0.2}], "surprising_connections": [{"hops": 4, "source": "ansi_widgets.py", "target": "app.py"}, {"hops": 3, "source": "ansi_widgets.py", "target": "client.py"}, {"hops": 3, "source": "ansi_widgets.py", "target": "tests/test_smoke.py"}, {"hops": 3, "source": "ansi_widgets.py", "target": "tui.py"}, {"hops": 3, "source": "app.py", "target": "server.py"}]}, "edges": [{"confidence": "EXTRACTED", "relation": "imports", "source": "ansi_widgets.py", "target": "time"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "ansi_widgets.py", "target": "math"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "ansi_widgets.py", "target": "typing"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "app.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "socket"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "base64"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "argparse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "logging"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "urllib.parse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "cryptography.hazmat.primitives.ciphers.aead"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "cryptography.exceptions"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "time"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "cryptography.hazmat.primitives.asymmetric"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "cryptography.hazmat.primitives"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "cryptography.hazmat.primitives.kdf.hkdf"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "cryptography.hazmat.primitives.ciphers.aead"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "cryptography.hazmat.primitives"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "identity"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "json"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "urllib.parse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "shutil"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "image_renderer"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "client.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "identity.py", "target": "argparse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "identity.py", "target": "json"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "identity.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "identity.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "identity.py", "target": "time"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "identity.py", "target": "cryptography.hazmat.primitives"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "identity.py", "target": "cryptography.hazmat.primitives.asymmetric"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "shutil"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "functools"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "typing"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "PIL"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "PIL"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "PIL"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "image_renderer.py", "target": "PIL"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "socket"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "threading"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "json"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "time"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "logging"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "io"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "datetime"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "cryptography.hazmat.primitives.asymmetric"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "cryptography.hazmat.primitives"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "cryptography.hazmat.primitives.kdf.hkdf"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "cryptography.hazmat.primitives.ciphers.aead"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "signal"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "ansi_widgets"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "identity"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "io"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "threading"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "urllib.parse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "json"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "html"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "image_renderer"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "PIL"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "image_renderer"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "server.py", "target": "image_renderer"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tests/test_smoke.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tests/test_smoke.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tests/test_smoke.py", "target": "identity"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tests/test_smoke.py", "target": "image_renderer"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tests/test_smoke.py", "target": "client"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "argparse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "json"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "threading"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "time"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "functools"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "urllib.parse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "rich.text"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "textual"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "textual.app"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "textual.binding"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "textual.command"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "textual.containers"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "textual.screen"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "textual.widgets"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "client"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "identity"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "tui.py", "target": "image_renderer"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "client.py", "target": "identity.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "client.py", "target": "image_renderer.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "server.py", "target": "ansi_widgets.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "server.py", "target": "identity.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "server.py", "target": "image_renderer.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "server.py", "target": "image_renderer.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "server.py", "target": "image_renderer.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "tests/test_smoke.py", "target": "identity.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "tests/test_smoke.py", "target": "image_renderer.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "tests/test_smoke.py", "target": "client.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "tui.py", "target": "app.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "tui.py", "target": "client.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "tui.py", "target": "identity.py"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "tui.py", "target": "image_renderer.py"}], "generator": "readmenator", "metadata": {"edge_count": 1397, "file_count": 9, "language_count": 2, "symbol_count": 196}, "nodes": [{"doc": "ansi_widgets.py", "id": "ansi_widgets.py", "kind": "module", "label": "ansi_widgets.py", "language": "py", "sha256": "b85ded2fd608ce47", "symbol_count": 7, "symbols": [{"kind": "function", "line": 6, "name": "_clamp", "signature": "def _clamp(value, low, high)"}, {"kind": "function", "line": 9, "name": "_sanitize_key", "signature": "def _sanitize_key(key)"}, {"kind": "function", "line": 14, "name": "_sanitize_value", "signature": "def _sanitize_value(value)"}, {"kind": "function", "line": 20, "name": "bar_chart", "signature": "def bar_chart(data, width, max_bar_width, color_map)"}, {"kind": "function", "line": 75, "name": "bordered_panel", "signature": "def bordered_panel(title, content, style)"}, {"kind": "function", "line": 101, "name": "progress_bar", "signature": "def progress_bar(value, max_val, width)"}, {"kind": "function", "line": 111, "name": "ansi_time_theme", "signature": "def ansi_time_theme()"}]}, {"doc": "app.py  Author: Gris Iscomeback Email: grisiscomeback[at]gmail[dot]com License: GPL v3  Description: convenience launcher for the Gopher 2.0 server.", "id": "app.py", "kind": "module", "label": "app.py", "language": "py", "sha256": "57b21bdb023585b8", "symbol_count": 0, "symbols": []}, {"doc": "client.py", "id": "client.py", "kind": "module", "label": "client.py", "language": "py", "sha256": "9fdc2f120250dfac", "symbol_count": 34, "symbols": [{"doc": "Negotiates an ephemeral AES key via ECDH (X25519) and HKDF.\nProvides encrypt/decrypt methods.", "kind": "class", "line": 26, "name": "SecureSession", "signature": "class SecureSession"}, {"kind": "function", "line": 103, "name": "decrypt_response", "signature": "def decrypt_response(b64_data)"}, {"kind": "function", "line": 119, "name": "get_known_hosts_path", "signature": "def get_known_hosts_path()"}, {"kind": "function", "line": 122, "name": "save_server_fingerprint", "signature": "def save_server_fingerprint(host, port, fingerprint)"}, {"kind": "function", "line": 127, "name": "get_saved_fingerprint", "signature": "def get_saved_fingerprint(host, port)"}, {"kind": "function", "line": 141, "name": "forget_server_fingerprint", "signature": "def forget_server_fingerprint(host, port)"}, {"kind": "function", "line": 155, "name": "_term_width", "signature": "def _term_width(default)"}, {"kind": "function", "line": 163, "name": "recv_exact", "signature": "def recv_exact(sock, n)"}, {"doc": "Open a SOCKS5 tunnel (Tor: 127.0.0.1:9050) to host:port.\nEnables .onion without local DNS resolution.", "kind": "function", "line": 173, "name": "socks5_connect", "signature": "def socks5_connect(proxy, host, port, timeout)"}, {"kind": "function", "line": 208, "name": "get_identity", "signature": "def get_identity()"}, {"doc": "Persistent encrypted connection (X25519 + HKDF + AES-256-GCM).\nReuses the socket across selectors and frames. SSH-style TOFU.", "kind": "class", "line": 216, "name": "Gopher2Connection", "signature": "class Gopher2Connection"}, {"kind": "function", "line": 329, "name": "fetch_frames", "signature": "def fetch_frames(conn, base_selector, max_frames)"}, {"doc": "Return (content, host, port, connection) so animation can follow.\nSends terminal width (\\x1fW=NN) for server-side responsive rendering.", "kind": "function", "line": 341, "name": "fetch_gopher2", "signature": "def fetch_gopher2(url, socks, trust_prompt)"}, {"doc": "Play the animation if base_selector == '/anim'.\nSe detiene al primer frame inexistente (detectado por contenido de error 404).\nRedibujado robusto: home-cursor + clear-down (sin `clear` ni trucos de\nsingle-line erase tricks that drift if a frame has extra/missing \\n).", "kind": "function", "line": 364, "name": "play_animation_if_needed", "signature": "def play_animation_if_needed(base_selector, host, port, session)"}, {"doc": "Split machine block \u001fLINKS:a|b\u001f -> (clean text, [urls]).", "kind": "function", "line": 467, "name": "extract_links", "signature": "def extract_links(content)"}, {"doc": "Separa bloques \u001fFORM:{json}\u001f -> (texto limpio, [forms]).\nFormato servidor: {\"action\": \"/hola\", \"fields\": [{\"name\",\"prompt\",\"default\"}]}.", "kind": "function", "line": 477, "name": "extract_forms", "signature": "def extract_forms(content)"}, {"doc": "action + dict -> '/base?k=v&...' con quote. Sin cookies.", "kind": "function", "line": 494, "name": "build_query", "signature": "def build_query(action, answers)"}, {"doc": "Display content. Multi-frame GIFs are animated. Returns (links, forms).", "kind": "function", "line": 503, "name": "display_content", "signature": "def display_content(content)"}, {"doc": "Resolve link (internal or gopher://) -> (history, idx, host, port).", "kind": "function", "line": 543, "name": "_navigate", "signature": "def _navigate(dest, host0, port0, history, idx)"}, {"doc": "Ask field by field in the terminal. Enter = default.", "kind": "function", "line": 553, "name": "_submit_form", "signature": "def _submit_form(form)"}, {"doc": "Browser mode (no trackers): back/forward history, go N, reload.\nForms with `send` / `fill`. No cookies, no JS, no referer.", "kind": "function", "line": 569, "name": "browse", "signature": "def browse(start_url, socks)"}, {"kind": "function", "line": 669, "name": "main", "signature": "def main()"}, {"kind": "method", "line": 34, "name": "__init__", "signature": "def __init__(self)"}, {"doc": "Return the SHA256 fingerprint of the public key.", "kind": "method", "line": 40, "name": "get_public_key_fingerprint", "signature": "def get_public_key_fingerprint(self)"}, {"doc": "Return the serialized public key (32 bytes).", "kind": "method", "line": 49, "name": "get_public_key_bytes", "signature": "def get_public_key_bytes(self)"}, {"doc": "Deriva la clave compartida usando ECDH + HKDF.", "kind": "method", "line": 56, "name": "derive_shared_key", "signature": "def derive_shared_key(self, peer_public_key_bytes)"}, {"doc": "Encrypt plaintext -> nonce (12) + ciphertext + tag (16).", "kind": "method", "line": 77, "name": "encrypt", "signature": "def encrypt(self, plaintext)"}, {"doc": "Decrypt nonce + ciphertext -> plaintext.", "kind": "method", "line": 87, "name": "decrypt", "signature": "def decrypt(self, data)"}, {"kind": "method", "line": 220, "name": "__init__", "signature": "def __init__(self, host, port, socks, trust_prompt, timeout)"}, {"kind": "method", "line": 231, "name": "_open_socket", "signature": "def _open_socket(self)"}, {"kind": "method", "line": 236, "name": "connect", "signature": "def connect(self)"}, {"kind": "method", "line": 278, "name": "_fetch_once", "signature": "def _fetch_once(self, selector, width, sign)"}, {"kind": "method", "line": 304, "name": "fetch", "signature": "def fetch(self, selector, width, sign)"}, {"kind": "method", "line": 319, "name": "close", "signature": "def close(self)"}]}, {"doc": "identity.py", "id": "identity.py", "kind": "module", "label": "identity.py", "language": "py", "sha256": "72a5de092c16516a", "symbol_count": 21, "symbols": [{"kind": "function", "line": 13, "name": "gopher2_home", "signature": "def gopher2_home()"}, {"kind": "function", "line": 17, "name": "identity_path", "signature": "def identity_path()"}, {"kind": "function", "line": 21, "name": "trust_path", "signature": "def trust_path()"}, {"kind": "function", "line": 25, "name": "fingerprint", "signature": "def fingerprint(pub_hex)"}, {"kind": "class", "line": 32, "name": "Identity", "signature": "class Identity"}, {"kind": "class", "line": 78, "name": "TrustStore", "signature": "class TrustStore"}, {"kind": "function", "line": 150, "name": "main", "signature": "def main(argv)"}, {"kind": "method", "line": 33, "name": "__init__", "signature": "def __init__(self, private_key)"}, {"kind": "method", "line": 37, "name": "load_or_create", "signature": "def load_or_create(cls, path)"}, {"kind": "method", "line": 56, "name": "public_hex", "signature": "def public_hex(self)"}, {"kind": "method", "line": 62, "name": "fingerprint", "signature": "def fingerprint(self)"}, {"kind": "method", "line": 65, "name": "sign", "signature": "def sign(self, data)"}, {"kind": "method", "line": 69, "name": "verify", "signature": "def verify(pub_hex, data, sig_hex)"}, {"kind": "method", "line": 79, "name": "__init__", "signature": "def __init__(self, path)"}, {"kind": "method", "line": 83, "name": "_load", "signature": "def _load(self)"}, {"kind": "method", "line": 91, "name": "_save", "signature": "def _save(self)"}, {"kind": "method", "line": 98, "name": "get", "signature": "def get(self, peer)"}, {"kind": "method", "line": 106, "name": "set_level", "signature": "def set_level(self, peer, level, notes)"}, {"kind": "method", "line": 114, "name": "attest", "signature": "def attest(self, peer, identity)"}, {"kind": "method", "line": 130, "name": "verify_attestation", "signature": "def verify_attestation(att)"}, {"kind": "method", "line": 137, "name": "score", "signature": "def score(self, peer)"}]}, {"doc": "image_renderer.py - improved replacement for image_to_ansi / image_to_bash Combines the best of LazyOwn/banner.py with gopher2 optimizations: - half-block \"▀\" with fg=top, bg=bottom (vertical double resolution) - LANCZOS resize + terminal aspect correction (~0.5) - fast path without getpixel() (getdata / tobytes, ~10-20x faster) - RGBA -> composite over background (black) for PNG/GIF with transparency - animated GIF: returns a list of ANSI frames + durations - in-memory LRU cache + optional disk cache (avoids re-render) - adaptive width: width=0/auto -> detects COLUMNS, clamp 20..160 - path sanitizing same as server.py (only /public/, no ..)", "id": "image_renderer.py", "kind": "module", "label": "image_renderer.py", "language": "py", "sha256": "79ee8c66029984e8", "symbol_count": 9, "symbols": [{"kind": "function", "line": 32, "name": "terminal_width", "signature": "def terminal_width(default)"}, {"doc": "Validate and resolve the path. Raises ValueError with a display-ready message.", "kind": "function", "line": 37, "name": "resolve_public_path", "signature": "def resolve_public_path(image_path, base_dir)"}, {"doc": "Paste RGBA over black, return RGB. Also expands P/L.", "kind": "function", "line": 55, "name": "_composite", "signature": "def _composite(img)"}, {"doc": "Convert a loaded PIL RGB image to an ANSI half-block string.\nFast path: LANCZOS resize -> bytes -> batched formatting.", "kind": "function", "line": 65, "name": "_frame_to_halfblock", "signature": "def _frame_to_halfblock(img_rgb, width)"}, {"doc": "Cacheable core. mtime invalidates the cache when the file changes.", "kind": "function", "line": 99, "name": "_render_cached", "signature": "def _render_cached(full_path, mtime, width, max_frames)"}, {"doc": "Main API. width=0 -> auto (terminal width).\nAnimated GIF -> multi-frame payload (DUR + FRAME_SEP). Static -> direct ANSI.\nNever raises: returns '[Error: ...]'.", "kind": "function", "line": 132, "name": "render_image", "signature": "def render_image(image_path, width, max_frames, base_dir)"}, {"doc": "Inverse: split a multi-frame payload -> (frames, duration_ms).\nSupports the inline \u001eANIM:\u001e region and the legacy \u001eDUR: prefix.", "kind": "function", "line": 154, "name": "split_animation", "signature": "def split_animation(payload)"}, {"doc": "Locate an inline animation region -> (prefix, frames, suffix, dur_ms).\nReturns None when the payload has no \\x1eANIM: region.", "kind": "function", "line": 184, "name": "split_inline_animation", "signature": "def split_inline_animation(payload)"}, {"doc": "Accepts: '/public/a.png' | '/public/a.png width=80' | 'width=80 /public/a.png'.", "kind": "function", "line": 201, "name": "parse_img_tag", "signature": "def parse_img_tag(tag_body, default_width)"}]}, {"doc": "install.sh - Installer for Gopher 2.0 (server and client)", "id": "install.sh", "kind": "module", "label": "install.sh", "language": "sh", "sha256": "2cc6d6215cb18479", "symbol_count": 2, "symbols": [{"kind": "function", "line": 9, "name": "log"}, {"kind": "function", "line": 13, "name": "error"}]}, {"doc": "server.py", "id": "server.py", "kind": "module", "label": "server.py", "language": "py", "sha256": "121b05ab175ff901", "symbol_count": 35, "symbols": [{"kind": "class", "line": 30, "name": "SecureSession", "signature": "class SecureSession"}, {"kind": "function", "line": 84, "name": "_server_key_path", "signature": "def _server_key_path()"}, {"kind": "function", "line": 97, "name": "load_server_key", "signature": "def load_server_key()"}, {"kind": "function", "line": 128, "name": "recv_exact", "signature": "def recv_exact(conn, n)"}, {"doc": "True if the signature was already used. Prunes old entries (anti-replay).", "kind": "function", "line": 142, "name": "_replay_seen", "signature": "def _replay_seen(sig_hex, ts)"}, {"kind": "function", "line": 154, "name": "load_authorized_keys", "signature": "def load_authorized_keys()"}, {"doc": "Separa 'selector\\x1fW=NN\\x1fPK=..\\x1fTS=..\\x1fSIG=..' en (selector, campos).", "kind": "function", "line": 162, "name": "split_request", "signature": "def split_request(selector)"}, {"doc": "Ed25519 signature over 'selector|ts[|nonce]'. Key proof, no username.", "kind": "function", "line": 176, "name": "verify_auth", "signature": "def verify_auth(base_selector, fields)"}, {"doc": "Markdown -> ANSI. Sabor web (titulares, links numerados, code, hr)\nsin JS ni trackers. Links [txt](/sel) se vuelven '[n] txt' + tabla al final.", "kind": "function", "line": 218, "name": "markdown_to_ansi", "signature": "def markdown_to_ansi(md_text)"}, {"kind": "function", "line": 302, "name": "load_selectors", "signature": "def load_selectors()"}, {"kind": "function", "line": 330, "name": "safe_print", "signature": "def safe_print()"}, {"kind": "function", "line": 334, "name": "restricted_exec", "signature": "def restricted_exec(code, context_vars)"}, {"doc": "Thin wrapper over image_renderer (fast + GIF + cache).\nwidth=0 -> auto from terminal. Keeps strict /public/ path sanitizing.", "kind": "function", "line": 392, "name": "image_to_ansi", "signature": "def image_to_ansi(image_path, width)"}, {"doc": "Parte '/base?nombre=Juan&edad=22' -> ('/base', {'nombre':'Juan',...}).\nAnti-injection sanitizing: keys [a-zA-Z0-9_], max 32 chars, values max 200.", "kind": "function", "line": 407, "name": "parse_query", "signature": "def parse_query(selector)"}, {"doc": "Strip ANSI, newlines and control chars for guestbook/user vars.", "kind": "function", "line": 427, "name": "sanitize_text", "signature": "def sanitize_text(s, maxlen)"}, {"kind": "function", "line": 438, "name": "guestbook_load", "signature": "def guestbook_load()"}, {"kind": "function", "line": 446, "name": "guestbook_add", "signature": "def guestbook_add(nick, msg)"}, {"doc": "Turn <form action> + <input ...> into ANSI text + a machine block\n\\x1fFORM:{json}\\x1f so the client knows what to ask for.", "kind": "function", "line": 457, "name": "render_form_block", "signature": "def render_form_block(action, inner)"}, {"kind": "function", "line": 490, "name": "render_selector", "signature": "def render_selector(selector, selectors_db, img_width, auth)"}, {"kind": "function", "line": 639, "name": "_serve_selector", "signature": "def _serve_selector(session, conn, selector, selectors_db)"}, {"kind": "function", "line": 667, "name": "handle_client", "signature": "def handle_client(conn, addr, selectors_db)"}, {"kind": "function", "line": 712, "name": "main", "signature": "def main()"}, {"kind": "method", "line": 34, "name": "__init__", "signature": "def __init__(self, private_key)"}, {"kind": "method", "line": 41, "name": "get_public_key_bytes", "signature": "def get_public_key_bytes(self)"}, {"kind": "method", "line": 47, "name": "derive_shared_key", "signature": "def derive_shared_key(self, peer_public_key_bytes)"}, {"kind": "method", "line": 64, "name": "encrypt", "signature": "def encrypt(self, plaintext)"}, {"kind": "method", "line": 72, "name": "decrypt", "signature": "def decrypt(self, data)"}, {"kind": "function", "line": 182, "name": "deny", "signature": "def deny(reason)"}, {"kind": "function", "line": 224, "name": "escape_ansi", "signature": "def escape_ansi(text)"}, {"kind": "function", "line": 228, "name": "_link_repl", "signature": "def _link_repl(m)"}, {"kind": "function", "line": 286, "name": "_a_repl", "signature": "def _a_repl(m)"}, {"kind": "function", "line": 368, "name": "target", "signature": "def target()"}, {"kind": "function", "line": 591, "name": "_render_img_block", "signature": "def _render_img_block(block)"}, {"kind": "function", "line": 607, "name": "_render_gif_block", "signature": "def _render_gif_block(m)"}, {"kind": "function", "line": 626, "name": "_solo_input", "signature": "def _solo_input(m)"}]}, {"id": "tests/test_smoke.py", "kind": "module", "label": "test_smoke.py", "language": "py", "sha256": "9eb20b6218abd9d4", "symbol_count": 4, "symbols": [{"kind": "function", "line": 11, "name": "test_secure_session_roundtrip", "signature": "def test_secure_session_roundtrip()"}, {"kind": "function", "line": 20, "name": "test_identity_sign_verify", "signature": "def test_identity_sign_verify(tmp_path, monkeypatch)"}, {"kind": "function", "line": 28, "name": "test_trust_attestation", "signature": "def test_trust_attestation(tmp_path, monkeypatch)"}, {"kind": "function", "line": 38, "name": "test_split_inline_animation", "signature": "def test_split_inline_animation()"}]}, {"doc": "tui.py", "id": "tui.py", "kind": "module", "label": "tui.py", "language": "py", "sha256": "6beb1e2329b902c5", "symbol_count": 84, "symbols": [{"kind": "function", "line": 38, "name": "parse_url", "signature": "def parse_url(url, default_host, default_port)"}, {"kind": "function", "line": 49, "name": "bookmarks_path", "signature": "def bookmarks_path()"}, {"kind": "function", "line": 53, "name": "load_bookmarks", "signature": "def load_bookmarks()"}, {"kind": "function", "line": 62, "name": "save_bookmarks", "signature": "def save_bookmarks(items)"}, {"kind": "class", "line": 68, "name": "Page", "signature": "class Page"}, {"kind": "class", "line": 82, "name": "TabState", "signature": "class TabState"}, {"kind": "class", "line": 100, "name": "TrustScreen", "signature": "class TrustScreen"}, {"kind": "class", "line": 133, "name": "FormScreen", "signature": "class FormScreen"}, {"kind": "class", "line": 170, "name": "BookmarksScreen", "signature": "class BookmarksScreen"}, {"kind": "class", "line": 208, "name": "GopherCommands", "signature": "class GopherCommands(Provider)"}, {"kind": "class", "line": 232, "name": "GopherTUI", "signature": "class GopherTUI(App)"}, {"kind": "function", "line": 789, "name": "main", "signature": "def main()"}, {"kind": "method", "line": 69, "name": "__init__", "signature": "def __init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)"}, {"kind": "method", "line": 85, "name": "__init__", "signature": "def __init__(self, host, port, selector)"}, {"kind": "method", "line": 96, "name": "selector", "signature": "def selector(self)"}, {"kind": "method", "line": 107, "name": "__init__", "signature": "def __init__(self, host, port, fingerprint)"}, {"kind": "method", "line": 113, "name": "compose", "signature": "def compose(self)"}, {"kind": "method", "line": 123, "name": "on_button_pressed", "signature": "def on_button_pressed(self, event)"}, {"kind": "method", "line": 126, "name": "action_trust", "signature": "def action_trust(self)"}, {"kind": "method", "line": 129, "name": "action_reject", "signature": "def action_reject(self)"}, {"kind": "method", "line": 136, "name": "__init__", "signature": "def __init__(self, form)"}, {"kind": "method", "line": 140, "name": "compose", "signature": "def compose(self)"}, {"kind": "method", "line": 152, "name": "on_button_pressed", "signature": "def on_button_pressed(self, event)"}, {"kind": "method", "line": 166, "name": "action_cancel", "signature": "def action_cancel(self)"}, {"kind": "method", "line": 176, "name": "__init__", "signature": "def __init__(self, bookmarks)"}, {"kind": "method", "line": 180, "name": "compose", "signature": "def compose(self)"}, {"kind": "method", "line": 190, "name": "on_button_pressed", "signature": "def on_button_pressed(self, event)"}, {"kind": "method", "line": 193, "name": "on_list_view_selected", "signature": "def on_list_view_selected(self, event)"}, {"kind": "method", "line": 198, "name": "action_delete", "signature": "def action_delete(self)"}, {"kind": "method", "line": 204, "name": "action_close", "signature": "def action_close(self)"}, {"kind": "method", "line": 209, "name": "search", "signature": "def search(self, query)"}, {"kind": "method", "line": 222, "name": "discover", "signature": "def discover(self)"}, {"kind": "method", "line": 279, "name": "__init__", "signature": "def __init__(self, start_url, socks)"}, {"kind": "method", "line": 302, "name": "compose", "signature": "def compose(self)"}, {"kind": "method", "line": 320, "name": "on_mount", "signature": "def on_mount(self)"}, {"kind": "method", "line": 325, "name": "on_unmount", "signature": "def on_unmount(self)"}, {"kind": "method", "line": 332, "name": "_get_conn", "signature": "def _get_conn(self, host, port)"}, {"kind": "method", "line": 341, "name": "_ask_trust", "signature": "def _ask_trust(self, host, port, fingerprint)"}, {"kind": "method", "line": 358, "name": "_new_tab", "signature": "def _new_tab(self, url)"}, {"kind": "method", "line": 368, "name": "on_tabs_tab_activated", "signature": "def on_tabs_tab_activated(self, event)"}, {"kind": "method", "line": 377, "name": "_show_tab", "signature": "def _show_tab(self, tab)"}, {"kind": "method", "line": 384, "name": "_load_current", "signature": "def _load_current(self)"}, {"kind": "method", "line": 399, "name": "_fetch", "signature": "def _fetch(self, host, port, selector, tab_index, gen, width)"}, {"kind": "method", "line": 420, "name": "_loaded", "signature": "def _loaded(self, tab_index, gen, selector, content, error)"}, {"kind": "method", "line": 441, "name": "_clean", "signature": "def _clean(self, text, links, forms)"}, {"kind": "method", "line": 448, "name": "_make_page", "signature": "def _make_page(self, selector, content)"}, {"kind": "method", "line": 469, "name": "_render_page", "signature": "def _render_page(self, tab, page)"}, {"kind": "method", "line": 486, "name": "_set_content", "signature": "def _set_content(self, text)"}, {"kind": "method", "line": 495, "name": "_start_animation", "signature": "def _start_animation(self, frames, dur_ms)"}, {"kind": "method", "line": 502, "name": "_next_frame", "signature": "def _next_frame(self)"}, {"kind": "method", "line": 508, "name": "_show_frame", "signature": "def _show_frame(self)"}, {"kind": "method", "line": 518, "name": "_stop_animation", "signature": "def _stop_animation(self)"}, {"kind": "method", "line": 524, "name": "_refresh_links", "signature": "def _refresh_links(self)"}, {"kind": "method", "line": 533, "name": "_set_status", "signature": "def _set_status(self, msg)"}, {"kind": "method", "line": 553, "name": "_current_url", "signature": "def _current_url(self)"}, {"kind": "method", "line": 557, "name": "action_goto_digit", "signature": "def action_goto_digit(self, digit)"}, {"kind": "method", "line": 564, "name": "_flush_digit_buffer", "signature": "def _flush_digit_buffer(self)"}, {"kind": "method", "line": 577, "name": "_open_dest", "signature": "def _open_dest(self, dest)"}, {"kind": "method", "line": 585, "name": "navigate", "signature": "def navigate(self, selector, host, port)"}, {"kind": "method", "line": 600, "name": "open_bookmark", "signature": "def open_bookmark(self, url)"}, {"kind": "method", "line": 604, "name": "on_list_view_selected", "signature": "def on_list_view_selected(self, event)"}, {"kind": "method", "line": 615, "name": "_open_form", "signature": "def _open_form(self, form)"}, {"kind": "method", "line": 623, "name": "on_input_submitted", "signature": "def on_input_submitted(self, event)"}, {"kind": "method", "line": 643, "name": "action_focus_url", "signature": "def action_focus_url(self)"}, {"kind": "method", "line": 648, "name": "action_back", "signature": "def action_back(self)"}, {"kind": "method", "line": 658, "name": "action_forward", "signature": "def action_forward(self)"}, {"kind": "method", "line": 668, "name": "action_reload", "signature": "def action_reload(self)"}, {"kind": "method", "line": 675, "name": "action_new_tab", "signature": "def action_new_tab(self)"}, {"kind": "method", "line": 678, "name": "action_close_tab", "signature": "def action_close_tab(self)"}, {"kind": "method", "line": 681, "name": "_close_tab", "signature": "def _close_tab(self)"}, {"kind": "method", "line": 690, "name": "action_bookmark", "signature": "def action_bookmark(self)"}, {"kind": "method", "line": 703, "name": "action_bookmarks", "signature": "def action_bookmarks(self)"}, {"kind": "method", "line": 707, "name": "_bookmark_result", "signature": "def _bookmark_result(self, result)"}, {"kind": "method", "line": 720, "name": "action_download", "signature": "def action_download(self)"}, {"kind": "method", "line": 732, "name": "action_search", "signature": "def action_search(self)"}, {"kind": "method", "line": 737, "name": "_find_next", "signature": "def _find_next(self, query)"}, {"kind": "method", "line": 758, "name": "action_copy_url", "signature": "def action_copy_url(self)"}, {"kind": "method", "line": 765, "name": "action_toggle_theme", "signature": "def action_toggle_theme(self)"}, {"kind": "method", "line": 772, "name": "palette_actions", "signature": "def palette_actions(self)"}, {"kind": "method", "line": 782, "name": "_palette_new_tab", "signature": "def _palette_new_tab(self)"}, {"kind": "method", "line": 785, "name": "_palette_close_tab", "signature": "def _palette_close_tab(self)"}, {"kind": "function", "line": 345, "name": "show", "signature": "def show()"}, {"kind": "function", "line": 616, "name": "done", "signature": "def done(answers)"}, {"kind": "function", "line": 346, "name": "done", "signature": "def done(ok)"}]}], "type": "CodePropertyGraph", "version": "1.0"}
```

---

## Architecture Reference

### PY (8 files)

#### `ansi_widgets.py`
**Path:** `ansi_widgets.py`
**File Doc:** *ansi_widgets.py*

**Functions:**
- `_clamp` (line 6) `def _clamp(value, low, high)`
- `_sanitize_key` (line 9) `def _sanitize_key(key)`
- `_sanitize_value` (line 14) `def _sanitize_value(value)`
- `bar_chart` (line 20) `def bar_chart(data, width, max_bar_width, color_map)`
- `bordered_panel` (line 75) `def bordered_panel(title, content, style)`
- `progress_bar` (line 101) `def progress_bar(value, max_val, width)`
- `ansi_time_theme` (line 111) `def ansi_time_theme()`

#### `app.py`
**Path:** `app.py`
**File Doc:** *app.py  Author: Gris Iscomeback Email: grisiscomeback[at]gmail[dot]com License: GPL v3  Description: convenience launcher for the Gopher 2.0 server.*

*No symbols extracted*

#### `client.py`
**Path:** `client.py`
**File Doc:** *client.py*

**Classes:**
- `SecureSession` (line 26) `class SecureSession` - *Negotiates an ephemeral AES key via ECDH (X25519) and HKDF.
Provides encrypt/decrypt methods.*
- `Gopher2Connection` (line 216) `class Gopher2Connection` - *Persistent encrypted connection (X25519 + HKDF + AES-256-GCM).
Reuses the socket across selectors and frames. SSH-style TOFU.*

**Functions:**
- `decrypt_response` (line 103) `def decrypt_response(b64_data)`
- `get_known_hosts_path` (line 119) `def get_known_hosts_path()`
- `save_server_fingerprint` (line 122) `def save_server_fingerprint(host, port, fingerprint)`
- `get_saved_fingerprint` (line 127) `def get_saved_fingerprint(host, port)`
- `forget_server_fingerprint` (line 141) `def forget_server_fingerprint(host, port)`
- `_term_width` (line 155) `def _term_width(default)`
- `recv_exact` (line 163) `def recv_exact(sock, n)`
- `socks5_connect` (line 173) `def socks5_connect(proxy, host, port, timeout)` - *Open a SOCKS5 tunnel (Tor: 127.0.0.1:9050) to host:port.
Enables .onion without local DNS resolution.*
- `get_identity` (line 208) `def get_identity()`
- `fetch_frames` (line 329) `def fetch_frames(conn, base_selector, max_frames)`
- `fetch_gopher2` (line 341) `def fetch_gopher2(url, socks, trust_prompt)` - *Return (content, host, port, connection) so animation can follow.
Sends terminal width (\x1fW=NN) for server-side responsive rendering.*
- `play_animation_if_needed` (line 364) `def play_animation_if_needed(base_selector, host, port, session)` - *Play the animation if base_selector == '/anim'.
Se detiene al primer frame inexistente (detectado por contenido de error 404).
Redibujado robusto: home-cursor + clear-down (sin `clear` ni trucos de
single-line erase tricks that drift if a frame has extra/missing \n).*
- `extract_links` (line 467) `def extract_links(content)` - *Split machine block LINKS:a|b -> (clean text, [urls]).*
- `extract_forms` (line 477) `def extract_forms(content)` - *Separa bloques FORM:{json} -> (texto limpio, [forms]).
Formato servidor: {"action": "/hola", "fields": [{"name","prompt","default"}]}.*
- `build_query` (line 494) `def build_query(action, answers)` - *action + dict -> '/base?k=v&...' con quote. Sin cookies.*
- `display_content` (line 503) `def display_content(content)` - *Display content. Multi-frame GIFs are animated. Returns (links, forms).*
- `_navigate` (line 543) `def _navigate(dest, host0, port0, history, idx)` - *Resolve link (internal or gopher://) -> (history, idx, host, port).*
- `_submit_form` (line 553) `def _submit_form(form)` - *Ask field by field in the terminal. Enter = default.*
- `browse` (line 569) `def browse(start_url, socks)` - *Browser mode (no trackers): back/forward history, go N, reload.
Forms with `send` / `fill`. No cookies, no JS, no referer.*
- `main` (line 669) `def main()`

**Methods:**
- `__init__` (line 34) `def __init__(self)`
- `get_public_key_fingerprint` (line 40) `def get_public_key_fingerprint(self)` - *Return the SHA256 fingerprint of the public key.*
- `get_public_key_bytes` (line 49) `def get_public_key_bytes(self)` - *Return the serialized public key (32 bytes).*
- `derive_shared_key` (line 56) `def derive_shared_key(self, peer_public_key_bytes)` - *Deriva la clave compartida usando ECDH + HKDF.*
- `encrypt` (line 77) `def encrypt(self, plaintext)` - *Encrypt plaintext -> nonce (12) + ciphertext + tag (16).*
- `decrypt` (line 87) `def decrypt(self, data)` - *Decrypt nonce + ciphertext -> plaintext.*
- `__init__` (line 220) `def __init__(self, host, port, socks, trust_prompt, timeout)`
- `_open_socket` (line 231) `def _open_socket(self)`
- `connect` (line 236) `def connect(self)`
- `_fetch_once` (line 278) `def _fetch_once(self, selector, width, sign)`
- `fetch` (line 304) `def fetch(self, selector, width, sign)`
- `close` (line 319) `def close(self)`

#### `identity.py`
**Path:** `identity.py`
**File Doc:** *identity.py*

**Classes:**
- `Identity` (line 32) `class Identity`
- `TrustStore` (line 78) `class TrustStore`

**Functions:**
- `gopher2_home` (line 13) `def gopher2_home()`
- `identity_path` (line 17) `def identity_path()`
- `trust_path` (line 21) `def trust_path()`
- `fingerprint` (line 25) `def fingerprint(pub_hex)`
- `main` (line 150) `def main(argv)`

**Methods:**
- `__init__` (line 33) `def __init__(self, private_key)`
- `load_or_create` (line 37) `def load_or_create(cls, path)`
- `public_hex` (line 56) `def public_hex(self)`
- `fingerprint` (line 62) `def fingerprint(self)`
- `sign` (line 65) `def sign(self, data)`
- `verify` (line 69) `def verify(pub_hex, data, sig_hex)`
- `__init__` (line 79) `def __init__(self, path)`
- `_load` (line 83) `def _load(self)`
- `_save` (line 91) `def _save(self)`
- `get` (line 98) `def get(self, peer)`
- `set_level` (line 106) `def set_level(self, peer, level, notes)`
- `attest` (line 114) `def attest(self, peer, identity)`
- `verify_attestation` (line 130) `def verify_attestation(att)`
- `score` (line 137) `def score(self, peer)`

#### `image_renderer.py`
**Path:** `image_renderer.py`
**File Doc:** *image_renderer.py - improved replacement for image_to_ansi / image_to_bash Combines the best of LazyOwn/banner.py with gopher2 optimizations: - half-block "▀" with fg=top, bg=bottom (vertical double resolution) - LANCZOS resize + terminal aspect correction (~0.5) - fast path without getpixel() (getdata / tobytes, ~10-20x faster) - RGBA -> composite over background (black) for PNG/GIF with transparency - animated GIF: returns a list of ANSI frames + durations - in-memory LRU cache + optional disk cache (avoids re-render) - adaptive width: width=0/auto -> detects COLUMNS, clamp 20..160 - path sanitizing same as server.py (only /public/, no ..)*

**Functions:**
- `terminal_width` (line 32) `def terminal_width(default)`
- `resolve_public_path` (line 37) `def resolve_public_path(image_path, base_dir)` - *Validate and resolve the path. Raises ValueError with a display-ready message.*
- `_composite` (line 55) `def _composite(img)` - *Paste RGBA over black, return RGB. Also expands P/L.*
- `_frame_to_halfblock` (line 65) `def _frame_to_halfblock(img_rgb, width)` - *Convert a loaded PIL RGB image to an ANSI half-block string.
Fast path: LANCZOS resize -> bytes -> batched formatting.*
- `_render_cached` (line 99) `def _render_cached(full_path, mtime, width, max_frames)` - *Cacheable core. mtime invalidates the cache when the file changes.*
- `render_image` (line 132) `def render_image(image_path, width, max_frames, base_dir)` - *Main API. width=0 -> auto (terminal width).
Animated GIF -> multi-frame payload (DUR + FRAME_SEP). Static -> direct ANSI.
Never raises: returns '[Error: ...]'.*
- `split_animation` (line 154) `def split_animation(payload)` - *Inverse: split a multi-frame payload -> (frames, duration_ms).
Supports the inline ANIM: region and the legacy DUR: prefix.*
- `split_inline_animation` (line 184) `def split_inline_animation(payload)` - *Locate an inline animation region -> (prefix, frames, suffix, dur_ms).
Returns None when the payload has no \x1eANIM: region.*
- `parse_img_tag` (line 201) `def parse_img_tag(tag_body, default_width)` - *Accepts: '/public/a.png' | '/public/a.png width=80' | 'width=80 /public/a.png'.*

#### `server.py`
**Path:** `server.py`
**File Doc:** *server.py*

**Classes:**
- `SecureSession` (line 30) `class SecureSession`

**Functions:**
- `_server_key_path` (line 84) `def _server_key_path()`
- `load_server_key` (line 97) `def load_server_key()`
- `recv_exact` (line 128) `def recv_exact(conn, n)`
- `_replay_seen` (line 142) `def _replay_seen(sig_hex, ts)` - *True if the signature was already used. Prunes old entries (anti-replay).*
- `load_authorized_keys` (line 154) `def load_authorized_keys()`
- `split_request` (line 162) `def split_request(selector)` - *Separa 'selector\x1fW=NN\x1fPK=..\x1fTS=..\x1fSIG=..' en (selector, campos).*
- `verify_auth` (line 176) `def verify_auth(base_selector, fields)` - *Ed25519 signature over 'selector|ts[|nonce]'. Key proof, no username.*
- `markdown_to_ansi` (line 218) `def markdown_to_ansi(md_text)` - *Markdown -> ANSI. Sabor web (titulares, links numerados, code, hr)
sin JS ni trackers. Links [txt](/sel) se vuelven '[n] txt' + tabla al final.*
- `load_selectors` (line 302) `def load_selectors()`
- `safe_print` (line 330) `def safe_print()`
- `restricted_exec` (line 334) `def restricted_exec(code, context_vars)`
- `image_to_ansi` (line 392) `def image_to_ansi(image_path, width)` - *Thin wrapper over image_renderer (fast + GIF + cache).
width=0 -> auto from terminal. Keeps strict /public/ path sanitizing.*
- `parse_query` (line 407) `def parse_query(selector)` - *Parte '/base?nombre=Juan&edad=22' -> ('/base', {'nombre':'Juan',...}).
Anti-injection sanitizing: keys [a-zA-Z0-9_], max 32 chars, values max 200.*
- `sanitize_text` (line 427) `def sanitize_text(s, maxlen)` - *Strip ANSI, newlines and control chars for guestbook/user vars.*
- `guestbook_load` (line 438) `def guestbook_load()`
- `guestbook_add` (line 446) `def guestbook_add(nick, msg)`
- `render_form_block` (line 457) `def render_form_block(action, inner)` - *Turn <form action> + <input ...> into ANSI text + a machine block
\x1fFORM:{json}\x1f so the client knows what to ask for.*
- `render_selector` (line 490) `def render_selector(selector, selectors_db, img_width, auth)`
- `_serve_selector` (line 639) `def _serve_selector(session, conn, selector, selectors_db)`
- `handle_client` (line 667) `def handle_client(conn, addr, selectors_db)`
- `main` (line 712) `def main()`
- `deny` (line 182) `def deny(reason)`
- `escape_ansi` (line 224) `def escape_ansi(text)`
- `_link_repl` (line 228) `def _link_repl(m)`
- `_a_repl` (line 286) `def _a_repl(m)`
- `target` (line 368) `def target()`
- `_render_img_block` (line 591) `def _render_img_block(block)`
- `_render_gif_block` (line 607) `def _render_gif_block(m)`
- `_solo_input` (line 626) `def _solo_input(m)`

**Methods:**
- `__init__` (line 34) `def __init__(self, private_key)`
- `get_public_key_bytes` (line 41) `def get_public_key_bytes(self)`
- `derive_shared_key` (line 47) `def derive_shared_key(self, peer_public_key_bytes)`
- `encrypt` (line 64) `def encrypt(self, plaintext)`
- `decrypt` (line 72) `def decrypt(self, data)`

#### `test_smoke.py`
**Path:** `tests/test_smoke.py`

**Functions:**
- `test_secure_session_roundtrip` (line 11) `def test_secure_session_roundtrip()`
- `test_identity_sign_verify` (line 20) `def test_identity_sign_verify(tmp_path, monkeypatch)`
- `test_trust_attestation` (line 28) `def test_trust_attestation(tmp_path, monkeypatch)`
- `test_split_inline_animation` (line 38) `def test_split_inline_animation()`

#### `tui.py`
**Path:** `tui.py`
**File Doc:** *tui.py*

**Classes:**
- `Page` (line 68) `class Page`
- `TabState` (line 82) `class TabState`
- `TrustScreen` (line 100) `class TrustScreen`
- `FormScreen` (line 133) `class FormScreen`
- `BookmarksScreen` (line 170) `class BookmarksScreen`
- `GopherCommands` (line 208) `class GopherCommands(Provider)`
- `GopherTUI` (line 232) `class GopherTUI(App)`

**Functions:**
- `parse_url` (line 38) `def parse_url(url, default_host, default_port)`
- `bookmarks_path` (line 49) `def bookmarks_path()`
- `load_bookmarks` (line 53) `def load_bookmarks()`
- `save_bookmarks` (line 62) `def save_bookmarks(items)`
- `main` (line 789) `def main()`
- `show` (line 345) `def show()`
- `done` (line 616) `def done(answers)`
- `done` (line 346) `def done(ok)`

**Methods:**
- `__init__` (line 69) `def __init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)`
- `__init__` (line 85) `def __init__(self, host, port, selector)`
- `selector` (line 96) `def selector(self)`
- `__init__` (line 107) `def __init__(self, host, port, fingerprint)`
- `compose` (line 113) `def compose(self)`
- `on_button_pressed` (line 123) `def on_button_pressed(self, event)`
- `action_trust` (line 126) `def action_trust(self)`
- `action_reject` (line 129) `def action_reject(self)`
- `__init__` (line 136) `def __init__(self, form)`
- `compose` (line 140) `def compose(self)`
- `on_button_pressed` (line 152) `def on_button_pressed(self, event)`
- `action_cancel` (line 166) `def action_cancel(self)`
- `__init__` (line 176) `def __init__(self, bookmarks)`
- `compose` (line 180) `def compose(self)`
- `on_button_pressed` (line 190) `def on_button_pressed(self, event)`
- `on_list_view_selected` (line 193) `def on_list_view_selected(self, event)`
- `action_delete` (line 198) `def action_delete(self)`
- `action_close` (line 204) `def action_close(self)`
- `search` (line 209) `def search(self, query)`
- `discover` (line 222) `def discover(self)`
- `__init__` (line 279) `def __init__(self, start_url, socks)`
- `compose` (line 302) `def compose(self)`
- `on_mount` (line 320) `def on_mount(self)`
- `on_unmount` (line 325) `def on_unmount(self)`
- `_get_conn` (line 332) `def _get_conn(self, host, port)`
- `_ask_trust` (line 341) `def _ask_trust(self, host, port, fingerprint)`
- `_new_tab` (line 358) `def _new_tab(self, url)`
- `on_tabs_tab_activated` (line 368) `def on_tabs_tab_activated(self, event)`
- `_show_tab` (line 377) `def _show_tab(self, tab)`
- `_load_current` (line 384) `def _load_current(self)`
- `_fetch` (line 399) `def _fetch(self, host, port, selector, tab_index, gen, width)`
- `_loaded` (line 420) `def _loaded(self, tab_index, gen, selector, content, error)`
- `_clean` (line 441) `def _clean(self, text, links, forms)`
- `_make_page` (line 448) `def _make_page(self, selector, content)`
- `_render_page` (line 469) `def _render_page(self, tab, page)`
- `_set_content` (line 486) `def _set_content(self, text)`
- `_start_animation` (line 495) `def _start_animation(self, frames, dur_ms)`
- `_next_frame` (line 502) `def _next_frame(self)`
- `_show_frame` (line 508) `def _show_frame(self)`
- `_stop_animation` (line 518) `def _stop_animation(self)`
- `_refresh_links` (line 524) `def _refresh_links(self)`
- `_set_status` (line 533) `def _set_status(self, msg)`
- `_current_url` (line 553) `def _current_url(self)`
- `action_goto_digit` (line 557) `def action_goto_digit(self, digit)`
- `_flush_digit_buffer` (line 564) `def _flush_digit_buffer(self)`
- `_open_dest` (line 577) `def _open_dest(self, dest)`
- `navigate` (line 585) `def navigate(self, selector, host, port)`
- `open_bookmark` (line 600) `def open_bookmark(self, url)`
- `on_list_view_selected` (line 604) `def on_list_view_selected(self, event)`
- `_open_form` (line 615) `def _open_form(self, form)`
- `on_input_submitted` (line 623) `def on_input_submitted(self, event)`
- `action_focus_url` (line 643) `def action_focus_url(self)`
- `action_back` (line 648) `def action_back(self)`
- `action_forward` (line 658) `def action_forward(self)`
- `action_reload` (line 668) `def action_reload(self)`
- `action_new_tab` (line 675) `def action_new_tab(self)`
- `action_close_tab` (line 678) `def action_close_tab(self)`
- `_close_tab` (line 681) `def _close_tab(self)`
- `action_bookmark` (line 690) `def action_bookmark(self)`
- `action_bookmarks` (line 703) `def action_bookmarks(self)`
- `_bookmark_result` (line 707) `def _bookmark_result(self, result)`
- `action_download` (line 720) `def action_download(self)`
- `action_search` (line 732) `def action_search(self)`
- `_find_next` (line 737) `def _find_next(self, query)`
- `action_copy_url` (line 758) `def action_copy_url(self)`
- `action_toggle_theme` (line 765) `def action_toggle_theme(self)`
- `palette_actions` (line 772) `def palette_actions(self)`
- `_palette_new_tab` (line 782) `def _palette_new_tab(self)`
- `_palette_close_tab` (line 785) `def _palette_close_tab(self)`

### SH (1 files)

#### `install.sh`
**Path:** `install.sh`
**File Doc:** *install.sh - Installer for Gopher 2.0 (server and client)*

**Functions:**
- `log` (line 9)
- `error` (line 13)
