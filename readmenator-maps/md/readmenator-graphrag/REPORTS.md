# GraphRAG Community Reports

Entities: 287 | Relationships: 754 | Communities: 3 | Themes: 2 | Text units: 204

Query with `readmenator . ask "<question>"` (local: BM25 + Personalized PageRank; global: map-reduce over these reports) or the MCP tool `readmenator.graphrag`.

## Project overview (`root`, root, rating 7.0)

9 files in 3 communities and 2 themes. Highest-impact communities: root: tui (7.0), root: server (4.8), unassigned files (1.0). God nodes: tui.py, client.py, identity.py, server.py, image_renderer.py.

- [root: tui] rating 7.0: `identity.py` ranks 1 by PageRank, 4 importers, 21 symbols.
- [root: server] rating 4.8: `image_renderer.py` ranks 1 by PageRank, 6 importers, 9 symbols: improved replacement for image_to_ansi / image_to_bash Combines the best of LazyOwn/banner.py with gopher2 optimizations: - half-block "▀" with fg=top, bg=bottom (vertical double resolution) - LANCZOS resize + terminal aspect correction...
- [unassigned files] rating 1.0: `install.sh` ranks 1 by PageRank, 0 importers, 2 symbols: Installer for Gopher 2.0 (server and client)
- Key entities: file:tui.py, file:client.py, file:server.py, file:image_renderer.py, file:install.sh, sym:install.sh::error@13
- Children: t0, t1
- Root rating = highest community rating.

## root: tui + root: server (`t0`, theme, rating 7.0)

Theme of 2 communities and 8 files: root: tui (5 files, rating 7.0); root: server (3 files, rating 4.8).

- [root: tui] `identity.py` ranks 1 by PageRank, 4 importers, 21 symbols.
- [root: tui] `client.py` ranks 2 by PageRank, 2 importers, 34 symbols: SecureSession: Negotiates an ephemeral AES key via ECDH (X25519) and HKDF.
- [root: server] `image_renderer.py` ranks 1 by PageRank, 6 importers, 9 symbols: improved replacement for image_to_ansi / image_to_bash Combines the best of LazyOwn/banner.py with gopher2 optimizations: - half-block "▀" with fg=top, bg=bottom (vertical double resolution) - LANCZOS resize + terminal aspect correction...
- [root: server] `ansi_widgets.py` ranks 2 by PageRank, 1 importers, 7 symbols.
- Key entities: file:tui.py, file:client.py, file:server.py, file:image_renderer.py
- Children: c0, c1
- Theme rating = highest child community rating.

## unassigned files (`t1`, theme, rating 1.0)

Theme of 1 communities and 1 files: unassigned files (1 files, rating 1.0).

- [unassigned files] `install.sh` ranks 1 by PageRank, 0 importers, 2 symbols: Installer for Gopher 2.0 (server and client)
- [unassigned files] Hotspot `install.sh`: 2 symbols, 0 connections (score 0.01).
- Key entities: file:install.sh, sym:install.sh::error@13
- Children: c2
- Theme rating = highest child community rating.

## root: tui (`c0`, community, rating 7.0)

5 files under root (py 5), mostly utility. Core file identity.py (PageRank 0.1795, imported by 4 files). Key abstractions: Identity, TrustStore, gopher2_home, identity_path, trust_path, fingerprint. Depends on root: server (3). Used by root: server (1).

- `identity.py` ranks 1 by PageRank, 4 importers, 21 symbols.
- `client.py` ranks 2 by PageRank, 2 importers, 34 symbols: SecureSession: Negotiates an ephemeral AES key via ECDH (X25519) and HKDF.
- `app.py` ranks 3 by PageRank, 1 importers, 0 symbols: Author: Gris Iscomeback Email: grisiscomeback[at]gmail[dot]com License: GPL v3  Description: convenience launcher for the Gopher 2.0 server.
- Hotspot `tui.py`: 84 symbols, 22 connections (score 0.76).
- Hotspot `client.py`: 34 symbols, 26 connections (score 0.58).
- 1 layer violations, e.g. test_smoke.py (testing) -> image_renderer.py (presentation).
- Dataflow: 1 INFERRED issues (first: UNCHECKED_ALLOC in load_or_create).
- Surprising bridge: ansi_widgets.py <-> app.py (4 hops across communities).
- Key entities: file:tui.py, file:client.py, file:identity.py, sym:identity.py::get@98, file:tests/test_smoke.py, sym:tui.py::_set_status@533, sym:client.py::connect@236, sym:client.py::play_animation_if_needed@364
- Rating 7.0/10 = 7 x PageRank share 1.00 + 3 x risk 0.00. Internal imports: 6.

## root: server (`c1`, community, rating 4.8)

3 files under root (py 3), mostly presentation. Core file image_renderer.py (PageRank 0.2060, imported by 6 files): improved replacement for image_to_ansi / image_to_bash Combines the best of LazyOwn/banner.py with gopher2 optimizations: - half-block "▀" with fg=top, bg=bottom (vertical double resolution) - LANCZOS resize + terminal aspect correction... Key abstractions: terminal_width, resolve_public_path, render_image, split_animation, split_inline_animation, parse_img_tag. Depends on root: tui (1). Used by root: tui (3).

- `image_renderer.py` ranks 1 by PageRank, 6 importers, 9 symbols: improved replacement for image_to_ansi / image_to_bash Combines the best of LazyOwn/banner.py with gopher2 optimizations: - half-block "▀" with fg=top, bg=bottom (vertical double resolution) - LANCZOS resize + terminal aspect correction...
- `ansi_widgets.py` ranks 2 by PageRank, 1 importers, 7 symbols.
- `server.py` ranks 3 by PageRank, 0 importers, 35 symbols: split_request: Separa 'selector\x1fW=NN\x1fPK=..\x1fTS=..\x1fSIG=..' en (selector, campos).
- Hotspot `server.py`: 35 symbols, 37 connections (score 0.77).
- Hotspot `image_renderer.py`: 9 symbols, 15 connections (score 0.29).
- Dataflow: 2 INFERRED issues (first: UNCHECKED_ALLOC in load_server_key).
- Surprising bridge: ansi_widgets.py <-> app.py (4 hops across communities).
- Key entities: file:server.py, file:image_renderer.py, file:ansi_widgets.py, sym:server.py::render_selector@490, sym:server.py::handle_client@667, sym:image_renderer.py::render_image@132, sym:server.py::verify_auth@176, sym:server.py::_serve_selector@639
- Rating 4.8/10 = 7 x PageRank share 0.69 + 3 x risk 0.00. Internal imports: 4.

## unassigned files (`c2`, community, rating 1.0)

1 files under root (sh 1), mostly utility. Core file install.sh (PageRank 0.0780, imported by 0 files): Installer for Gopher 2.0 (server and client) Key abstractions: log, error.

- `install.sh` ranks 1 by PageRank, 0 importers, 2 symbols: Installer for Gopher 2.0 (server and client)
- Hotspot `install.sh`: 2 symbols, 0 connections (score 0.01).
- Key entities: file:install.sh, sym:install.sh::error@13, sym:install.sh::log@9
- Rating 1.0/10 = 7 x PageRank share 0.14 + 3 x risk 0.00. Internal imports: 0.
