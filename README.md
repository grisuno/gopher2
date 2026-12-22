# Gopher 2.0

A minimalist protocol inspired by Gopher, but with:

- **Image content** via `<img>/public/logo.png</img>` blocks rendered server-side into colored ANSI text
- **Animated content** via multiple `/anim/frameNN` blocks rendered as an ANSI flipbook
- **Dynamic content** via `<python>...</python>` blocks executed server-side
- **Formatted content** via markdown `<md>...</md>` blocks encoded as ANSI
- **End-to-end encryption** (X25519 + HKDF + AES-256-GCM)
- **Server fingerprint verification (like SSH)** to prevent man-in-the-middle attacks
- **No JavaScript, no HTTP, no tracking**

Ideal for:

- Private encrypted sites
- Minimal APIs
- Secure communication channels
- Experimenting with alternative networks

## Security philosophy

- **The client never executes code**: it only decrypts and displays text.
- **The server runs Python in a restricted environment**: no `os`, no `subprocess`, no arbitrary `import`.
- **All traffic is opaque without the AES key**.
- **Strict validation** of selectors, sizes and formats.
- **Key-proof identity**: clients sign requests with Ed25519 (no username/password).
- **Explicit trust**: TOFU for servers, signed attestations and a trust score for peers.

## Installation

```bash
git clone https://github.com/grisuno/gopher2
cd gopher2
./install.sh
```

Requires:

- Python 3.8+
- pip3
- Internet access (to install `cryptography`)

## Usage

### 1. Start the server

```bash
./.venv/bin/python server.py
```

It listens on `0.0.0.0:7070` by default.

Content is defined in `selectors.json`. Example:

```json
{
  "/home": {
    "content": "Hello\\n<python>print(f'At: {time.strftime(\"%H:%M\")}')</python>",
    "vars": {}
  }
}
```

### 2. Query with the client

```bash
./.venv/bin/python client.py gopher://127.0.0.1:7070/home
```

Output:

```text
Hello
At: 14:30
```

### 3. TUI browser (Textual)

```bash
./.venv/bin/python tui.py gopher://127.0.0.1:7070/
```

Terminal browser with animated GIFs, tabs, back/forward history, bookmarks,
keyboard-navigable links, modal forms, in-page search, content download, URL
copy and a command palette (`Ctrl+P`).

Shortcuts: `Ctrl+L` URL, `Alt+Left/Right` history, `Ctrl+R` reload, `Ctrl+T` new
tab, `Ctrl+W` close, `Ctrl+B` bookmark, `F4` bookmarks, `Ctrl+F` search,
`Ctrl+Y` copy URL, `F2` theme, `Ctrl+Q` quit.

### 4. Identity and trust

Every client has an Ed25519 key at `~/.gopher2/identity.key` and signs its
requests (key proof, no username/password). The server verifies the signature
and, if `server_authorized_keys` exists, only accepts listed keys:

```bash
./.venv/bin/python identity.py show
./.venv/bin/python identity.py trust host:port 2 "verified out of band"
./.venv/bin/python identity.py attest host:port
```

Trust is explicit and verifiable (levels plus signed attestations), not blind
faith: TOFU for servers, reputation score in `~/.gopher2/trust.json`.

If a server fingerprint changed legitimately (for example, its key was
regenerated), verify it out of band and then forget the old entry:

```bash
./.venv/bin/python client.py --forget-host 127.0.0.1:7070
```

The server key lives in `~/.gopher2/server_x25519_key.bin` (override with
`GOPHER2_SERVER_KEY`), so the fingerprint stays stable across restarts.

### 5. Anonymous transport

```bash
./.venv/bin/python tui.py --socks5 127.0.0.1:9050 gopher://abc...xyz.onion/
```

The whole connection (including the X25519 handshake) goes through SOCKS5; with
Tor, your IP is not exposed and no local DNS resolution happens.

Set `GOPHER2_QUIET=1` on the server to disable request logging.

## File structure

```text
server.py                dynamic server (like PHP on Gopher)
client.py                lightweight client with decryption + persistent connection
tui.py                   Textual TUI browser (GIF, tabs, bookmarks, forms)
identity.py              Ed25519 identity, request signing, trust store
image_renderer.py        PNG/JPG/GIF to ANSI half-block renderer
ansi_widgets.py          ANSI charts, panels, progress bars
selectors.json           content database (easy to migrate to MongoDB)
server_authorized_keys   allowed client keys (optional)
install.sh               secure, reproducible installer
requirements.txt         minimal dependencies
```

## Warnings

- Do not expose the server to the internet without a firewall.
- Keep your identity key private.
- `<python>` blocks must only contain code trusted by the server administrator.

## Quick tests

```bash
# Terminal 1
./.venv/bin/python server.py

# Terminal 2
./.venv/bin/python client.py gopher://127.0.0.1:7070/
```

You should see the server time encrypted in transit and decrypted by the client.

Gopher 2.0 is not an HTTP replacement. It is an alternative for those who value
simplicity, privacy and full control.

## Links

- [Ko-fi](https://ko-fi.com/Y8Y2Z73AV)
- [Patreon](https://www.patreon.com/c/LazyOwn)
- [DeepWiki](https://deepwiki.com/grisuno/gopher2)
- [Video (ES)](https://www.youtube.com/watch?v=rOWuOgCh284)
- [Video (EN)](https://www.youtube.com/watch?v=GxjWUm52sKg)
- [Podcast](https://www.podbean.com/media/share/pb-jy5sy-19a4d5a)
- [Blog post](https://medium.com/@lazyown.redteam/%EF%B8%8F-gopher-2-0-when-your-website-is-a-secret-society-and-only-members-get-the-decrypted-menu-08dae04e4a42)

<!-- readmenator-kb-link -->
## Knowledge Base

This project has been analyzed by [ReadMenator](https://github.com/grisuno/ReadMenator),
a zero-token polyglot static analysis tool. Regenerate with
`pip install readmenator && readmenator . --rebuild`. Analysis outputs:

- **[KNOWLEDGE_BASE.md](./KNOWLEDGE_BASE.md)** -- Full architecture reference with all
  classes, functions, imports, dependency graphs, UML class diagrams, security
  audit findings, community analysis, taint paths, hotspots, cycles, and more.
- **[readmenator-agent/](./readmenator-agent/)** -- Agent-friendly, grep-optimized index.
  - `INDEX.md` -- Quick reference: what each file does
  - `SYMBOLS.md` -- Every symbol with file:line
  - `ARCHITECTURE.md` -- Internal dependency pairs + external imports
  - `API.md` -- Public function contracts
  - `GOTCHAS.md` -- Change warnings (blast radius, cycles, hotspots)
  - `SECURITY.md` -- Findings by severity with fix hints
  - `MEMORY.md` -- Rules, workflow, style, deliverables, session log
  - `MANIFEST.json` -- Freshness (git_commit + source_fingerprint) + read order
  - `KB_<subsystem>.md` -- Per-subsystem context
  - `recipes/*.md` -- Grounded task guides (add-function, fix-cycle, ...)
- **[readmenator-wiki/](./readmenator-wiki/)** -- Navigable wiki (start here for the big picture).
  - `index.md` -- Entry point: overview, reading order, god nodes, connections
  - `community_*.md` -- One synthesis page per code community
  - `connections.json` -- Typed bridges between communities
  - `queries.md` -- Suggested questions + answer log
  - `REPORT.md` -- Honest audit: coverage, confidence, limits
- **[readmenator-graphrag/](./readmenator-graphrag/)** -- Zero-token GraphRAG index.
  - `index.json` + `REPORTS.md` -- Query with `readmenator . ask "<question>"`
- **[readmenator-apidocs/](./readmenator-apidocs/)** -- API reference (Sphinx/Doxygen style).
  - `index.md` + `modules/*.md` -- Signatures, parameters, returns, raises, examples, call graphs
  - `architecture.md` -- Tiered architecture + execution flows (control flow, call tree, sequence)
  - `classes.md`, `genindex.md`, `COVERAGE.md` -- Hierarchy, A-Z index, doc coverage + warnings
  - `index.html` + `api/` -- Offline searchable browser and machine-readable model (`api/index.json`, `api/modules/*.jsonl` one entity per line)
- **[readmenator-maps/](./readmenator-maps/)** -- Interactive gallery (`index.html`).
  - 5 system maps: architecture, workflow, sequence, dataflow, lifecycle
  - `graph-force.html` -- Force-graph explorer (2D/3D, reach, paths, lenses)
  - `graph-bundle.html` -- Edge bundle explorer (circle + sphere)
  - `components.html` -- Component diagrams
- **[docs/](./docs/)** -- Static site (GitHub Pages ready).
  - Gallery copy + `llms.txt` (agent entry point) + `md/` docs + video
- **[readmenator-diagrams/](./readmenator-diagrams/)** -- Component diagrams.
  - `analysis.json` + `graph LR` markdown + per-component pages + `index.html`
- **[readmenator-rules/](./readmenator-rules/)** -- Suggested Semgrep rules (`*.yml`),
  `yara_rules.yar` (YARA-lite) + `exclusions.yaml` (false-positive blocklist)
- **[readmenator.mp4](./readmenator.mp4)** -- Cinematic synthwave overview video
- **[.cursorrules](./.cursorrules)** -- Generated AI assistant rules
- **`readmenator_audit.sarif`** -- SARIF v2.1.0 audit (written when the security scan is on)

Cache (`.readmenator_cache/`), packaged agent skills (`.claude/skills/`), and the
GitHub wiki mirror are also produced on `run`/`--rebuild`.

AI agents: Read `readmenator-wiki/index.md` first for the big picture, then `readmenator-agent/INDEX.md` for grep-friendly lookup.
Developers: Read `KNOWLEDGE_BASE.md` for full architecture reference, open `readmenator-maps/index.html` for the visual gallery.
<!-- /readmenator-kb-link -->

<!-- deploynator-footer -->

---

Deployed with [deploynator](https://github.com/grisuno/deploynator)

<!-- /deploynator-footer -->
