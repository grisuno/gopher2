# root: server

*Community 1 | 3 files | cohesion 0.33*

## Definition

This community groups 3 file(s) rooted at `root` with dominant language py (cohesion 0.33). Central symbols: `SecureSession`, `__init__`, `_a_repl`, `_clamp`, `_composite`, `_frame_to_halfblock`, `_link_repl`, `_render_cached`. Core file: `server.py` (35 symbols). Documented purpose: improved replacement for image_to_ansi / image_to_bash Combines the best of LazyOwn/banner.py with gopher2 optimizations: - half-block "▀" with fg=top, bg=botto.

## Files

| File | Language | Layer | Symbols | Doc |
|------|----------|-------|---------|-----|
| `ansi_widgets.py` | py | presentation | 7 | yes |
| `image_renderer.py` | py | presentation | 9 | yes |
| `server.py` | py | utility | 35 | yes |

## Key Symbols

- `_clamp` (function, `ansi_widgets.py:6`) `def _clamp(value, low, high)`
- `_sanitize_key` (function, `ansi_widgets.py:9`) `def _sanitize_key(key)`
- `_sanitize_value` (function, `ansi_widgets.py:14`) `def _sanitize_value(value)`
- `bar_chart` (function, `ansi_widgets.py:20`) `def bar_chart(data, width, max_bar_width, color_map)`
- `bordered_panel` (function, `ansi_widgets.py:75`) `def bordered_panel(title, content, style)`
- `progress_bar` (function, `ansi_widgets.py:101`) `def progress_bar(value, max_val, width)`
- `ansi_time_theme` (function, `ansi_widgets.py:111`) `def ansi_time_theme()`
- `terminal_width` (function, `image_renderer.py:32`) `def terminal_width(default)`
- `resolve_public_path` (function, `image_renderer.py:37`) `def resolve_public_path(image_path, base_dir)` - Validate and resolve the path. Raises ValueError with a display-ready message.
- `_composite` (function, `image_renderer.py:55`) `def _composite(img)` - Paste RGBA over black, return RGB. Also expands P/L.
- `_frame_to_halfblock` (function, `image_renderer.py:65`) `def _frame_to_halfblock(img_rgb, width)` - Convert a loaded PIL RGB image to an ANSI half-block string.
- `_render_cached` (function, `image_renderer.py:99`) `def _render_cached(full_path, mtime, width, max_frames)` - Cacheable core. mtime invalidates the cache when the file changes.
- `render_image` (function, `image_renderer.py:132`) `def render_image(image_path, width, max_frames, base_dir)` - Main API. width=0 -> auto (terminal width).
- `split_animation` (function, `image_renderer.py:154`) `def split_animation(payload)` - Inverse: split a multi-frame payload -> (frames, duration_ms).
- `split_inline_animation` (function, `image_renderer.py:184`) `def split_inline_animation(payload)` - Locate an inline animation region -> (prefix, frames, suffix, dur_ms).
- `parse_img_tag` (function, `image_renderer.py:201`) `def parse_img_tag(tag_body, default_width)` - Accepts: '/public/a.png' \| '/public/a.png width=80' \| 'width=80 /public/a.png'.
- `SecureSession` (class, `server.py:30`) `class SecureSession`
- `__init__` (method, `server.py:34`) `def __init__(self, private_key)`
- `get_public_key_bytes` (method, `server.py:41`) `def get_public_key_bytes(self)`
- `derive_shared_key` (method, `server.py:47`) `def derive_shared_key(self, peer_public_key_bytes)`
- `encrypt` (method, `server.py:64`) `def encrypt(self, plaintext)`
- `decrypt` (method, `server.py:72`) `def decrypt(self, data)`
- `_server_key_path` (function, `server.py:84`) `def _server_key_path()`
- `load_server_key` (function, `server.py:97`) `def load_server_key()`
- `recv_exact` (function, `server.py:128`) `def recv_exact(conn, n)`
- `_replay_seen` (function, `server.py:142`) `def _replay_seen(sig_hex, ts)` - True if the signature was already used. Prunes old entries (anti-replay).
- `load_authorized_keys` (function, `server.py:154`) `def load_authorized_keys()`
- `split_request` (function, `server.py:162`) `def split_request(selector)` - Separa 'selector\x1fW=NN\x1fPK=..\x1fTS=..\x1fSIG=..' en (selector, campos).
- `verify_auth` (function, `server.py:176`) `def verify_auth(base_selector, fields)` - Ed25519 signature over 'selector\|ts[\|nonce]'. Key proof, no username.
- `deny` (function, `server.py:182`) `def deny(reason)`

## Internal vs External Edges

- Internal resolved imports (EXTRACTED): 4
- Cross-boundary resolved imports (EXTRACTED): 4

## Connections

- [EXTRACTED] depends_on community 0 <-> 1 (strength 0.9): Extracted import edge crosses communities: client.py imports image_renderer.py.
- [INFERRED] bridges community 1 <-> 0 (strength 0.7): Inferred cross-community bridge: ansi_widgets.py reaches client.py in 3 hops.
- [INFERRED] bridges community 1 <-> 0 (strength 0.7): Inferred cross-community bridge: ansi_widgets.py reaches tests/test_smoke.py in 3 hops.
- [INFERRED] bridges community 1 <-> 0 (strength 0.7): Inferred cross-community bridge: ansi_widgets.py reaches tui.py in 3 hops.
- [INFERRED] bridges community 0 <-> 1 (strength 0.7): Inferred cross-community bridge: app.py reaches server.py in 3 hops.
- [INFERRED] bridges community 1 <-> 0 (strength 0.6): Inferred cross-community bridge: ansi_widgets.py reaches app.py in 4 hops.

## Risks

- [layer strict] `tests/test_smoke.py` (testing) -> `image_renderer.py` (presentation)
- [dataflow UNCHECKED_ALLOC] `server.py:103` `load_server_key` `fd`: Result of allocator stored in `fd` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `server.py:719` `main` `sock`: Result of allocator stored in `sock` is never checked against NULL.

## Open Questions

- What would break if the most connected file in root: server changed?
- Should root: server be split, given cohesion 0.33?

## Sources

- `ansi_widgets.py`
- `image_renderer.py`
- `server.py`
