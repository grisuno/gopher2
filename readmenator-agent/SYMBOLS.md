# Symbols

| Symbol | Kind | File:Line | Signature |
|--------|------|-----------|-----------|
| `_clamp` | function | `ansi_widgets.py:6` | `def _clamp(value, low, high)` |
| `_sanitize_key` | function | `ansi_widgets.py:9` | `def _sanitize_key(key)` |
| `_sanitize_value` | function | `ansi_widgets.py:14` | `def _sanitize_value(value)` |
| `ansi_time_theme` | function | `ansi_widgets.py:111` | `def ansi_time_theme()` |
| `bar_chart` | function | `ansi_widgets.py:20` | `def bar_chart(data, width, max_bar_width, color_map)` |
| `bordered_panel` | function | `ansi_widgets.py:75` | `def bordered_panel(title, content, style)` |
| `progress_bar` | function | `ansi_widgets.py:101` | `def progress_bar(value, max_val, width)` |
| `Gopher2Connection` | class | `client.py:216` | `class Gopher2Connection` |
| `SecureSession` | class | `client.py:26` | `class SecureSession` |
| `__init__` | method | `client.py:34` | `def __init__(self)` |
| `__init__` | method | `client.py:220` | `def __init__(self, host, port, socks, trust_prompt, timeout)` |
| `_fetch_once` | method | `client.py:278` | `def _fetch_once(self, selector, width, sign)` |
| `_navigate` | function | `client.py:543` | `def _navigate(dest, host0, port0, history, idx)` |
| `_open_socket` | method | `client.py:231` | `def _open_socket(self)` |
| `_submit_form` | function | `client.py:553` | `def _submit_form(form)` |
| `_term_width` | function | `client.py:155` | `def _term_width(default)` |
| `browse` | function | `client.py:569` | `def browse(start_url, socks)` |
| `build_query` | function | `client.py:494` | `def build_query(action, answers)` |
| `close` | method | `client.py:319` | `def close(self)` |
| `connect` | method | `client.py:236` | `def connect(self)` |
| `decrypt` | method | `client.py:87` | `def decrypt(self, data)` |
| `decrypt_response` | function | `client.py:103` | `def decrypt_response(b64_data)` |
| `derive_shared_key` | method | `client.py:56` | `def derive_shared_key(self, peer_public_key_bytes)` |
| `display_content` | function | `client.py:503` | `def display_content(content)` |
| `encrypt` | method | `client.py:77` | `def encrypt(self, plaintext)` |
| `extract_forms` | function | `client.py:477` | `def extract_forms(content)` |
| `extract_links` | function | `client.py:467` | `def extract_links(content)` |
| `fetch` | method | `client.py:304` | `def fetch(self, selector, width, sign)` |
| `fetch_frames` | function | `client.py:329` | `def fetch_frames(conn, base_selector, max_frames)` |
| `fetch_gopher2` | function | `client.py:341` | `def fetch_gopher2(url, socks, trust_prompt)` |
| `forget_server_fingerprint` | function | `client.py:141` | `def forget_server_fingerprint(host, port)` |
| `get_identity` | function | `client.py:208` | `def get_identity()` |
| `get_known_hosts_path` | function | `client.py:119` | `def get_known_hosts_path()` |
| `get_public_key_bytes` | method | `client.py:49` | `def get_public_key_bytes(self)` |
| `get_public_key_fingerprint` | method | `client.py:40` | `def get_public_key_fingerprint(self)` |
| `get_saved_fingerprint` | function | `client.py:127` | `def get_saved_fingerprint(host, port)` |
| `main` | function | `client.py:669` | `def main()` |
| `play_animation_if_needed` | function | `client.py:364` | `def play_animation_if_needed(base_selector, host, port, session)` |
| `recv_exact` | function | `client.py:163` | `def recv_exact(sock, n)` |
| `save_server_fingerprint` | function | `client.py:122` | `def save_server_fingerprint(host, port, fingerprint)` |
| `socks5_connect` | function | `client.py:173` | `def socks5_connect(proxy, host, port, timeout)` |
| `Identity` | class | `identity.py:32` | `class Identity` |
| `TrustStore` | class | `identity.py:78` | `class TrustStore` |
| `__init__` | method | `identity.py:33` | `def __init__(self, private_key)` |
| `__init__` | method | `identity.py:79` | `def __init__(self, path)` |
| `_load` | method | `identity.py:83` | `def _load(self)` |
| `_save` | method | `identity.py:91` | `def _save(self)` |
| `attest` | method | `identity.py:114` | `def attest(self, peer, identity)` |
| `fingerprint` | function | `identity.py:25` | `def fingerprint(pub_hex)` |
| `fingerprint` | method | `identity.py:62` | `def fingerprint(self)` |
| `get` | method | `identity.py:98` | `def get(self, peer)` |
| `gopher2_home` | function | `identity.py:13` | `def gopher2_home()` |
| `identity_path` | function | `identity.py:17` | `def identity_path()` |
| `load_or_create` | method | `identity.py:37` | `def load_or_create(cls, path)` |
| `main` | function | `identity.py:150` | `def main(argv)` |
| `public_hex` | method | `identity.py:56` | `def public_hex(self)` |
| `score` | method | `identity.py:137` | `def score(self, peer)` |
| `set_level` | method | `identity.py:106` | `def set_level(self, peer, level, notes)` |
| `sign` | method | `identity.py:65` | `def sign(self, data)` |
| `trust_path` | function | `identity.py:21` | `def trust_path()` |
| `verify` | method | `identity.py:69` | `def verify(pub_hex, data, sig_hex)` |
| `verify_attestation` | method | `identity.py:130` | `def verify_attestation(att)` |
| `_composite` | function | `image_renderer.py:55` | `def _composite(img)` |
| `_frame_to_halfblock` | function | `image_renderer.py:65` | `def _frame_to_halfblock(img_rgb, width)` |
| `_render_cached` | function | `image_renderer.py:99` | `def _render_cached(full_path, mtime, width, max_frames)` |
| `parse_img_tag` | function | `image_renderer.py:201` | `def parse_img_tag(tag_body, default_width)` |
| `render_image` | function | `image_renderer.py:132` | `def render_image(image_path, width, max_frames, base_dir)` |
| `resolve_public_path` | function | `image_renderer.py:37` | `def resolve_public_path(image_path, base_dir)` |
| `split_animation` | function | `image_renderer.py:154` | `def split_animation(payload)` |
| `split_inline_animation` | function | `image_renderer.py:184` | `def split_inline_animation(payload)` |
| `terminal_width` | function | `image_renderer.py:32` | `def terminal_width(default)` |
| `error` | function | `install.sh:13` | `` |
| `log` | function | `install.sh:9` | `` |
| `SecureSession` | class | `server.py:30` | `class SecureSession` |
| `__init__` | method | `server.py:34` | `def __init__(self, private_key)` |
| `_a_repl` | function | `server.py:286` | `def _a_repl(m)` |
| `_link_repl` | function | `server.py:228` | `def _link_repl(m)` |
| `_render_gif_block` | function | `server.py:607` | `def _render_gif_block(m)` |
| `_render_img_block` | function | `server.py:591` | `def _render_img_block(block)` |
| `_replay_seen` | function | `server.py:142` | `def _replay_seen(sig_hex, ts)` |
| `_serve_selector` | function | `server.py:639` | `def _serve_selector(session, conn, selector, selectors_db)` |
| `_server_key_path` | function | `server.py:84` | `def _server_key_path()` |
| `_solo_input` | function | `server.py:626` | `def _solo_input(m)` |
| `decrypt` | method | `server.py:72` | `def decrypt(self, data)` |
| `deny` | function | `server.py:182` | `def deny(reason)` |
| `derive_shared_key` | method | `server.py:47` | `def derive_shared_key(self, peer_public_key_bytes)` |
| `encrypt` | method | `server.py:64` | `def encrypt(self, plaintext)` |
| `escape_ansi` | function | `server.py:224` | `def escape_ansi(text)` |
| `get_public_key_bytes` | method | `server.py:41` | `def get_public_key_bytes(self)` |
| `guestbook_add` | function | `server.py:446` | `def guestbook_add(nick, msg)` |
| `guestbook_load` | function | `server.py:438` | `def guestbook_load()` |
| `handle_client` | function | `server.py:667` | `def handle_client(conn, addr, selectors_db)` |
| `image_to_ansi` | function | `server.py:392` | `def image_to_ansi(image_path, width)` |
| `load_authorized_keys` | function | `server.py:154` | `def load_authorized_keys()` |
| `load_selectors` | function | `server.py:302` | `def load_selectors()` |
| `load_server_key` | function | `server.py:97` | `def load_server_key()` |
| `main` | function | `server.py:712` | `def main()` |
| `markdown_to_ansi` | function | `server.py:218` | `def markdown_to_ansi(md_text)` |
| `parse_query` | function | `server.py:407` | `def parse_query(selector)` |
| `recv_exact` | function | `server.py:128` | `def recv_exact(conn, n)` |
| `render_form_block` | function | `server.py:457` | `def render_form_block(action, inner)` |
| `render_selector` | function | `server.py:490` | `def render_selector(selector, selectors_db, img_width, auth)` |
| `restricted_exec` | function | `server.py:334` | `def restricted_exec(code, context_vars)` |
| `safe_print` | function | `server.py:330` | `def safe_print()` |
| `sanitize_text` | function | `server.py:427` | `def sanitize_text(s, maxlen)` |
| `split_request` | function | `server.py:162` | `def split_request(selector)` |
| `target` | function | `server.py:368` | `def target()` |
| `verify_auth` | function | `server.py:176` | `def verify_auth(base_selector, fields)` |
| `test_identity_sign_verify` | function | `tests/test_smoke.py:20` | `def test_identity_sign_verify(tmp_path, monkeypatch)` |
| `test_secure_session_roundtrip` | function | `tests/test_smoke.py:11` | `def test_secure_session_roundtrip()` |
| `test_split_inline_animation` | function | `tests/test_smoke.py:38` | `def test_split_inline_animation()` |
| `test_trust_attestation` | function | `tests/test_smoke.py:28` | `def test_trust_attestation(tmp_path, monkeypatch)` |
| `BookmarksScreen` | class | `tui.py:170` | `class BookmarksScreen` |
| `FormScreen` | class | `tui.py:133` | `class FormScreen` |
| `GopherCommands` | class | `tui.py:208` | `class GopherCommands(Provider)` |
| `GopherTUI` | class | `tui.py:232` | `class GopherTUI(App)` |
| `Page` | class | `tui.py:68` | `class Page` |
| `TabState` | class | `tui.py:82` | `class TabState` |
| `TrustScreen` | class | `tui.py:100` | `class TrustScreen` |
| `__init__` | method | `tui.py:69` | `def __init__(self, selector, raw, prefix, suffix, links, forms, frames, dur)` |
| `__init__` | method | `tui.py:85` | `def __init__(self, host, port, selector)` |
| `__init__` | method | `tui.py:107` | `def __init__(self, host, port, fingerprint)` |
| `__init__` | method | `tui.py:136` | `def __init__(self, form)` |
| `__init__` | method | `tui.py:176` | `def __init__(self, bookmarks)` |
| `__init__` | method | `tui.py:279` | `def __init__(self, start_url, socks)` |
| `_ask_trust` | method | `tui.py:341` | `def _ask_trust(self, host, port, fingerprint)` |
| `_bookmark_result` | method | `tui.py:707` | `def _bookmark_result(self, result)` |
| `_clean` | method | `tui.py:441` | `def _clean(self, text, links, forms)` |
| `_close_tab` | method | `tui.py:681` | `def _close_tab(self)` |
| `_current_url` | method | `tui.py:553` | `def _current_url(self)` |
| `_fetch` | method | `tui.py:399` | `def _fetch(self, host, port, selector, tab_index, gen, width)` |
| `_find_next` | method | `tui.py:737` | `def _find_next(self, query)` |
| `_flush_digit_buffer` | method | `tui.py:564` | `def _flush_digit_buffer(self)` |
| `_get_conn` | method | `tui.py:332` | `def _get_conn(self, host, port)` |
| `_load_current` | method | `tui.py:384` | `def _load_current(self)` |
| `_loaded` | method | `tui.py:420` | `def _loaded(self, tab_index, gen, selector, content, error)` |
| `_make_page` | method | `tui.py:448` | `def _make_page(self, selector, content)` |
| `_new_tab` | method | `tui.py:358` | `def _new_tab(self, url)` |
| `_next_frame` | method | `tui.py:502` | `def _next_frame(self)` |
| `_open_dest` | method | `tui.py:577` | `def _open_dest(self, dest)` |
| `_open_form` | method | `tui.py:615` | `def _open_form(self, form)` |
| `_palette_close_tab` | method | `tui.py:785` | `def _palette_close_tab(self)` |
| `_palette_new_tab` | method | `tui.py:782` | `def _palette_new_tab(self)` |
| `_refresh_links` | method | `tui.py:524` | `def _refresh_links(self)` |
| `_render_page` | method | `tui.py:469` | `def _render_page(self, tab, page)` |
| `_set_content` | method | `tui.py:486` | `def _set_content(self, text)` |
| `_set_status` | method | `tui.py:533` | `def _set_status(self, msg)` |
| `_show_frame` | method | `tui.py:508` | `def _show_frame(self)` |
| `_show_tab` | method | `tui.py:377` | `def _show_tab(self, tab)` |
| `_start_animation` | method | `tui.py:495` | `def _start_animation(self, frames, dur_ms)` |
| `_stop_animation` | method | `tui.py:518` | `def _stop_animation(self)` |
| `action_back` | method | `tui.py:648` | `def action_back(self)` |
| `action_bookmark` | method | `tui.py:690` | `def action_bookmark(self)` |
| `action_bookmarks` | method | `tui.py:703` | `def action_bookmarks(self)` |
| `action_cancel` | method | `tui.py:166` | `def action_cancel(self)` |
| `action_close` | method | `tui.py:204` | `def action_close(self)` |
| `action_close_tab` | method | `tui.py:678` | `def action_close_tab(self)` |
| `action_copy_url` | method | `tui.py:758` | `def action_copy_url(self)` |
| `action_delete` | method | `tui.py:198` | `def action_delete(self)` |
| `action_download` | method | `tui.py:720` | `def action_download(self)` |
| `action_focus_url` | method | `tui.py:643` | `def action_focus_url(self)` |
| `action_forward` | method | `tui.py:658` | `def action_forward(self)` |
| `action_goto_digit` | method | `tui.py:557` | `def action_goto_digit(self, digit)` |
| `action_new_tab` | method | `tui.py:675` | `def action_new_tab(self)` |
| `action_reject` | method | `tui.py:129` | `def action_reject(self)` |
| `action_reload` | method | `tui.py:668` | `def action_reload(self)` |
| `action_search` | method | `tui.py:732` | `def action_search(self)` |
| `action_toggle_theme` | method | `tui.py:765` | `def action_toggle_theme(self)` |
| `action_trust` | method | `tui.py:126` | `def action_trust(self)` |
| `bookmarks_path` | function | `tui.py:49` | `def bookmarks_path()` |
| `compose` | method | `tui.py:113` | `def compose(self)` |
| `compose` | method | `tui.py:140` | `def compose(self)` |
| `compose` | method | `tui.py:180` | `def compose(self)` |
| `compose` | method | `tui.py:302` | `def compose(self)` |
| `discover` | method | `tui.py:222` | `def discover(self)` |
| `done` | function | `tui.py:346` | `def done(ok)` |
| `done` | function | `tui.py:616` | `def done(answers)` |
| `load_bookmarks` | function | `tui.py:53` | `def load_bookmarks()` |
| `main` | function | `tui.py:789` | `def main()` |
| `navigate` | method | `tui.py:585` | `def navigate(self, selector, host, port)` |
| `on_button_pressed` | method | `tui.py:123` | `def on_button_pressed(self, event)` |
| `on_button_pressed` | method | `tui.py:152` | `def on_button_pressed(self, event)` |
| `on_button_pressed` | method | `tui.py:190` | `def on_button_pressed(self, event)` |
| `on_input_submitted` | method | `tui.py:623` | `def on_input_submitted(self, event)` |
| `on_list_view_selected` | method | `tui.py:193` | `def on_list_view_selected(self, event)` |
| `on_list_view_selected` | method | `tui.py:604` | `def on_list_view_selected(self, event)` |
| `on_mount` | method | `tui.py:320` | `def on_mount(self)` |
| `on_tabs_tab_activated` | method | `tui.py:368` | `def on_tabs_tab_activated(self, event)` |
| `on_unmount` | method | `tui.py:325` | `def on_unmount(self)` |
| `open_bookmark` | method | `tui.py:600` | `def open_bookmark(self, url)` |
| `palette_actions` | method | `tui.py:772` | `def palette_actions(self)` |
| `parse_url` | function | `tui.py:38` | `def parse_url(url, default_host, default_port)` |
| `save_bookmarks` | function | `tui.py:62` | `def save_bookmarks(items)` |
| `search` | method | `tui.py:209` | `def search(self, query)` |
| `selector` | method | `tui.py:96` | `def selector(self)` |
| `show` | function | `tui.py:345` | `def show()` |
