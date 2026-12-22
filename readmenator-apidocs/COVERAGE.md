# Documentation Coverage

Overall: **23.8%** (35 of 147 public modules, types, and callables). Data members are excluded from the ratio.

[Back to index](index.md)

## By kind

| Kind | Documented | Total | Coverage |
|---|---|---|---|
| class | 2 | 12 | 16.7% |
| classmethod | 0 | 1 | 0.0% |
| constructor | 0 | 11 | 0.0% |
| function | 20 | 57 | 35.1% |
| method | 5 | 53 | 9.4% |
| module | 8 | 8 | 100.0% |
| property | 0 | 3 | 0.0% |
| staticmethod | 0 | 2 | 0.0% |

## By module (lowest first)

| Module | Documented | Total | Coverage |
|---|---|---|---|
| [`tui`](modules/tui.py.md) | 1 | 56 | 1.8% |
| [`identity`](modules/identity.py.md) | 1 | 20 | 5.0% |
| [`ansi_widgets`](modules/ansi_widgets.py.md) | 1 | 5 | 20.0% |
| [`server`](modules/server.py.md) | 8 | 25 | 32.0% |
| [`install.sh`](modules/install.sh.md) | 1 | 3 | 33.3% |
| [`client`](modules/client.py.md) | 16 | 30 | 53.3% |
| [`image_renderer`](modules/image_renderer.py.md) | 6 | 7 | 85.7% |
| [`app`](modules/app.py.md) | 1 | 1 | 100.0% |

## Warnings

DOC001 undocumented public item, DOC002 parameter not documented, DOC003 documented parameter missing from the signature (stale doc), DOC004 return value not documented, DOC005 raised exception not documented.

DOC001: 110

- DOC001 `ansi_widgets.py:20` function bar_chart is not documented
- DOC001 `ansi_widgets.py:75` function bordered_panel is not documented
- DOC001 `ansi_widgets.py:101` function progress_bar is not documented
- DOC001 `ansi_widgets.py:111` function ansi_time_theme is not documented
- DOC001 `client.py:103` function decrypt_response is not documented
- DOC001 `client.py:119` function get_known_hosts_path is not documented
- DOC001 `client.py:122` function save_server_fingerprint is not documented
- DOC001 `client.py:127` function get_saved_fingerprint is not documented
- DOC001 `client.py:141` function forget_server_fingerprint is not documented
- DOC001 `client.py:163` function recv_exact is not documented
- DOC001 `client.py:208` function get_identity is not documented
- DOC001 `client.py:236` method Gopher2Connection.connect is not documented
- DOC001 `client.py:304` method Gopher2Connection.fetch is not documented
- DOC001 `client.py:319` method Gopher2Connection.close is not documented
- DOC001 `client.py:329` function fetch_frames is not documented
- DOC001 `client.py:669` function main is not documented
- DOC001 `identity.py:13` function gopher2_home is not documented
- DOC001 `identity.py:17` function identity_path is not documented
- DOC001 `identity.py:21` function trust_path is not documented
- DOC001 `identity.py:25` function fingerprint is not documented
- DOC001 `identity.py:32` class Identity is not documented
- DOC001 `identity.py:33` constructor Identity.__init__ is not documented
- DOC001 `identity.py:37` classmethod Identity.load_or_create is not documented
- DOC001 `identity.py:56` property Identity.public_hex is not documented
- DOC001 `identity.py:62` property Identity.fingerprint is not documented
- DOC001 `identity.py:65` method Identity.sign is not documented
- DOC001 `identity.py:69` staticmethod Identity.verify is not documented
- DOC001 `identity.py:78` class TrustStore is not documented
- DOC001 `identity.py:79` constructor TrustStore.__init__ is not documented
- DOC001 `identity.py:98` method TrustStore.get is not documented
- DOC001 `identity.py:106` method TrustStore.set_level is not documented
- DOC001 `identity.py:114` method TrustStore.attest is not documented
- DOC001 `identity.py:130` staticmethod TrustStore.verify_attestation is not documented
- DOC001 `identity.py:137` method TrustStore.score is not documented
- DOC001 `identity.py:150` function main is not documented
- DOC001 `image_renderer.py:32` function terminal_width is not documented
- DOC001 `install.sh:9` function log is not documented
- DOC001 `install.sh:13` function error is not documented
- DOC001 `server.py:30` class SecureSession is not documented
- DOC001 `server.py:34` constructor SecureSession.__init__ is not documented
- DOC001 `server.py:41` method SecureSession.get_public_key_bytes is not documented
- DOC001 `server.py:47` method SecureSession.derive_shared_key is not documented
- DOC001 `server.py:64` method SecureSession.encrypt is not documented
- DOC001 `server.py:72` method SecureSession.decrypt is not documented
- DOC001 `server.py:97` function load_server_key is not documented
- DOC001 `server.py:128` function recv_exact is not documented
- DOC001 `server.py:154` function load_authorized_keys is not documented
- DOC001 `server.py:302` function load_selectors is not documented
- DOC001 `server.py:330` function safe_print is not documented
- DOC001 `server.py:334` function restricted_exec is not documented
- DOC001 `server.py:438` function guestbook_load is not documented
- DOC001 `server.py:446` function guestbook_add is not documented
- DOC001 `server.py:490` function render_selector is not documented
- DOC001 `server.py:667` function handle_client is not documented
- DOC001 `server.py:712` function main is not documented
- DOC001 `tui.py:38` function parse_url is not documented
- DOC001 `tui.py:49` function bookmarks_path is not documented
- DOC001 `tui.py:53` function load_bookmarks is not documented
- DOC001 `tui.py:62` function save_bookmarks is not documented
- DOC001 `tui.py:68` class Page is not documented
- DOC001 `tui.py:69` constructor Page.__init__ is not documented
- DOC001 `tui.py:82` class TabState is not documented
- DOC001 `tui.py:85` constructor TabState.__init__ is not documented
- DOC001 `tui.py:96` property TabState.selector is not documented
- DOC001 `tui.py:100` class TrustScreen is not documented
- DOC001 `tui.py:107` constructor TrustScreen.__init__ is not documented
- DOC001 `tui.py:113` method TrustScreen.compose is not documented
- DOC001 `tui.py:123` method TrustScreen.on_button_pressed is not documented
- DOC001 `tui.py:126` method TrustScreen.action_trust is not documented
- DOC001 `tui.py:129` method TrustScreen.action_reject is not documented
- DOC001 `tui.py:133` class FormScreen is not documented
- DOC001 `tui.py:136` constructor FormScreen.__init__ is not documented
- DOC001 `tui.py:140` method FormScreen.compose is not documented
- DOC001 `tui.py:152` method FormScreen.on_button_pressed is not documented
- DOC001 `tui.py:166` method FormScreen.action_cancel is not documented
- DOC001 `tui.py:170` class BookmarksScreen is not documented
- DOC001 `tui.py:176` constructor BookmarksScreen.__init__ is not documented
- DOC001 `tui.py:180` method BookmarksScreen.compose is not documented
- DOC001 `tui.py:190` method BookmarksScreen.on_button_pressed is not documented
- DOC001 `tui.py:193` method BookmarksScreen.on_list_view_selected is not documented
- DOC001 `tui.py:198` method BookmarksScreen.action_delete is not documented
- DOC001 `tui.py:204` method BookmarksScreen.action_close is not documented
- DOC001 `tui.py:208` class GopherCommands is not documented
- DOC001 `tui.py:209` method GopherCommands.search is not documented
- DOC001 `tui.py:222` method GopherCommands.discover is not documented
- DOC001 `tui.py:232` class GopherTUI is not documented
- DOC001 `tui.py:279` constructor GopherTUI.__init__ is not documented
- DOC001 `tui.py:302` method GopherTUI.compose is not documented
- DOC001 `tui.py:320` method GopherTUI.on_mount is not documented
- DOC001 `tui.py:325` method GopherTUI.on_unmount is not documented
- DOC001 `tui.py:368` method GopherTUI.on_tabs_tab_activated is not documented
- DOC001 `tui.py:557` method GopherTUI.action_goto_digit is not documented
- DOC001 `tui.py:585` method GopherTUI.navigate is not documented
- DOC001 `tui.py:600` method GopherTUI.open_bookmark is not documented
- DOC001 `tui.py:604` method GopherTUI.on_list_view_selected is not documented
- DOC001 `tui.py:623` method GopherTUI.on_input_submitted is not documented
- DOC001 `tui.py:643` method GopherTUI.action_focus_url is not documented
- DOC001 `tui.py:648` method GopherTUI.action_back is not documented
- DOC001 `tui.py:658` method GopherTUI.action_forward is not documented
- DOC001 `tui.py:668` method GopherTUI.action_reload is not documented
- DOC001 `tui.py:675` method GopherTUI.action_new_tab is not documented
- DOC001 `tui.py:678` method GopherTUI.action_close_tab is not documented
- DOC001 `tui.py:690` method GopherTUI.action_bookmark is not documented
- DOC001 `tui.py:703` method GopherTUI.action_bookmarks is not documented
- DOC001 `tui.py:720` method GopherTUI.action_download is not documented
- DOC001 `tui.py:732` method GopherTUI.action_search is not documented
- DOC001 `tui.py:758` method GopherTUI.action_copy_url is not documented
- DOC001 `tui.py:765` method GopherTUI.action_toggle_theme is not documented
- DOC001 `tui.py:772` method GopherTUI.palette_actions is not documented
- DOC001 `tui.py:789` function main is not documented
