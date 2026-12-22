#!/usr/bin/env python3
# tui.py
import argparse
import json
import os
import threading
import time
from functools import partial
from urllib.parse import urlparse

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.command import DiscoveryHit, Hit, Hits, Provider
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Footer,
    Header,
    Input,
    Label,
    ListItem,
    ListView,
    Static,
    Tab,
    Tabs,
)

import client as g2
import identity as g2id
import image_renderer as ir

DEFAULT_URL = "gopher://127.0.0.1:7070/"


def parse_url(url: str, default_host: str = "127.0.0.1",
              default_port: int = 7070) -> tuple[str, int, str]:
    if url.startswith("gopher://"):
        p = urlparse(url)
        host = p.hostname or default_host
        port = p.port or default_port
        selector = (p.path or "/") + (("?" + p.query) if p.query else "")
        return host, port, selector
    return default_host, default_port, url or "/"


def bookmarks_path() -> str:
    return os.path.join(g2id.gopher2_home(), "bookmarks.json")


def load_bookmarks() -> list:
    try:
        with open(bookmarks_path(), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_bookmarks(items: list) -> None:
    os.makedirs(os.path.dirname(bookmarks_path()), exist_ok=True)
    with open(bookmarks_path(), "w", encoding="utf-8") as f:
        json.dump(items, f, indent=1, ensure_ascii=False)


class Page:
    def __init__(self, selector: str, raw: str, prefix: str = "", suffix: str = "",
                 links: list | None = None, forms: list | None = None,
                 frames: list | None = None, dur: int = 120):
        self.selector = selector
        self.raw = raw
        self.prefix = prefix
        self.suffix = suffix
        self.links = links or []
        self.forms = forms or []
        self.frames = frames
        self.dur = dur


class TabState:
    _seq = 0

    def __init__(self, host: str, port: int, selector: str):
        TabState._seq += 1
        self.id = f"tab-{TabState._seq}"
        self.host = host
        self.port = port
        self.history = [selector]
        self.idx = 0
        self.cache: dict = {}
        self.gen = 0

    @property
    def selector(self) -> str:
        return self.history[self.idx]


class TrustScreen(ModalScreen[bool]):
    BINDINGS = [
        Binding("y", "trust", "Trust"),
        Binding("n", "reject", "Reject"),
        Binding("escape", "reject", "Reject"),
    ]

    def __init__(self, host: str, port: int, fingerprint: str):
        super().__init__()
        self.host = host
        self.port = port
        self.fingerprint = fingerprint

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(f"Unknown server: {self.host}:{self.port}", classes="title")
            yield Label("SHA-256 fingerprint of the X25519 key:")
            yield Static(self.fingerprint, classes="fp")
            yield Label("Verify it over a separate channel. Trust? (y/N)")
            with Horizontal(classes="row"):
                yield Button("Trust", id="yes", variant="success")
                yield Button("Reject", id="no", variant="error")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")

    def action_trust(self) -> None:
        self.dismiss(True)

    def action_reject(self) -> None:
        self.dismiss(False)


class FormScreen(ModalScreen[dict]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, form: dict):
        super().__init__()
        self.form = form

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(f"Form -> {self.form.get('action', '/')}", classes="title")
            for f in self.form.get("fields", []):
                name = f.get("name", "?")
                yield Label(f.get("prompt") or name)
                yield Input(value=f.get("default", ""), placeholder=name,
                            id=f"field-{name}")
            with Horizontal(classes="row"):
                yield Button("Send", id="send", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "send":
            answers = {}
            for f in self.form.get("fields", []):
                name = f.get("name", "?")
                try:
                    value = self.query_one(f"#field-{name}", Input).value
                except Exception:
                    value = ""
                answers[name] = value or f.get("default", "")
            self.dismiss(answers)
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class BookmarksScreen(ModalScreen[tuple]):
    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("delete", "delete", "Delete"),
    ]

    def __init__(self, bookmarks: list):
        super().__init__()
        self.bookmarks = bookmarks

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label("Bookmarks  (Enter open, Del delete)", classes="title")
            items = [
                ListItem(Label(b.get("title") or b.get("url", "?")), id=f"bm-{i}")
                for i, b in enumerate(self.bookmarks)
            ]
            yield ListView(*items, id="bm-list")
            yield Button("Close", id="close")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        i = event.index
        if 0 <= i < len(self.bookmarks):
            self.dismiss(("open", self.bookmarks[i].get("url", "")))

    def action_delete(self) -> None:
        lv = self.query_one("#bm-list", ListView)
        i = lv.index
        if i is not None and 0 <= i < len(self.bookmarks):
            self.dismiss(("delete", i))

    def action_close(self) -> None:
        self.dismiss(None)


class GopherCommands(Provider):
    async def search(self, query: str) -> Hits:
        q = query.lower()
        app = self.app
        for bm in app.bookmarks:
            url = bm.get("url", "")
            title = bm.get("title") or url
            if q in title.lower() or q in url.lower():
                yield Hit(1.0, title, partial(app.open_bookmark, url),
                          text=url, help="Open bookmark")
        for name, cb, hint in app.palette_actions():
            if q in name.lower():
                yield Hit(0.9, name, cb, help=hint)

    async def discover(self) -> Hits:
        app = self.app
        for bm in app.bookmarks[:8]:
            url = bm.get("url", "")
            yield DiscoveryHit(bm.get("title") or url,
                               partial(app.open_bookmark, url), help="Marcador")
        for name, cb, hint in app.palette_actions():
            yield DiscoveryHit(name, cb, help=hint)


class GopherTUI(App):
    TITLE = "Gopher 2.0"
    SUB_TITLE = "a network for humans - encrypted - no trackers"

    CSS = """
    Screen { layout: vertical; }
    Tabs { dock: top; height: 1; }
    #main { height: 1fr; }
    #left { width: 1fr; height: 1fr; }
    #side { width: 42; height: 1fr; border-left: solid $accent; padding: 0 1; }
    #url { dock: top; }
    #content-scroll { height: 1fr; padding: 0 1; }
    #content { width: auto; height: auto; }
    #links { height: 1fr; }
    .panel-title { color: $accent; text-style: bold; margin-top: 1; }
    #status { height: 1; background: $panel; color: $text-muted; padding: 0 1; }
    #search { display: none; dock: bottom; }
    .dialog { width: 78; height: auto; max-height: 80%; border: thick $accent;
              background: $surface; padding: 1 2; }
    .dialog .title { text-style: bold; color: $accent; margin-bottom: 1; }
    .dialog .row { height: auto; margin-top: 1; }
    .dialog Button { margin-right: 1; }
    .fp { color: $warning; margin: 1 0; }
    TrustScreen { align: center middle; }
    FormScreen { align: center middle; }
    BookmarksScreen { align: center middle; }
    BookmarksScreen ListView { height: auto; max-height: 16; }
    """

    BINDINGS = [
        Binding("ctrl+l", "focus_url", "URL"),
        Binding("alt+left", "back", "Back"),
        Binding("alt+right", "forward", "Forward"),
        Binding("ctrl+r", "reload", "Reload"),
        Binding("ctrl+t", "new_tab", "Tab"),
        Binding("ctrl+w", "close_tab", "Close"),
        Binding("ctrl+b", "bookmark", "Bookmark"),
        Binding("f4", "bookmarks", "Bookmarks"),
        Binding("ctrl+d", "download", "Download"),
        Binding("ctrl+f", "search", "Search"),
        Binding("ctrl+y", "copy_url", "Copy URL"),
        Binding("f2", "toggle_theme", "Theme"),
        Binding("ctrl+q", "quit", "Quit"),
    ] + [Binding(str(d), f"goto_digit('{d}')", show=False) for d in "1234567890"]

    COMMANDS = App.COMMANDS | {GopherCommands}

    def __init__(self, start_url: str = DEFAULT_URL,
                 socks: tuple[str, int] | None = None):
        super().__init__()
        self.start_url = start_url
        self.socks = socks
        self.tabs_state: list[TabState] = []
        self.active_tab = 0
        self._conns: dict = {}
        self._conn_locks: dict = {}
        self._conn_guard = threading.Lock()
        self._anim_timer = None
        self._anim_frames: list = []
        self._anim_index = 0
        self._raw = ""
        self._plain = ""
        self._links: list = []
        self._forms: list = []
        self._search_pos = 0
        self._digit_buffer = ""
        self._digit_timer = None
        self.bookmarks = load_bookmarks()
        self._trust = g2id.TrustStore()

    def compose(self) -> ComposeResult:
        yield Header()
        yield Tabs(id="tabs")
        with Horizontal(id="main"):
            with Vertical(id="left"):
                yield Input(placeholder="gopher://host:port/selector", id="url")
                with VerticalScroll(id="content-scroll"):
                    yield Static("", id="content")
                    yield Static("", id="anim")
                    yield Static("", id="tail")
            with Vertical(id="side"):
                yield Label("Links", classes="panel-title")

                yield ListView(id="links")
        yield Input(placeholder="search in page...", id="search")
        yield Static("", id="status")
        yield Footer()

    async def on_mount(self) -> None:
        self.theme = "textual-dark"
        await self._new_tab(self.start_url)
        self.query_one("#links", ListView).focus()

    def on_unmount(self) -> None:
        self._stop_animation()
        with self._conn_guard:
            for conn in self._conns.values():
                conn.close()
            self._conns.clear()

    def _get_conn(self, host: str, port: int):
        key = (host, port)
        with self._conn_guard:
            if key not in self._conns:
                self._conns[key] = g2.Gopher2Connection(
                    host, port, socks=self.socks, trust_prompt=self._ask_trust)
                self._conn_locks[key] = threading.Lock()
            return self._conns[key], self._conn_locks[key]

    def _ask_trust(self, host: str, port: int, fingerprint: str) -> bool:
        event = threading.Event()
        result: dict = {}

        def show() -> None:
            def done(ok) -> None:
                result["ok"] = bool(ok)
                event.set()
            self.push_screen(TrustScreen(host, port, fingerprint), done)

        try:
            self.call_from_thread(show)
        except Exception:
            return False
        event.wait(180)
        return result.get("ok", False)

    async def _new_tab(self, url: str | None = None) -> None:
        host, port, selector = parse_url(url or self.start_url)
        tab = TabState(host, port, selector)
        self.tabs_state.append(tab)
        tabs = self.query_one("#tabs", Tabs)
        label = selector[:18] if selector != "/" else "home"
        await tabs.add_tab(Tab(Text(label), id=tab.id))
        self.active_tab = len(self.tabs_state) - 1
        tabs.active = tab.id

    def on_tabs_tab_activated(self, event: Tabs.TabActivated) -> None:
        if event.tab is None:
            return
        for i, tab in enumerate(self.tabs_state):
            if tab.id == event.tab.id:
                self.active_tab = i
                self._show_tab(tab)
                return

    def _show_tab(self, tab: TabState) -> None:
        key = (tab.host, tab.port, tab.selector)
        if key in tab.cache:
            self._render_page(tab, tab.cache[key])
        else:
            self._load_current()

    def _load_current(self) -> None:
        tab = self.tabs_state[self.active_tab]
        tab.gen += 1
        gen = tab.gen
        selector = tab.selector
        self._stop_animation()
        self.query_one("#url", Input).value = f"gopher://{tab.host}:{tab.port}{selector}"
        self._set_status(f"loading {selector} ...")
        try:
            width = max(20, min(160, self.query_one("#content-scroll").size.width))
        except Exception:
            width = max(20, min(160, self.size.width - 44))
        self._fetch(tab.host, tab.port, selector, self.active_tab, gen, width)

    @work(thread=True, exit_on_error=False)
    def _fetch(self, host: str, port: int, selector: str, tab_index: int,
               gen: int, width: int) -> None:
        try:
            conn, lock = self._get_conn(host, port)
            with lock:
                base = selector.split("?", 1)[0].rstrip("/")
                if base == "/anim":
                    frames = g2.fetch_frames(conn, "/anim")
                    content = ("\x1eDUR:150\x1e" + "\x1eFRAME\x1e".join(frames)
                               if frames else "")
                else:
                    content = conn.fetch(selector, width=width)
            self.call_from_thread(self._loaded, tab_index, gen, selector,
                                  content, None)
        except Exception as e:
            try:
                self.call_from_thread(self._loaded, tab_index, gen, selector,
                                      "", str(e))
            except Exception:
                pass

    def _loaded(self, tab_index: int, gen: int, selector: str, content: str,
                error: str | None) -> None:
        if tab_index >= len(self.tabs_state):
            return
        tab = self.tabs_state[tab_index]
        if tab.gen != gen or tab.selector != selector:
            return
        if error:
            self._set_status(f"error: {error}")
            self._links, self._forms, self._plain, self._raw = [], [], "", ""
            self._stop_animation()
            self.query_one("#anim", Static).update("")
            self.query_one("#tail", Static).update("")
            self.query_one("#content", Static).update(Text(f"[error] {error}", style="bold red"))
            self.run_worker(self._refresh_links())
            return
        page = self._make_page(selector, content)
        tab.cache[(tab.host, tab.port, selector)] = page
        if tab_index == self.active_tab:
            self._render_page(tab, page)

    def _clean(self, text: str, links: list, forms: list) -> str:
        text, new_links = g2.extract_links(text)
        text, new_forms = g2.extract_forms(text)
        links.extend(new_links)
        forms.extend(new_forms)
        return text

    def _make_page(self, selector: str, content: str) -> Page:
        frames, dur, prefix, suffix = None, 120, "", ""
        links: list = []
        forms: list = []
        inline = ir.split_inline_animation(content)
        if inline:
            prefix, frames, suffix, dur = inline
            prefix = self._clean(prefix, links, forms)
            suffix = self._clean(suffix, links, forms)
            frames = [f.rstrip("\n") for f in frames]
        elif g2.FRAME_SEP in content or content.startswith(g2.DUR_PREFIX):
            try:
                frames, dur = ir.split_animation(content)
            except Exception:
                frames, dur = [content], 120
            frames = [f.rstrip("\n") for f in frames]
            frames[0] = self._clean(frames[0], links, forms)
        else:
            prefix = self._clean(content, links, forms)
        return Page(selector, content, prefix, suffix, links, forms, frames, dur)

    def _render_page(self, tab: TabState, page: Page) -> None:
        self._raw = page.raw
        self._plain = Text.from_ansi(page.prefix + page.suffix).plain
        self._links = page.links
        self._forms = page.forms
        self._search_pos = 0
        self._stop_animation()
        if page.frames and len(page.frames) > 1:
            self.query_one("#content", Static).update(Text.from_ansi(page.prefix))
            self.query_one("#tail", Static).update(Text.from_ansi(page.suffix))
            self._start_animation(page.frames, page.dur)
        else:
            self._set_content(page.prefix + page.suffix)
        self.run_worker(self._refresh_links())
        self.query_one("#url", Input).value = f"gopher://{tab.host}:{tab.port}{page.selector}"
        self._set_status(f"gopher://{tab.host}:{tab.port}{page.selector}")

    def _set_content(self, text: str) -> None:
        self.query_one("#content", Static).update(Text.from_ansi(text))
        self.query_one("#anim", Static).update("")
        self.query_one("#tail", Static).update("")
        try:
            self.query_one("#content-scroll", VerticalScroll).scroll_home(animate=False)
        except Exception:
            pass

    def _start_animation(self, frames: list, dur_ms: int) -> None:
        self._anim_frames = frames
        self._anim_index = 0
        delay = max(0.06, min(2.0, dur_ms / 1000.0))
        self._show_frame()
        self._anim_timer = self.set_interval(delay, self._next_frame)

    def _next_frame(self) -> None:
        if not self._anim_frames:
            return
        self._anim_index = (self._anim_index + 1) % len(self._anim_frames)
        self._show_frame()

    def _show_frame(self) -> None:
        if not self._anim_frames:
            return
        try:
            widget = self.query_one("#anim", Static)
        except Exception:
            return
        frame = self._anim_frames[self._anim_index]
        widget.update(Text.from_ansi(frame))

    def _stop_animation(self) -> None:
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None
        self._anim_frames = []

    async def _refresh_links(self) -> None:
        lv = self.query_one("#links", ListView)
        await lv.clear()
        for i, url in enumerate(self._links, 1):
            await lv.append(ListItem(Label(f"[{i}] {url}"), id=f"link-{i}"))
        for j, form in enumerate(self._forms):
            await lv.append(ListItem(
                Label(f"form -> {form.get('action', '/')}"), id=f"form-{j}"))

    def _set_status(self, msg: str) -> None:
        tab = (self.tabs_state[self.active_tab]
               if self.tabs_state and self.active_tab < len(self.tabs_state) else None)
        extra = []
        if tab:
            with self._conn_guard:
                conn = self._conns.get((tab.host, tab.port))
            if conn and conn.server_fingerprint:
                extra.append("srv=" + conn.server_fingerprint.split(":")[0] + "...")
            score = self._trust.score(f"{tab.host}:{tab.port}")
            extra.append(f"trust={score}")
        try:
            ident = g2.get_identity().fingerprint
            extra.append("id=" + ident.split(":")[0] + "...")
        except Exception:
            pass
        suffix = ("  -  " + "  ".join(extra)) if extra else ""
        self.status_text = msg + suffix
        self.query_one("#status", Static).update(Text.from_ansi(self.status_text))

    def _current_url(self) -> str:
        tab = self.tabs_state[self.active_tab]
        return f"gopher://{tab.host}:{tab.port}{tab.selector}"

    def action_goto_digit(self, digit: str) -> None:
        self._digit_buffer = (self._digit_buffer + digit)[-3:]
        if self._digit_timer is not None:
            self._digit_timer.stop()
        self._digit_timer = self.set_timer(0.7, self._flush_digit_buffer)
        self._set_status(f"link {self._digit_buffer}? (wait or type more digits)")

    def _flush_digit_buffer(self) -> None:
        buf, self._digit_buffer = self._digit_buffer, ""
        self._digit_timer = None
        if not buf:
            return
        n = int(buf)
        if 1 <= n <= len(self._links):
            self._open_dest(self._links[n - 1])
        else:
            self.notify(f"no link {n} (1-{len(self._links)})", severity="warning")
            if self.tabs_state:
                self._set_status(self._current_url())

    def _open_dest(self, dest: str) -> None:
        tab = self.tabs_state[self.active_tab]
        if dest.startswith("gopher://"):
            host, port, selector = parse_url(dest)
        else:
            host, port, selector = tab.host, tab.port, dest
        self.navigate(selector, host, port)

    def navigate(self, selector: str, host: str | None = None,
                 port: int | None = None) -> None:
        if not self.tabs_state:
            return
        self._digit_buffer = ""
        if self._digit_timer is not None:
            self._digit_timer.stop()
            self._digit_timer = None
        tab = self.tabs_state[self.active_tab]
        tab.host = host or tab.host
        tab.port = port or tab.port
        tab.history = tab.history[:tab.idx + 1] + [selector]
        tab.idx += 1
        self._load_current()

    def open_bookmark(self, url: str) -> None:
        host, port, selector = parse_url(url)
        self.navigate(selector, host, port)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        item_id = event.item.id or ""
        if item_id.startswith("link-"):
            i = int(item_id.split("-")[1]) - 1
            if 0 <= i < len(self._links):
                self._open_dest(self._links[i])
        elif item_id.startswith("form-"):
            i = int(item_id.split("-")[1])
            if 0 <= i < len(self._forms):
                self._open_form(self._forms[i])

    def _open_form(self, form: dict) -> None:
        def done(answers) -> None:
            if not answers:
                return
            dest = g2.build_query(form.get("action", "/"), answers)
            self.navigate(dest)
        self.push_screen(FormScreen(form), done)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        value = event.value.strip()
        if event.input.id == "url":
            if value in ("b", "back"):
                self.action_back()
            elif value in ("f", "fwd", "forward"):
                self.action_forward()
            elif value in ("r", "reload"):
                self.action_reload()
            elif value.startswith("gopher://"):
                host, port, selector = parse_url(value)
                self.navigate(selector, host, port)
            elif value.startswith("/"):
                self.navigate(value)
            elif value:
                self.notify("Use gopher://host:port/selector or /selector",
                            severity="warning")
        elif event.input.id == "search":
            self._find_next(value)

    def action_focus_url(self) -> None:
        url = self.query_one("#url", Input)
        url.focus()
        url.cursor_position = len(url.value)

    def action_back(self) -> None:
        if not self.tabs_state:
            return
        tab = self.tabs_state[self.active_tab]
        if tab.idx > 0:
            tab.idx -= 1
            self._show_tab(tab)
        else:
            self.notify("no back history")

    def action_forward(self) -> None:
        if not self.tabs_state:
            return
        tab = self.tabs_state[self.active_tab]
        if tab.idx < len(tab.history) - 1:
            tab.idx += 1
            self._show_tab(tab)
        else:
            self.notify("no forward history")

    def action_reload(self) -> None:
        if not self.tabs_state:
            return
        tab = self.tabs_state[self.active_tab]
        tab.cache.pop((tab.host, tab.port, tab.selector), None)
        self._load_current()

    def action_new_tab(self) -> None:
        self.run_worker(self._new_tab(self._current_url() if self.tabs_state else None))

    def action_close_tab(self) -> None:
        self.run_worker(self._close_tab())

    async def _close_tab(self) -> None:
        if len(self.tabs_state) <= 1:
            self.notify("last tab")
            return
        tab = self.tabs_state[self.active_tab]
        self.tabs_state.remove(tab)
        await self.query_one("#tabs", Tabs).remove_tab(tab.id)
        self.active_tab = min(self.active_tab, len(self.tabs_state) - 1)

    def action_bookmark(self) -> None:
        if not self.tabs_state:
            return
        url = self._current_url()
        if any(b.get("url") == url for b in self.bookmarks):
            self.notify("already bookmarked")
            return
        tab = self.tabs_state[self.active_tab]
        self.bookmarks.append({"url": url, "title": tab.selector,
                               "ts": int(time.time())})
        save_bookmarks(self.bookmarks)
        self.notify("bookmark saved")

    def action_bookmarks(self) -> None:
        self.push_screen(BookmarksScreen(list(self.bookmarks)),
                         self._bookmark_result)

    def _bookmark_result(self, result) -> None:
        if not result:
            return
        kind, payload = result
        if kind == "open":
            self.open_bookmark(payload)
        elif kind == "delete":
            i = int(payload)
            if 0 <= i < len(self.bookmarks):
                del self.bookmarks[i]
                save_bookmarks(self.bookmarks)
                self.notify("bookmark deleted")

    def action_download(self) -> None:
        if not self._raw:
            self.notify("nothing to download", severity="warning")
            return
        tab = self.tabs_state[self.active_tab]
        name = (tab.selector.strip("/").replace("/", "_").replace("?", "_")
                or "index")[:60]
        path = os.path.abspath(f"gopher2-{name}-{int(time.time())}.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(self._raw)
        self.notify(f"saved: {path}")

    def action_search(self) -> None:
        search = self.query_one("#search", Input)
        search.display = True
        search.focus()

    def _find_next(self, query: str) -> None:
        query = query.strip()
        if not query or not self._plain:
            return
        hay, q = self._plain.lower(), query.lower()
        pos = hay.find(q, self._search_pos)
        if pos == -1:
            pos = hay.find(q, 0)
        if pos == -1:
            self.notify("no matches", severity="warning")
            return
        self._search_pos = pos + len(q)
        line = self._plain[:pos].count("\n")
        total = hay.count(q)
        try:
            self.query_one("#content-scroll", VerticalScroll).scroll_to(
                y=max(0, line - 2), animate=True)
        except Exception:
            pass
        self._set_status(f"match at line {line + 1} ({total} total)")

    def action_copy_url(self) -> None:
        if not self.tabs_state:
            return
        url = self._current_url()
        self.copy_to_clipboard(url)
        self.notify(f"copiado: {url}")

    def action_toggle_theme(self) -> None:
        try:
            self.theme = ("textual-light" if "dark" in self.theme
                          else "textual-dark")
        except Exception as e:
            self.notify(f"theme unavailable: {e}", severity="error")

    def palette_actions(self) -> list:
        return [
            ("New tab", self._palette_new_tab, "Ctrl+T"),
            ("Close tab", self._palette_close_tab, "Ctrl+W"),
            ("Bookmarks", self.action_bookmarks, "F4"),
            ("Reload", self.action_reload, "Ctrl+R"),
            ("Light/dark theme", self.action_toggle_theme, "F2"),
            ("Copy URL", self.action_copy_url, "Ctrl+Y"),
        ]

    def _palette_new_tab(self) -> None:
        self.run_worker(self._new_tab(self._current_url()))

    def _palette_close_tab(self) -> None:
        self.run_worker(self._close_tab())


def main() -> None:
    parser = argparse.ArgumentParser(description="TUI Gopher 2.0")
    parser.add_argument("url", nargs="?", default=DEFAULT_URL,
                        help="gopher://host:port/selector")
    parser.add_argument("--socks5", metavar="HOST:PORT", default=None,
                        help="Proxy SOCKS5, ej. 127.0.0.1:9050 (Tor) para .onion")
    args = parser.parse_args()
    socks = None
    if args.socks5:
        h, _, p = args.socks5.partition(":")
        socks = (h, int(p or 9050))
    GopherTUI(args.url, socks=socks).run()


if __name__ == "__main__":
    main()
