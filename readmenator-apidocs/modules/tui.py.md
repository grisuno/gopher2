# `tui`

> Source: [tui.py:1](../../tui.py#L1) | language `py` | coverage 1.8% | [API index](../index.md)

tui.py

## Contents

- **Classes:** [`Page`](#page), [`TabState`](#tabstate), [`TrustScreen`](#trustscreen), [`FormScreen`](#formscreen), [`BookmarksScreen`](#bookmarksscreen), [`GopherCommands`](#gophercommands), [`GopherTUI`](#gophertui)
- **Functions:** [`parse_url`](#parse_url), [`bookmarks_path`](#bookmarks_path), [`load_bookmarks`](#load_bookmarks), [`save_bookmarks`](#save_bookmarks), [`main`](#main)
- **Constants:** [`DEFAULT_URL`](#default_url)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class Page
    Page : __init__()
    class TabState
    TabState : __init__()
    TabState : selector()
    class TrustScreen
    TrustScreen : BINDINGS
    TrustScreen : __init__()
    TrustScreen : compose()
    TrustScreen : on_button_pressed()
    TrustScreen : action_trust()
    TrustScreen : action_reject()
    class FormScreen
    FormScreen : BINDINGS
    FormScreen : __init__()
    FormScreen : compose()
    FormScreen : on_button_pressed()
    FormScreen : action_cancel()
    class BookmarksScreen
    BookmarksScreen : BINDINGS
    BookmarksScreen : __init__()
    BookmarksScreen : compose()
    BookmarksScreen : on_button_pressed()
    BookmarksScreen : on_list_view_selected()
    BookmarksScreen : action_delete()
    BookmarksScreen : action_close()
    class GopherCommands
    GopherCommands : search()
    GopherCommands : discover()
    class GopherTUI
    GopherTUI : TITLE
    GopherTUI : SUB_TITLE
    GopherTUI : CSS
    GopherTUI : BINDINGS
    GopherTUI : COMMANDS
    GopherTUI : __init__()
    GopherTUI : compose()
    GopherTUI : on_mount()
    GopherTUI : on_unmount()
    GopherTUI : on_tabs_tab_activated()
    GopherTUI : action_goto_digit()
    GopherTUI : navigate()
    GopherTUI : open_bookmark()
    GopherTUI : on_list_view_selected()
    GopherTUI : on_input_submitted()
    GopherTUI : action_focus_url()
    GopherTUI : action_back()
    GopherTUI : action_forward()
    GopherTUI : action_reload()
    GopherTUI : action_new_tab()
    GopherTUI : action_close_tab()
    GopherTUI : action_bookmark()
    GopherTUI : action_bookmarks()
    GopherTUI : action_download()
```

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_tui_py__load_bookmarks(["load_bookmarks"])
    n_tui_py__bookmarks_path(["bookmarks_path"])
    n_tui_py__save_bookmarks(["save_bookmarks"])
    n_tui_py__GopherTUI___init__(["GopherTUI.__init__"])
    n_tui_py__GopherTUI_open_bookmark(["GopherTUI.open_bookmark"])
    n_tui_py__GopherTUI_navigate(["GopherTUI.navigate"])
    n_tui_py__parse_url(["parse_url"])
    n_tui_py__GopherTUI_on_input_submitted(["GopherTUI.on_input_submitted"])
    n_tui_py__GopherTUI_action_back(["GopherTUI.action_back"])
    n_tui_py__GopherTUI_action_forward(["GopherTUI.action_forward"])
    n_tui_py__GopherTUI_action_reload(["GopherTUI.action_reload"])
    n_tui_py__GopherTUI_action_bookmark(["GopherTUI.action_bookmark"])
    n_tui_py__GopherTUI_action_bookmarks(["GopherTUI.action_bookmarks"])
    n_tui_py__BookmarksScreen___init__(["BookmarksScreen.__init__"])
    n_tui_py__main(["main"])
    n_tui_py__load_bookmarks --> n_tui_py__bookmarks_path
    n_tui_py__save_bookmarks --> n_tui_py__bookmarks_path
    n_tui_py__GopherTUI___init__ --> n_tui_py__load_bookmarks
    n_tui_py__GopherTUI_open_bookmark --> n_tui_py__GopherTUI_navigate
    n_tui_py__GopherTUI_open_bookmark --> n_tui_py__parse_url
    n_tui_py__GopherTUI_on_input_submitted --> n_tui_py__GopherTUI_action_back
    n_tui_py__GopherTUI_on_input_submitted --> n_tui_py__GopherTUI_action_forward
    n_tui_py__GopherTUI_on_input_submitted --> n_tui_py__GopherTUI_action_reload
    n_tui_py__GopherTUI_on_input_submitted --> n_tui_py__GopherTUI_navigate
    n_tui_py__GopherTUI_on_input_submitted --> n_tui_py__parse_url
    n_tui_py__GopherTUI_action_bookmark --> n_tui_py__save_bookmarks
    n_tui_py__GopherTUI_action_bookmarks --> n_tui_py__BookmarksScreen___init__
    n_tui_py__main --> n_tui_py__GopherTUI___init__
```

## Classes

<a id="page"></a>

### `Page`

`class` | [tui.py:68](../../tui.py#L68)

```python
class Page
```

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#page-__init__) | constructor |  |

<a id="page-__init__"></a>

#### `Page.__init__`

`constructor` | [tui.py:69](../../tui.py#L69)

```python
def __init__(self, selector: str, raw: str, prefix: str = '', suffix: str = '', links: list | None = None, forms: list | None = None, frames: list | None = None, dur: int = 120)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `selector` | `str` |  |  |
| `raw` | `str` |  |  |
| `prefix` | `str` | `''` |  |
| `suffix` | `str` | `''` |  |
| `links` | `list \| None` | `None` |  |
| `forms` | `list \| None` | `None` |  |
| `frames` | `list \| None` | `None` |  |
| `dur` | `int` | `120` |  |

---

<a id="tabstate"></a>

### `TabState`

`class` | [tui.py:82](../../tui.py#L82)

```python
class TabState
```

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#tabstate-__init__) | constructor |  |
| [`selector`](#tabstate-selector) | property |  |

<a id="tabstate-__init__"></a>

#### `TabState.__init__`

`constructor` | [tui.py:85](../../tui.py#L85)

```python
def __init__(self, host: str, port: int, selector: str)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `host` | `str` |  |  |
| `port` | `int` |  |  |
| `selector` | `str` |  |  |

<a id="tabstate-selector"></a>

#### `TabState.selector`

`property` | [tui.py:96](../../tui.py#L96)

Decorators: `@property`

```python
def selector(self) -> str
```

**Returns:** `str`

---

<a id="trustscreen"></a>

### `TrustScreen`

`class` | [tui.py:100](../../tui.py#L100)

```python
class TrustScreen(ModalScreen[bool])
```

Bases: `ModalScreen[bool]`

**Attributes**

| Name | Type | Default | Description |
|---|---|---|---|
| [`BINDINGS`](#trustscreen-bindings) |  | `[Binding('y', 'trust', 'Trust'), Binding('n', 'reject', 'Reject'), Binding('escape', 'reject', 'Reject')]` |  |

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#trustscreen-__init__) | constructor |  |
| [`compose`](#trustscreen-compose) | method |  |
| [`on_button_pressed`](#trustscreen-on_button_pressed) | method |  |
| [`action_trust`](#trustscreen-action_trust) | method |  |
| [`action_reject`](#trustscreen-action_reject) | method |  |

<a id="trustscreen-__init__"></a>

#### `TrustScreen.__init__`

`constructor` | [tui.py:107](../../tui.py#L107)

```python
def __init__(self, host: str, port: int, fingerprint: str)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `host` | `str` |  |  |
| `port` | `int` |  |  |
| `fingerprint` | `str` |  |  |

<a id="trustscreen-compose"></a>

#### `TrustScreen.compose`

`method` `generator` | [tui.py:113](../../tui.py#L113)

```python
def compose(self) -> ComposeResult
```

**Returns:** `ComposeResult`

<a id="trustscreen-on_button_pressed"></a>

#### `TrustScreen.on_button_pressed`

`method` | [tui.py:123](../../tui.py#L123)

```python
def on_button_pressed(self, event: Button.Pressed) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `event` | `Button.Pressed` |  |  |

<a id="trustscreen-action_trust"></a>

#### `TrustScreen.action_trust`

`method` | [tui.py:126](../../tui.py#L126)

```python
def action_trust(self) -> None
```

<a id="trustscreen-action_reject"></a>

#### `TrustScreen.action_reject`

`method` | [tui.py:129](../../tui.py#L129)

```python
def action_reject(self) -> None
```

---

<a id="formscreen"></a>

### `FormScreen`

`class` | [tui.py:133](../../tui.py#L133)

```python
class FormScreen(ModalScreen[dict])
```

Bases: `ModalScreen[dict]`

**Attributes**

| Name | Type | Default | Description |
|---|---|---|---|
| [`BINDINGS`](#formscreen-bindings) |  | `[Binding('escape', 'cancel', 'Cancel')]` |  |

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#formscreen-__init__) | constructor |  |
| [`compose`](#formscreen-compose) | method |  |
| [`on_button_pressed`](#formscreen-on_button_pressed) | method |  |
| [`action_cancel`](#formscreen-action_cancel) | method |  |

<a id="formscreen-__init__"></a>

#### `FormScreen.__init__`

`constructor` | [tui.py:136](../../tui.py#L136)

```python
def __init__(self, form: dict)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `form` | `dict` |  |  |

<a id="formscreen-compose"></a>

#### `FormScreen.compose`

`method` `generator` | [tui.py:140](../../tui.py#L140)

```python
def compose(self) -> ComposeResult
```

**Returns:** `ComposeResult`

<a id="formscreen-on_button_pressed"></a>

#### `FormScreen.on_button_pressed`

`method` | [tui.py:152](../../tui.py#L152)

```python
def on_button_pressed(self, event: Button.Pressed) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `event` | `Button.Pressed` |  |  |

<a id="formscreen-action_cancel"></a>

#### `FormScreen.action_cancel`

`method` | [tui.py:166](../../tui.py#L166)

```python
def action_cancel(self) -> None
```

---

<a id="bookmarksscreen"></a>

### `BookmarksScreen`

`class` | [tui.py:170](../../tui.py#L170)

```python
class BookmarksScreen(ModalScreen[tuple])
```

Bases: `ModalScreen[tuple]`

**Attributes**

| Name | Type | Default | Description |
|---|---|---|---|
| [`BINDINGS`](#bookmarksscreen-bindings) |  | `[Binding('escape', 'close', 'Close'), Binding('delete', 'delete', 'Delete')]` |  |

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#bookmarksscreen-__init__) | constructor |  |
| [`compose`](#bookmarksscreen-compose) | method |  |
| [`on_button_pressed`](#bookmarksscreen-on_button_pressed) | method |  |
| [`on_list_view_selected`](#bookmarksscreen-on_list_view_selected) | method |  |
| [`action_delete`](#bookmarksscreen-action_delete) | method |  |
| [`action_close`](#bookmarksscreen-action_close) | method |  |

<a id="bookmarksscreen-__init__"></a>

#### `BookmarksScreen.__init__`

`constructor` | [tui.py:176](../../tui.py#L176)

```python
def __init__(self, bookmarks: list)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `bookmarks` | `list` |  |  |

*Called by:* [`GopherTUI.action_bookmarks`](#gophertui-action_bookmarks)

<a id="bookmarksscreen-compose"></a>

#### `BookmarksScreen.compose`

`method` `generator` | [tui.py:180](../../tui.py#L180)

```python
def compose(self) -> ComposeResult
```

**Returns:** `ComposeResult`

<a id="bookmarksscreen-on_button_pressed"></a>

#### `BookmarksScreen.on_button_pressed`

`method` | [tui.py:190](../../tui.py#L190)

```python
def on_button_pressed(self, event: Button.Pressed) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `event` | `Button.Pressed` |  |  |

<a id="bookmarksscreen-on_list_view_selected"></a>

#### `BookmarksScreen.on_list_view_selected`

`method` | [tui.py:193](../../tui.py#L193)

```python
def on_list_view_selected(self, event: ListView.Selected) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `event` | `ListView.Selected` |  |  |

<a id="bookmarksscreen-action_delete"></a>

#### `BookmarksScreen.action_delete`

`method` | [tui.py:198](../../tui.py#L198)

```python
def action_delete(self) -> None
```

<a id="bookmarksscreen-action_close"></a>

#### `BookmarksScreen.action_close`

`method` | [tui.py:204](../../tui.py#L204)

```python
def action_close(self) -> None
```

---

<a id="gophercommands"></a>

### `GopherCommands`

`class` | [tui.py:208](../../tui.py#L208)

```python
class GopherCommands(Provider)
```

Bases: `Provider`

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`search`](#gophercommands-search) | method |  |
| [`discover`](#gophercommands-discover) | method |  |

<a id="gophercommands-search"></a>

#### `GopherCommands.search`

`method` `async` `generator` | [tui.py:209](../../tui.py#L209)

```python
async def search(self, query: str) -> Hits
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `query` | `str` |  |  |

**Returns:** `Hits`

<a id="gophercommands-discover"></a>

#### `GopherCommands.discover`

`method` `async` `generator` | [tui.py:222](../../tui.py#L222)

```python
async def discover(self) -> Hits
```

**Returns:** `Hits`

---

<a id="gophertui"></a>

### `GopherTUI`

`class` | [tui.py:232](../../tui.py#L232)

```python
class GopherTUI(App)
```

Bases: `App`

**Attributes**

| Name | Type | Default | Description |
|---|---|---|---|
| [`TITLE`](#gophertui-title) |  | `'Gopher 2.0'` |  |
| [`SUB_TITLE`](#gophertui-sub_title) |  | `'a network for humans - encrypted - no trackers'` |  |
| [`CSS`](#gophertui-css) |  | `'\n Screen { layout: vertical; }\n Tabs { dock: top; height: 1; }\n #main { height: 1fr; }\n #left { width: 1fr; height: 1fr; }\n #side { width: 42; height: 1fr; border-left: solid $accent; padding: 0 1; }\n #url { dock: top; }\n #content-scroll { height: 1fr; padding: 0 1; }\n #content { width: auto; height: auto; }\n #links { height: 1fr; }\n .panel-title { color: $accent; text-style: bold; margin-top: 1; }\n #status { height: 1; background: $panel; color: $text-muted; padding: 0 1; }\n #search { display: none; dock: bottom; }\n .dialog { width: 78; height: auto; max-height: 80%; border: thick $accent;\n background: $surface; padding: 1 2; }\n .dialog .title { text-style: bold; color: $accent; margin-bottom: 1; }\n .dialog .row { height: auto; margin-top: 1; }\n .dialog Button { margin-right: 1; }\n .fp { color: $warning; margin: 1 0; }\n TrustScreen { align: center middle; }\n FormScreen { align: center middle; }\n BookmarksScreen { align: center middle; }\n BookmarksScreen ListView { height: auto; max-height: 16; }\n '` |  |
| [`BINDINGS`](#gophertui-bindings) |  | `[Binding('ctrl+l', 'focus_url', 'URL'), Binding('alt+left', 'back', 'Back'), Binding('alt+right', 'forward', 'Forward'), Binding('ctrl+r', 'reload', 'Reload'), Binding('ctrl+t', 'new_tab', 'Tab'), Binding('ctrl+w', 'close_tab', 'Close'), Binding('ctrl+b', 'bookmark', 'Bookmark'), Binding('f4', 'bookmarks', 'Bookmarks'), Binding('ctrl+d', 'download', 'Download'), Binding('ctrl+f', 'search', 'Search'), Binding('ctrl+y', 'copy_url', 'Copy URL'), Binding('f2', 'toggle_theme', 'Theme'), Binding('ctrl+q', 'quit', 'Quit')] + [Binding(str(d), f"goto_digit('{d}')", show=False) for d in '1234567890']` |  |
| [`COMMANDS`](#gophertui-commands) |  | `App.COMMANDS \| {GopherCommands}` |  |

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#gophertui-__init__) | constructor |  |
| [`compose`](#gophertui-compose) | method |  |
| [`on_mount`](#gophertui-on_mount) | method |  |
| [`on_unmount`](#gophertui-on_unmount) | method |  |
| [`on_tabs_tab_activated`](#gophertui-on_tabs_tab_activated) | method |  |
| [`action_goto_digit`](#gophertui-action_goto_digit) | method |  |
| [`navigate`](#gophertui-navigate) | method |  |
| [`open_bookmark`](#gophertui-open_bookmark) | method |  |
| [`on_list_view_selected`](#gophertui-on_list_view_selected) | method |  |
| [`on_input_submitted`](#gophertui-on_input_submitted) | method |  |
| [`action_focus_url`](#gophertui-action_focus_url) | method |  |
| [`action_back`](#gophertui-action_back) | method |  |
| [`action_forward`](#gophertui-action_forward) | method |  |
| [`action_reload`](#gophertui-action_reload) | method |  |
| [`action_new_tab`](#gophertui-action_new_tab) | method |  |
| [`action_close_tab`](#gophertui-action_close_tab) | method |  |
| [`action_bookmark`](#gophertui-action_bookmark) | method |  |
| [`action_bookmarks`](#gophertui-action_bookmarks) | method |  |
| [`action_download`](#gophertui-action_download) | method |  |
| [`action_search`](#gophertui-action_search) | method |  |
| [`action_copy_url`](#gophertui-action_copy_url) | method |  |
| [`action_toggle_theme`](#gophertui-action_toggle_theme) | method |  |
| [`palette_actions`](#gophertui-palette_actions) | method |  |

<a id="gophertui-__init__"></a>

#### `GopherTUI.__init__`

`constructor` | [tui.py:279](../../tui.py#L279)

```python
def __init__(self, start_url: str = DEFAULT_URL, socks: tuple[str, int] | None = None)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `start_url` | `str` | `DEFAULT_URL` |  |
| `socks` | `tuple[str, int] \| None` | `None` |  |

*Calls:* [`load_bookmarks`](#load_bookmarks)

*Called by:* [`main`](#main)

<a id="gophertui-compose"></a>

#### `GopherTUI.compose`

`method` `generator` | [tui.py:302](../../tui.py#L302)

```python
def compose(self) -> ComposeResult
```

**Returns:** `ComposeResult`

<a id="gophertui-on_mount"></a>

#### `GopherTUI.on_mount`

`method` `async` | [tui.py:320](../../tui.py#L320)

```python
async def on_mount(self) -> None
```

<a id="gophertui-on_unmount"></a>

#### `GopherTUI.on_unmount`

`method` | [tui.py:325](../../tui.py#L325)

```python
def on_unmount(self) -> None
```

<a id="gophertui-on_tabs_tab_activated"></a>

#### `GopherTUI.on_tabs_tab_activated`

`method` | [tui.py:368](../../tui.py#L368)

```python
def on_tabs_tab_activated(self, event: Tabs.TabActivated) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `event` | `Tabs.TabActivated` |  |  |

<a id="gophertui-action_goto_digit"></a>

#### `GopherTUI.action_goto_digit`

`method` | [tui.py:557](../../tui.py#L557)

```python
def action_goto_digit(self, digit: str) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `digit` | `str` |  |  |

<a id="gophertui-navigate"></a>

#### `GopherTUI.navigate`

`method` | [tui.py:585](../../tui.py#L585)

```python
def navigate(self, selector: str, host: str | None = None, port: int | None = None) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `selector` | `str` |  |  |
| `host` | `str \| None` | `None` |  |
| `port` | `int \| None` | `None` |  |

*Called by:* [`GopherTUI.on_input_submitted`](#gophertui-on_input_submitted), [`GopherTUI.open_bookmark`](#gophertui-open_bookmark)

<a id="gophertui-open_bookmark"></a>

#### `GopherTUI.open_bookmark`

`method` | [tui.py:600](../../tui.py#L600)

```python
def open_bookmark(self, url: str) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `str` |  |  |

*Calls:* [`GopherTUI.navigate`](#gophertui-navigate), [`parse_url`](#parse_url)

<a id="gophertui-on_list_view_selected"></a>

#### `GopherTUI.on_list_view_selected`

`method` | [tui.py:604](../../tui.py#L604)

```python
def on_list_view_selected(self, event: ListView.Selected) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `event` | `ListView.Selected` |  |  |

<a id="gophertui-on_input_submitted"></a>

#### `GopherTUI.on_input_submitted`

`method` | [tui.py:623](../../tui.py#L623)

```python
def on_input_submitted(self, event: Input.Submitted) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `event` | `Input.Submitted` |  |  |

*Calls:* [`GopherTUI.action_back`](#gophertui-action_back), [`GopherTUI.action_forward`](#gophertui-action_forward), [`GopherTUI.action_reload`](#gophertui-action_reload), [`GopherTUI.navigate`](#gophertui-navigate), [`parse_url`](#parse_url)

<a id="gophertui-action_focus_url"></a>

#### `GopherTUI.action_focus_url`

`method` | [tui.py:643](../../tui.py#L643)

```python
def action_focus_url(self) -> None
```

<a id="gophertui-action_back"></a>

#### `GopherTUI.action_back`

`method` | [tui.py:648](../../tui.py#L648)

```python
def action_back(self) -> None
```

*Called by:* [`GopherTUI.on_input_submitted`](#gophertui-on_input_submitted)

<a id="gophertui-action_forward"></a>

#### `GopherTUI.action_forward`

`method` | [tui.py:658](../../tui.py#L658)

```python
def action_forward(self) -> None
```

*Called by:* [`GopherTUI.on_input_submitted`](#gophertui-on_input_submitted)

<a id="gophertui-action_reload"></a>

#### `GopherTUI.action_reload`

`method` | [tui.py:668](../../tui.py#L668)

```python
def action_reload(self) -> None
```

*Called by:* [`GopherTUI.on_input_submitted`](#gophertui-on_input_submitted)

<a id="gophertui-action_new_tab"></a>

#### `GopherTUI.action_new_tab`

`method` | [tui.py:675](../../tui.py#L675)

```python
def action_new_tab(self) -> None
```

<a id="gophertui-action_close_tab"></a>

#### `GopherTUI.action_close_tab`

`method` | [tui.py:678](../../tui.py#L678)

```python
def action_close_tab(self) -> None
```

<a id="gophertui-action_bookmark"></a>

#### `GopherTUI.action_bookmark`

`method` | [tui.py:690](../../tui.py#L690)

```python
def action_bookmark(self) -> None
```

*Calls:* [`save_bookmarks`](#save_bookmarks)

<a id="gophertui-action_bookmarks"></a>

#### `GopherTUI.action_bookmarks`

`method` | [tui.py:703](../../tui.py#L703)

```python
def action_bookmarks(self) -> None
```

*Calls:* [`BookmarksScreen.__init__`](#bookmarksscreen-__init__)

<a id="gophertui-action_download"></a>

#### `GopherTUI.action_download`

`method` | [tui.py:720](../../tui.py#L720)

```python
def action_download(self) -> None
```

<a id="gophertui-action_search"></a>

#### `GopherTUI.action_search`

`method` | [tui.py:732](../../tui.py#L732)

```python
def action_search(self) -> None
```

<a id="gophertui-action_copy_url"></a>

#### `GopherTUI.action_copy_url`

`method` | [tui.py:758](../../tui.py#L758)

```python
def action_copy_url(self) -> None
```

<a id="gophertui-action_toggle_theme"></a>

#### `GopherTUI.action_toggle_theme`

`method` | [tui.py:765](../../tui.py#L765)

```python
def action_toggle_theme(self) -> None
```

<a id="gophertui-palette_actions"></a>

#### `GopherTUI.palette_actions`

`method` | [tui.py:772](../../tui.py#L772)

```python
def palette_actions(self) -> list
```

**Returns:** `list`

---

## Functions

<a id="parse_url"></a>

### `parse_url`

`function` | [tui.py:38](../../tui.py#L38)

```python
def parse_url(url: str, default_host: str = '127.0.0.1', default_port: int = 7070) -> tuple[str, int, str]
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `str` |  |  |
| `default_host` | `str` | `'127.0.0.1'` |  |
| `default_port` | `int` | `7070` |  |

**Returns:** `tuple[str, int, str]`

*Called by:* [`GopherTUI.on_input_submitted`](#gophertui-on_input_submitted), [`GopherTUI.open_bookmark`](#gophertui-open_bookmark)

---

<a id="bookmarks_path"></a>

### `bookmarks_path`

`function` | [tui.py:49](../../tui.py#L49)

```python
def bookmarks_path() -> str
```

**Returns:** `str`

*Called by:* [`load_bookmarks`](#load_bookmarks), [`save_bookmarks`](#save_bookmarks)

---

<a id="load_bookmarks"></a>

### `load_bookmarks`

`function` | [tui.py:53](../../tui.py#L53)

```python
def load_bookmarks() -> list
```

**Returns:** `list`

*Calls:* [`bookmarks_path`](#bookmarks_path)

*Called by:* [`GopherTUI.__init__`](#gophertui-__init__)

---

<a id="save_bookmarks"></a>

### `save_bookmarks`

`function` | [tui.py:62](../../tui.py#L62)

```python
def save_bookmarks(items: list) -> None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `items` | `list` |  |  |

*Calls:* [`bookmarks_path`](#bookmarks_path)

*Called by:* [`GopherTUI.action_bookmark`](#gophertui-action_bookmark)

---

<a id="main"></a>

### `main`

`function` | [tui.py:789](../../tui.py#L789)

```python
def main() -> None
```

*Calls:* [`GopherTUI.__init__`](#gophertui-__init__)

---

## Constants

<a id="default_url"></a>

### `DEFAULT_URL`

`constant` | [tui.py:35](../../tui.py#L35)

```python
DEFAULT_URL = 'gopher://127.0.0.1:7070/'
```

---
