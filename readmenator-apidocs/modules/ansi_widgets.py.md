# `ansi_widgets`

> Source: [ansi_widgets.py:1](../../ansi_widgets.py#L1) | language `py` | coverage 20.0% | [API index](../index.md)

ansi_widgets.py

## Contents

- **Functions:** [`bar_chart`](#bar_chart), [`bordered_panel`](#bordered_panel), [`progress_bar`](#progress_bar), [`ansi_time_theme`](#ansi_time_theme)

## Functions

<a id="bar_chart"></a>

### `bar_chart`

`function` | [ansi_widgets.py:20](../../ansi_widgets.py#L20)

```python
def bar_chart(data: Dict[str, Union[int, float]], width: int = 50, max_bar_width: int = 40, color_map: Dict[str, str] = None) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `data` | `Dict[str, Union[int, float]]` |  |  |
| `width` | `int` | `50` |  |
| `max_bar_width` | `int` | `40` |  |
| `color_map` | `Dict[str, str]` | `None` |  |

**Returns:** `str`

---

<a id="bordered_panel"></a>

### `bordered_panel`

`function` | [ansi_widgets.py:75](../../ansi_widgets.py#L75)

```python
def bordered_panel(title: str, content: str, style: str = 'single') -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `title` | `str` |  |  |
| `content` | `str` |  |  |
| `style` | `str` | `'single'` |  |

**Returns:** `str`

---

<a id="progress_bar"></a>

### `progress_bar`

`function` | [ansi_widgets.py:101](../../ansi_widgets.py#L101)

```python
def progress_bar(value: float, max_val: float = 100.0, width: int = 30) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `value` | `float` |  |  |
| `max_val` | `float` | `100.0` |  |
| `width` | `int` | `30` |  |

**Returns:** `str`

---

<a id="ansi_time_theme"></a>

### `ansi_time_theme`

`function` | [ansi_widgets.py:111](../../ansi_widgets.py#L111)

```python
def ansi_time_theme() -> str
```

**Returns:** `str`

---
