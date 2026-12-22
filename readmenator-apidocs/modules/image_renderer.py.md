# `image_renderer`

> Source: [image_renderer.py:1](../../image_renderer.py#L1) | language `py` | coverage 85.7% | [API index](../index.md)

image_renderer.py - improved replacement for image_to_ansi / image_to_bash Combines the best of LazyOwn/banner.py with gopher2 optimizations: - half-block "▀" with fg=top, bg=bottom (vertical double resolution) - LANCZOS resize + terminal aspect correction (~0.5) - fast path without getpixel() (getdata / tobytes, ~10-20x faster) - RGBA -> composite over background (black) for PNG/GIF with transparency - animated GIF: returns a list of ANSI frames + durations - in-memory LRU cache + optional disk cache (avoids re-render) - adaptive width: width=0/auto -> detects COLUMNS, clamp 20..160 - path sanitizing same as server.py (only /public/, no ..)

## Contents

- **Functions:** [`terminal_width`](#terminal_width), [`resolve_public_path`](#resolve_public_path), [`render_image`](#render_image), [`split_animation`](#split_animation), [`split_inline_animation`](#split_inline_animation), [`parse_img_tag`](#parse_img_tag)
- **Constants:** [`FRAME_SEP`](#frame_sep), [`DUR_PREFIX`](#dur_prefix), [`ANIM_BEGIN`](#anim_begin), [`ANIM_END`](#anim_end)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_image_renderer_py__render_image(["render_image"])
    n_image_renderer_py__resolve_public_path(["resolve_public_path"])
    n_image_renderer_py__terminal_width(["terminal_width"])
    n_image_renderer_py__render_image --> n_image_renderer_py__resolve_public_path
    n_image_renderer_py__render_image --> n_image_renderer_py__terminal_width
```

## Functions

<a id="terminal_width"></a>

### `terminal_width`

`function` | [image_renderer.py:32](../../image_renderer.py#L32)

```python
def terminal_width(default: int = 80) -> int
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `default` | `int` | `80` |  |

**Returns:** `int`

*Called by:* [`render_image`](#render_image)

---

<a id="resolve_public_path"></a>

### `resolve_public_path`

`function` | [image_renderer.py:37](../../image_renderer.py#L37)

```python
def resolve_public_path(image_path: str, base_dir: str = 'public') -> str
```

Validate and resolve the path.

Raises ValueError with a display-ready message.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `image_path` | `str` |  |  |
| `base_dir` | `str` | `'public'` |  |

**Returns:** `str`

**Raises**

- `ValueError`: (raised in the body, not documented)

*Called by:* [`render_image`](#render_image)

---

<a id="render_image"></a>

### `render_image`

`function` | [image_renderer.py:132](../../image_renderer.py#L132)

```python
def render_image(image_path: str, width: int = 0, max_frames: int = _MAX_FRAMES, base_dir: str = 'public') -> str
```

Main API. width=0 -> auto (terminal width).

Animated GIF -> multi-frame payload (DUR + FRAME_SEP). Static -> direct ANSI. Never raises: returns '[Error: ...]'.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `image_path` | `str` |  |  |
| `width` | `int` | `0` |  |
| `max_frames` | `int` | `_MAX_FRAMES` |  |
| `base_dir` | `str` | `'public'` |  |

**Returns:** `str`

*Calls:* [`resolve_public_path`](#resolve_public_path), [`terminal_width`](#terminal_width)

---

<a id="split_animation"></a>

### `split_animation`

`function` | [image_renderer.py:154](../../image_renderer.py#L154)

```python
def split_animation(payload: str) -> Tuple[List[str], int]
```

Inverse: split a multi-frame payload -> (frames, duration_ms).

Supports the inline ANIM: region and the legacy DUR: prefix.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `payload` | `str` |  |  |

**Returns:** `Tuple[List[str], int]`

---

<a id="split_inline_animation"></a>

### `split_inline_animation`

`function` | [image_renderer.py:184](../../image_renderer.py#L184)

```python
def split_inline_animation(payload: str)
```

Locate an inline animation region -> (prefix, frames, suffix, dur_ms).

Returns None when the payload has no \x1eANIM: region.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `payload` | `str` |  |  |

---

<a id="parse_img_tag"></a>

### `parse_img_tag`

`function` | [image_renderer.py:201](../../image_renderer.py#L201)

```python
def parse_img_tag(tag_body: str, default_width: int = 0) -> Tuple[str, int]
```

Accepts: '/public/a.png' | '/public/a.png width=80' | 'width=80 /public/a.png'.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `tag_body` | `str` |  |  |
| `default_width` | `int` | `0` |  |

**Returns:** `Tuple[str, int]`

---

## Constants

<a id="frame_sep"></a>

### `FRAME_SEP`

`constant` | [image_renderer.py:20](../../image_renderer.py#L20)

```python
FRAME_SEP = '\x1eFRAME\x1e'
```

---

<a id="dur_prefix"></a>

### `DUR_PREFIX`

`constant` | [image_renderer.py:22](../../image_renderer.py#L22)

```python
DUR_PREFIX = '\x1eDUR:'
```

---

<a id="anim_begin"></a>

### `ANIM_BEGIN`

`constant` | [image_renderer.py:24](../../image_renderer.py#L24)

```python
ANIM_BEGIN = '\x1eANIM:'
```

---

<a id="anim_end"></a>

### `ANIM_END`

`constant` | [image_renderer.py:25](../../image_renderer.py#L25)

```python
ANIM_END = '\x1eENDANIM\x1e'
```

---
