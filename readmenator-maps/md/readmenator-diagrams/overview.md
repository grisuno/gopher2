```mermaid
graph LR
    root_tui["root: tui"]
    root_server["root: server"]
    root_tui -- "calls into" --> root_server
    root_server -- "calls into" --> root_tui
```

## Details

Static architecture map of 9 files (py, sh) in 2 components: root: tui, root: server. Structure is extracted statically without LLM calls; component prose may be enriched locally.

### root: tui (1)

root: tui groups 5 files (py) around gopher2_home, identity_path, trust_path, fingerprint, Identity. Author: Gris Iscomeback Email: grisiscomeback[at]gmail[dot]com License: GPL v3...

**Related Classes/Methods**:

- <a href="../identity.py#L13-L16">identity.py::gopher2_home</a>
- <a href="../identity.py#L17-L20">identity.py::identity_path</a>
- <a href="../identity.py#L21-L24">identity.py::trust_path</a>
- <a href="../identity.py#L25-L31">identity.py::fingerprint</a>
- <a href="../identity.py">identity.py::Identity</a>
- <a href="../identity.py#L33-L36">identity.py::__init__</a>
- <a href="../identity.py#L37-L55">identity.py::load_or_create</a>
- <a href="../identity.py#L56-L61">identity.py::public_hex</a>

### root: server (2)

root: server groups 3 files (py) around terminal_width, resolve_public_path, _composite, _frame_to_halfblock, _render_cached. improved replacement for image_to_ansi / image_to_bash Combines the best of...

**Related Classes/Methods**:

- <a href="../image_renderer.py#L32-L36">image_renderer.py::terminal_width</a>
- <a href="../image_renderer.py#L37-L54">image_renderer.py::resolve_public_path</a>
- <a href="../image_renderer.py#L55-L64">image_renderer.py::_composite</a>
- <a href="../image_renderer.py#L65-L98">image_renderer.py::_frame_to_halfblock</a>
- <a href="../image_renderer.py#L99-L131">image_renderer.py::_render_cached</a>
- <a href="../image_renderer.py#L132-L153">image_renderer.py::render_image</a>
- <a href="../image_renderer.py#L154-L183">image_renderer.py::split_animation</a>
- <a href="../image_renderer.py#L184-L200">image_renderer.py::split_inline_animation</a>
