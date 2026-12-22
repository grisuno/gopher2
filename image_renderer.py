#!/usr/bin/env python3
# image_renderer.py - improved replacement for image_to_ansi / image_to_bash
# Combines the best of LazyOwn/banner.py with gopher2 optimizations:
#  - half-block "▀" with fg=top, bg=bottom (vertical double resolution)
#  - LANCZOS resize + terminal aspect correction (~0.5)
#  - fast path without getpixel() (getdata / tobytes, ~10-20x faster)
#  - RGBA -> composite over background (black) for PNG/GIF with transparency
#  - animated GIF: returns a list of ANSI frames + durations
#  - in-memory LRU cache + optional disk cache (avoids re-render)
#  - adaptive width: width=0/auto -> detects COLUMNS, clamp 20..160
#  - path sanitizing same as server.py (only /public/, no ..)
import os
import re
import shutil
import functools
from typing import List, Tuple

# Delimitador para animaciones multi-frame en una sola respuesta.
# Cliente lo splitea y reproduce. \x1e = Record Separator, poco probable en texto.
FRAME_SEP = "\x1eFRAME\x1e"
# Legacy duration marker (whole response is the animation): \x1eDUR:120\x1e
DUR_PREFIX = "\x1eDUR:"
# Inline animation region: \x1eANIM:120\x1e<frame0>\x1eFRAME\x1e<frame1>...\x1eENDANIM\x1e
ANIM_BEGIN = "\x1eANIM:"
ANIM_END = "\x1eENDANIM\x1e"

_MAX_W, _MIN_W = 160, 20
_MAX_FRAMES = 24
_MAX_PIXELS = 4_000_000  # anti-DoS: reject huge images before opening


def terminal_width(default: int = 80) -> int:
    w = shutil.get_terminal_size(fallback=(default, 24)).columns
    return max(_MIN_W, min(_MAX_W, w))


def resolve_public_path(image_path: str, base_dir: str = "public") -> str:
    """Validate and resolve the path. Raises ValueError with a display-ready message."""
    if not image_path.startswith("/public/"):
        raise ValueError("[Error: path must start with /public/]")
    rel = image_path[8:]
    if not rel or ".." in rel or rel.startswith("/") or "//" in rel:
        raise ValueError("[Error: path not allowed]")
    if not rel.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")):
        raise ValueError("[Error: unsupported format]")
    base = os.path.abspath(base_dir)
    full = os.path.abspath(os.path.join(base, rel))
    if not full.startswith(base + os.sep) and full != base:
        raise ValueError("[Error: path outside public/]")
    if not os.path.isfile(full):
        raise ValueError(f"[Error: file not found: {image_path}]")
    return full


def _composite(img):
    """Paste RGBA over black, return RGB. Also expands P/L."""
    if img.mode == "RGBA":
        from PIL import Image
        bg = Image.new("RGB", img.size, (0, 0, 0))
        bg.paste(img, mask=img.split()[3])
        return bg
    return img.convert("RGB")


def _frame_to_halfblock(img_rgb, width: int) -> str:
    """Convert a loaded PIL RGB image to an ANSI half-block string.
    Fast path: LANCZOS resize -> bytes -> batched formatting."""
    from PIL import Image
    orig_w, orig_h = img_rgb.size
    if orig_w == 0 or orig_h == 0:
        return "[Error: empty image]"
    width = max(_MIN_W, min(_MAX_W, width))
    new_h = max(2, int(orig_h / orig_w * width * 0.5))
    if (orig_w, orig_h) != (width, new_h):
        img_rgb = img_rgb.resize((width, new_h), Image.LANCZOS)
    if new_h % 2 == 1:
        img_rgb = img_rgb.crop((0, 0, width, new_h - 1))
        new_h -= 1
        if new_h == 0:
            return "[Error: invalid height]"
    raw = img_rgb.tobytes()  # RGBRGB... row-major
    w = width
    out_lines = []
    # Build in rows of 2 vertical pixels
    for y in range(0, new_h, 2):
        top_off, bot_off = y * w * 3, (y + 1) * w * 3
        parts = []
        for x in range(w):
            i1, i2 = top_off + x * 3, bot_off + x * 3
            parts.append(
                f"\033[38;2;{raw[i1]};{raw[i1+1]};{raw[i1+2]};"
                f"48;2;{raw[i2]};{raw[i2+1]};{raw[i2+2]}m▀\033[0m"
            )
        out_lines.append("".join(parts))
    return "\n".join(out_lines)


@functools.lru_cache(maxsize=64)
def _render_cached(full_path: str, mtime: float, width: int, max_frames: int) -> str:
    """Cacheable core. mtime invalidates the cache when the file changes."""
    from PIL import Image
    # Chequeo anti-DoS barato antes de decodificar todo
    with Image.open(full_path) as probe:
        if probe.width * probe.height > _MAX_PIXELS:
            return "[Error: image too large]"
        is_anim = getattr(probe, "is_animated", False) and getattr(probe, "n_frames", 1) > 1

    with Image.open(full_path) as img:
        if is_anim:
            frames: List[str] = []
            durations: List[int] = []
            n = min(img.n_frames, max_frames)
            for i in range(n):
                img.seek(i)
                frame = _composite(img.copy())
                frames.append(_frame_to_halfblock(frame, width))
                durations.append(int(img.info.get("duration", 120) or 120))
            if not frames:
                return "[Error: GIF sin frames]"
            avg = sum(durations) // len(durations)
            if len(frames) == 1:
                return frames[0]
            return (f"{ANIM_BEGIN}{avg}\x1e" + FRAME_SEP.join(frames)
                    + ANIM_END)
        else:
            # 1-frame GIF / PNG / JPG land here
            if getattr(img, "is_animated", False):
                img.seek(0)
            return _frame_to_halfblock(_composite(img.copy()), width)


def render_image(image_path: str, width: int = 0, max_frames: int = _MAX_FRAMES,
                 base_dir: str = "public") -> str:
    """Main API. width=0 -> auto (terminal width).
    Animated GIF -> multi-frame payload (DUR + FRAME_SEP). Static -> direct ANSI.
    Never raises: returns '[Error: ...]'."""
    try:
        from PIL import Image  # noqa: F401 - early dependency check
    except ImportError:
        return "[Error: Pillow not installed. pip install pillow]"
    if not width or width <= 0:
        width = terminal_width()
    width = max(_MIN_W, min(_MAX_W, width))
    try:
        full = resolve_public_path(image_path.strip(), base_dir)
        mtime = os.path.getmtime(full)
        return _render_cached(full, mtime, width, max_frames)
    except ValueError as e:
        return str(e)
    except Exception as e:
        return f"[Error rendering image: {e}]"


def split_animation(payload: str) -> Tuple[List[str], int]:
    """Inverse: split a multi-frame payload -> (frames, duration_ms).
    Supports the inline \x1eANIM:\x1e region and the legacy \x1eDUR: prefix."""
    dur = 120
    if ANIM_BEGIN in payload:
        before, _, rest = payload.partition(ANIM_BEGIN)
        head, _, rest = rest.partition("\x1e")
        region, _, after = rest.partition(ANIM_END)
        try:
            dur = max(40, min(2000, int(head)))
        except ValueError:
            pass
        frames = region.split(FRAME_SEP)
        if before.strip():
            frames[0] = before + frames[0]
        if after.strip():
            frames[-1] = frames[-1] + after
        return frames, dur
    if payload.startswith(DUR_PREFIX):
        head, _, rest = payload.partition("\x1e")
        try:
            dur = max(40, min(2000, int(head[len(DUR_PREFIX):])))
        except ValueError:
            pass
        payload = rest
    if FRAME_SEP in payload:
        return payload.split(FRAME_SEP), dur
    return [payload], dur


def split_inline_animation(payload: str):
    """Locate an inline animation region -> (prefix, frames, suffix, dur_ms).
    Returns None when the payload has no \\x1eANIM: region."""
    if ANIM_BEGIN not in payload:
        return None
    i = payload.index(ANIM_BEGIN)
    prefix = payload[:i]
    head, _, rest = payload[i + len(ANIM_BEGIN):].partition("\x1e")
    try:
        dur = max(40, min(2000, int(head)))
    except ValueError:
        dur = 120
    region, _, suffix = rest.partition(ANIM_END)
    frames = region.split(FRAME_SEP)
    return prefix, frames, suffix, dur


def parse_img_tag(tag_body: str, default_width: int = 0) -> Tuple[str, int]:
    """Accepts: '/public/a.png' | '/public/a.png width=80' | 'width=80 /public/a.png'."""
    m = re.search(r"width\s*=\s*(\d{1,3})", tag_body)
    w = int(m.group(1)) if m else default_width
    path = re.sub(r"width\s*=\s*\d{1,3}", "", tag_body).strip().strip("\"'")
    return path, w
