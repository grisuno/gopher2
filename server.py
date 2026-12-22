# server.py
import socket
import threading
import json
import os
import time
import logging
import io
import sys
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import signal

# === Load ANSI widget module ===
try:
    import ansi_widgets
    _ANSI_WIDGETS_AVAILABLE = True
except ImportError:
    _ANSI_WIDGETS_AVAILABLE = False

try:
    import identity as _identity
    _IDENTITY_AVAILABLE = True
except ImportError:
    _IDENTITY_AVAILABLE = False

class SecureSession:
    INFO = b"gopher2_key_derivation"  # RFC 5869
    AES_KEY_LEN = 32

    def __init__(self, private_key=None):
        if private_key is None:
            self._private_key = x25519.X25519PrivateKey.generate()
        else:
            self._private_key = private_key
        self._aesgcm = None

    def get_public_key_bytes(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )

    def derive_shared_key(self, peer_public_key_bytes: bytes):
        if len(peer_public_key_bytes) != 32:
            raise ValueError("Public key must be 32 bytes (X25519)")
        try:
            peer_public = x25519.X25519PublicKey.from_public_bytes(peer_public_key_bytes)
            shared_secret = self._private_key.exchange(peer_public)
        except Exception as e:
            raise ValueError(f"Fallo en ECDH: {e}")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=self.AES_KEY_LEN,
            salt=None,
            info=self.INFO,
        )
        aes_key = hkdf.derive(shared_secret)
        self._aesgcm = AESGCM(aes_key)

    def encrypt(self, plaintext: str) -> bytes:
        if self._aesgcm is None:
            raise RuntimeError("Clave compartida no derivada")
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        nonce = os.urandom(12)
        return nonce + self._aesgcm.encrypt(nonce, plaintext, None)

    def decrypt(self, data: bytes) -> str:
        if self._aesgcm is None:
            raise RuntimeError("Clave compartida no derivada")
        if len(data) < 28:
            raise ValueError("Datos cifrados demasiado cortos")
        nonce, ciphertext = data[:12], data[12:]
        try:
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext.decode("utf-8", errors="replace")
        except Exception as e:
            raise ValueError(f"Authentication or decryption failed: {e}")

def _server_key_path() -> str:
    env = os.environ.get("GOPHER2_SERVER_KEY")
    if env:
        return env
    local = "server_x25519_key.bin"
    if os.path.exists(local):
        return local
    home = (_identity.gopher2_home() if _IDENTITY_AVAILABLE
            else os.path.join(os.path.expanduser("~"), ".gopher2"))
    os.makedirs(home, exist_ok=True)
    return os.path.join(home, "server_x25519_key.bin")


def load_server_key():
    key_path = _server_key_path()
    if os.path.exists(key_path):
        with open(key_path, "rb") as f:
            return x25519.X25519PrivateKey.from_private_bytes(f.read())
    private_key = x25519.X25519PrivateKey.generate()
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        ))
    return private_key

# === CONFIGURATION ===
HOST = "0.0.0.0"
PORT = 7070
SELECTORS_FILE = "selectors.json"
AUTHORIZED_KEYS_FILE = "server_authorized_keys"
MAX_SELECTOR_LEN = 512  # subido de 255: deja sitio a ?query de formularios
MAX_CONTENT_LEN = 1024 * 1024  # 1 MB
MAX_PYTHON_OUTPUT = 50 * 1024  # 50 KB
PYTHON_TIMEOUT = 30.0  # segundos
MAX_ENCRYPTED_LEN = 64 * 1024  # selector + signed envelope
AUTH_MAX_SKEW = 120  # signature validity in seconds
QUIET = os.environ.get("GOPHER2_QUIET") == "1"

_SERVER_SESSION = SecureSession(load_server_key())


def recv_exact(conn, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


_REPLAY_CACHE: dict = {}
_REPLAY_LOCK = threading.Lock()


def _replay_seen(sig_hex: str, ts: int) -> bool:
    """True if the signature was already used. Prunes old entries (anti-replay)."""
    now = time.time()
    with _REPLAY_LOCK:
        for k in [k for k, v in _REPLAY_CACHE.items() if now - v > AUTH_MAX_SKEW * 2]:
            del _REPLAY_CACHE[k]
        if sig_hex in _REPLAY_CACHE:
            return True
        _REPLAY_CACHE[sig_hex] = ts
        return False


def load_authorized_keys() -> set:
    try:
        with open(AUTHORIZED_KEYS_FILE, encoding="utf-8") as f:
            return {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}
    except FileNotFoundError:
        return set()


def split_request(selector: str) -> tuple[str, dict]:
    """Separa 'selector\\x1fW=NN\\x1fPK=..\\x1fTS=..\\x1fSIG=..' en (selector, campos)."""
    fields: dict = {}
    parts = selector.split("\x1f")
    base_parts = [parts[0]]
    for part in parts[1:]:
        key, sep, value = part.partition("=")
        if sep and key in ("W", "PK", "TS", "N", "SIG"):
            fields[key] = value
        elif part:
            base_parts.append(part)
    return "\x1f".join(base_parts), fields


def verify_auth(base_selector: str, fields: dict) -> dict:
    """Ed25519 signature over 'selector|ts[|nonce]'. Key proof, no username."""
    auth = {"fingerprint": None, "authenticated": False, "authorized": True,
            "reason": ""}
    authorized_keys = load_authorized_keys()

    def deny(reason: str) -> dict:
        auth["reason"] = reason
        if authorized_keys:
            auth["authorized"] = False
        return auth

    pk, ts, sig = fields.get("PK"), fields.get("TS"), fields.get("SIG")
    nonce = fields.get("N")
    if not (pk and ts and sig):
        if authorized_keys:
            auth["authorized"] = False
            auth["reason"] = "signed identity required"
        return auth
    if not _IDENTITY_AVAILABLE:
        return deny("identity module unavailable")
    try:
        ts_i = int(ts)
    except ValueError:
        return deny("invalid timestamp")
    if abs(time.time() - ts_i) > AUTH_MAX_SKEW:
        return deny("expired signature")
    try:
        auth["fingerprint"] = _identity.fingerprint(pk)
    except ValueError:
        return deny("invalid key")
    signed = f"{base_selector}|{ts}" + (f"|{nonce}" if nonce else "")
    if not _identity.Identity.verify(pk, signed.encode(), sig):
        return deny("invalid signature")
    if _replay_seen(sig, ts_i):
        return deny("replayed signature")
    auth["authenticated"] = True
    if authorized_keys and pk not in authorized_keys:
        auth["authorized"] = False
        auth["reason"] = "key not authorized"
    return auth

def markdown_to_ansi(md_text: str) -> str:
    """Markdown -> ANSI. Sabor web (titulares, links numerados, code, hr)
    sin JS ni trackers. Links [txt](/sel) se vuelven '[n] txt' + tabla al final."""
    if not isinstance(md_text, str):
        return ""
    import re
    def escape_ansi(text: str) -> str:
        return re.sub(r'\033\[[0-9;]*[a-zA-Z]', '', text)
    text = escape_ansi(md_text)
    links: list[tuple[str, str]] = []
    def _link_repl(m):
        txt, url = m.group(1), m.group(2).strip()
        # Solo selectores internos o gopher:// mismo mundo. Nada de http tracking.
        if url.startswith(("http://", "https://", "//")) and not url.startswith("gopher://"):
            # Web externa: mostrar como texto, no seguir (anti-phishing/trackers)
            return f"\033[4m{txt}\033[0m \033[90m[external blocked: {url[:60]}]\033[0m"
        links.append((txt, url))
        return f"\033[1;36m{txt}\033[0m\033[90m[{len(links)}]\033[0m"
    text = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', _link_repl, text)
    lines = text.split('\n')
    processed_lines = []
    in_blockquote = False
    in_code = False
    for line in lines:
        stripped = line.lstrip()
        indent = line[:len(line) - len(stripped)]
        if stripped.startswith('```'):
            in_code = not in_code
            processed_lines.append(f"\033[90m{'─' * 40}\033[0m")
            continue
        if in_code:
            processed_lines.append(f"\033[97;40m{line}\033[0m")
            continue
        if re.match(r'^\s*(-{3,}|\*{3,}|_{3,})\s*$', line):
            processed_lines.append("\033[90m" + "─" * 50 + "\033[0m")
            continue
        if stripped.startswith('>'):
            in_blockquote = True
            content = stripped[1:].lstrip()
            processed_lines.append(f"{indent}\033[90m│ {content}\033[0m")
            continue
        else:
            if stripped == '' and in_blockquote:
                processed_lines.append(f"{indent}\033[90m│\033[0m")
            else:
                in_blockquote = False
        list_match = re.match(r'^(\s*)([-*+])\s+(.+)$', line)
        if list_match:
            prefix, marker, content = list_match.groups()
            processed_lines.append(f"{prefix}\033[33m-\033[0m {content}")
            continue
        title_match = re.match(r'^(#{1,6})\s+(.+)$', stripped)
        if title_match and indent == '':
            hashes, content = title_match.groups()
            level = len(hashes)
            colors = {1: "\033[1;96m", 2: "\033[1;95m", 3: "\033[1;93m"}
            c = colors.get(level, "\033[1m")
            if level <= 2:
                processed_lines.append(f"\n{c}{content}\033[0m\n\033[90m{'─' * len(content)}\033[0m")
            else:
                processed_lines.append(f"{c}{content}\033[0m")
            continue
        processed_lines.append(line)
    text = '\n'.join(processed_lines)
    text = re.sub(r'`([^`]+)`', lambda m: f"\033[7m{m.group(1)}\033[0m", text)
    text = re.sub(r'(\*\*|__)(.*?)\1', lambda m: f"\033[1m{m.group(2)}\033[0m", text)
    text = re.sub(r'(?<!\w)([*_])(.*?)\1(?!\w)', lambda m: f"\033[3m{m.group(2)}\033[0m", text)
    # <a href="/sel">txt</a> estilo web -> mismo formato numerado
    def _a_repl(m):
        url, txt = m.group(1).strip(), m.group(2).strip()
        if url.startswith(("http://", "https://")):
            return f"\033[4m{txt}\033[0m \033[90m[external blocked]\033[0m"
        links.append((txt, url))
        return f"\033[1;36m{txt}\033[0m\033[90m[{len(links)}]\033[0m"
    text = re.sub(r'<a\s+href="([^"]+)">([^<]+)</a>', _a_repl, text)
    text = re.sub(r'\n{3,}', '\n\n', text)
    if links:
        text += "\n\n\033[90m- Links (type the number or 'go N'): -\033[0m\n"
        for i, (txt, url) in enumerate(links, 1):
            text += f"\033[90m[{i}]\033[0m \033[36m{txt}\033[0m -> \033[90m{url}\033[0m\n"
        # Machine block so the browser client can parse without guessing
        text += "\x1fLINKS:" + "|".join(u for _, u in links) + "\x1f"
    return text

def load_selectors():
    if not os.path.exists(SELECTORS_FILE):
        default = {
            "/": {
                "content": "Gopher 2.0\n<python>print(f'\\nServer time: {time.strftime(\"%Y-%m-%d %H:%M:%S\")}')</python>",
                "vars": {"user": "anonymous", "hostname": "gopher2.local"}
            },
            "/test": {
                "content": "Selector de prueba\n<python>for i in range(3): print(f'Item {{i}}')</python>",
                "vars": {}
            }
        }
        with open(SELECTORS_FILE, "w") as f:
            json.dump(default, f, indent=2)
        return default
    with open(SELECTORS_FILE) as f:
        return json.load(f)

# === SAFE PYTHON ENVIRONMENT WITH LIMITS ===
_SAFE_MODULES = {
    "time": __import__("time"),
    "math": __import__("math"),
    "datetime": __import__("datetime"),
    "json": __import__("json"),
}
if _ANSI_WIDGETS_AVAILABLE:
    _SAFE_MODULES["ansi_widgets"] = ansi_widgets

def safe_print(*args, **kwargs):
    print(*args, **kwargs)


def restricted_exec(code: str, context_vars: dict) -> str:
    import io, sys, threading
    safe_globals = {
        "__builtins__": {
            "print": safe_print,
            "round": round,
            "min": min,
            "max": max,
            "len": len,
            "str": str,
            "int": int,
            "float": float,
            "range": range,
            "enumerate": enumerate,
            "zip": zip,
            "list": list,
            "dict": dict,
            "tuple": tuple,
            "set": set,
            "bool": bool,
            "None": None,
            "True": True,
            "False": False,
            "__import__": __import__,
        }
    }
    safe_globals.update(_SAFE_MODULES)
    safe_globals.update(context_vars)

    old_stdout = sys.stdout
    captured_output = io.StringIO()
    sys.stdout = captured_output
    result = [None]

    def target():
        try:
            exec(code, safe_globals, {})
            result[0] = captured_output.getvalue()
        except Exception as e:
            result[0] = f"[Python Error: {e}]"

    thread = threading.Thread(target=target)
    thread.daemon = True
    thread.start()
    thread.join(timeout=PYTHON_TIMEOUT)

    sys.stdout = old_stdout

    if thread.is_alive():
        # A thread cannot be killed in pure Python, but output is bounded
        return f"[Error: execution time exceeded ({PYTHON_TIMEOUT:.0f}s)]"

    output = result[0] or ""
    if len(output.encode('utf-8', errors='ignore')) > MAX_PYTHON_OUTPUT:
        return "[Error: Python output exceeds 50 KB]"

    return output

def image_to_ansi(image_path: str, width: int = 0) -> str:
    """Thin wrapper over image_renderer (fast + GIF + cache).
    width=0 -> auto from terminal. Keeps strict /public/ path sanitizing."""
    try:
        import image_renderer as _ir
        return _ir.render_image(image_path, width=width or 0)
    except ImportError:
        pass
    try:
        from PIL import Image  # noqa: F401
    except ImportError:
        return "[Error: Pillow not installed. Cannot render image.]"
    # Fallback: image_renderer.py missing but Pillow present -> clear error.
    return "[Error: image_renderer.py no encontrado]"

def parse_query(selector: str) -> tuple[str, dict]:
    """Parte '/base?nombre=Juan&edad=22' -> ('/base', {'nombre':'Juan',...}).
    Anti-injection sanitizing: keys [a-zA-Z0-9_], max 32 chars, values max 200."""
    import urllib.parse as _up
    import re as _re
    if "?" not in selector:
        return selector, {}
    base, _, qs = selector.partition("?")
    out: dict = {}
    try:
        for k, v in _up.parse_qsl(qs, keep_blank_values=True)[:20]:
            k = k.strip()[:32]
            if not _re.fullmatch(r"[A-Za-z0-9_]+", k):
                continue
            out[k] = v.strip()[:200]
    except Exception:
        pass
    return base, out


def sanitize_text(s: str, maxlen: int = 200) -> str:
    """Strip ANSI, newlines and control chars for guestbook/user vars."""
    import re as _re
    s = _re.sub(r"\033\[[0-9;]*[a-zA-Z]", "", s)
    s = s.replace("\n", " ").replace("\r", " ").replace("\x1f", "").replace("\x1e", "")
    return s.strip()[:maxlen]


GUESTBOOK_FILE = "guestbook.json"
GUESTBOOK_MAX = 50

def guestbook_load() -> list:
    try:
        with open(GUESTBOOK_FILE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []

def guestbook_add(nick: str, msg: str):
    nick, msg = sanitize_text(nick, 30) or "anon", sanitize_text(msg, 140)
    if not msg:
        return
    entries = guestbook_load()
    entries.append({"nick": nick, "msg": msg,
                    "ts": datetime.now().strftime("%Y-%m-%d %H:%M")})
    with open(GUESTBOOK_FILE, "w", encoding="utf-8") as f:
        json.dump(entries[-GUESTBOOK_MAX:], f, ensure_ascii=False, indent=1)


def render_form_block(action: str, inner: str) -> str:
    """Turn <form action> + <input ...> into ANSI text + a machine block
    \\x1fFORM:{json}\\x1f so the client knows what to ask for."""
    import re as _re
    import json as _json
    import html as _html
    action = action.strip() or "/"
    if not action.startswith(("/", "gopher://")):
        action = "/"
    fields = []
    for m in _re.finditer(
        r'<input\s+name="([^"]+)"(?:\s+prompt="([^"]*)")?(?:\s+default="([^"]*)")?\s*/?>',
        inner):
        name, prompt, default = m.group(1), m.group(2) or m.group(1), m.group(3) or ""
        name = sanitize_text(name, 32)
        import re as _re2
        if not _re2.fullmatch(r"[A-Za-z0-9_]+", name):
            continue
        fields.append({"name": name, "prompt": sanitize_text(prompt, 60) or name,
                       "default": sanitize_text(default, 60)})
    if not fields:  # <form> without named inputs
        return "\n\033[90m[empty form -> " + action + "]\033[0m"
    lines = [f"\n\033[1;33mForm -> {action}\033[0m"]
    for f in fields:
        hint = f" [{f['default']}]" if f["default"] else ""
        lines.append(f"  \033[90m-\033[0m \033[36m{f['name']}\033[0m: {f['prompt']}{hint}")
    lines.append(f"  \033[90mescribe:\033[0m \033[1msend {' '.join(f['name']+'=...' for f in fields)}\033[0m"
                 + (f"  o  \033[1msend {fields[0]['name']}=valor\033[0m" if len(fields) == 1 else ""))
    machine = "\x1fFORM:" + _json.dumps({"action": action, "fields": fields},
                                        ensure_ascii=False, separators=(",", ":")) + "\x1f"
    return "\n".join(lines) + machine


def render_selector(selector: str, selectors_db: dict, img_width: int = 0,
                    auth: dict | None = None) -> str:
    # Web-style query string (?a=1&b=2), no cookies or trackers
    base, query = parse_query(selector)
    selector = base
    if auth is not None and not auth.get("authorized", True):
        reason = auth.get("reason") or "identity not authorized"
        return (
            "\033[1;31mERROR 403\033[0m\n"
            "\033[90m╔════════════════════════════════════════╗\033[0m\n"
            "\033[90m║ Access denied                          ║\033[0m\n"
            f"\033[90m║ Reason: {reason[:31]:<31} ║\033[0m\n"
            "\033[90m║ Sign your request with a key           ║\033[0m\n"
            "\033[90m║ listed in server_authorized_keys       ║\033[0m\n"
            "\033[90m╚════════════════════════════════════════╝\033[0m"
        )
    if selector not in selectors_db:
        known = sorted(k for k in selectors_db if not k.startswith("/anim/frame"))
        sugg = "\n".join(f"\033[90m║ - {k:<36} ║\033[0m" for k in known[:14])
        return (
            "\033[1;31mERROR 404\033[0m\n"
            "\033[90m╔════════════════════════════════════════╗\033[0m\n"
            "\033[90m║ Selector not found                     ║\033[0m\n"
            f"\033[90m║ Requested: {selector[:28]:<28} ║\033[0m\n"
            "\033[90m║                                        ║\033[0m\n"
            "\033[90m║ Maybe one of these?                    ║\033[0m\n"
            f"{sugg}\n"
            "\033[90m╚════════════════════════════════════════╝\033[0m"
        )

    entry = selectors_db[selector]
    content = entry.get("content", "")
    vars_dict = dict(entry.get("vars", {}))
    # User query (?name=John) wins over default vars - no cookies
    for k, v in query.items():
        vars_dict[k] = sanitize_text(v)
    if auth:
        vars_dict["identity"] = auth.get("fingerprint") or "anonymous"
        vars_dict["identity_authorized"] = "yes" if auth.get("authorized") else "no"
        vars_dict["identity_reason"] = sanitize_text(auth.get("reason", ""))

    # Guestbook persistente: /guestbook?nick=X&msg=Y guarda y lista
    if selector == "/guestbook" and ("nick" in query or "msg" in query):
        if query.get("msg", "").strip():
            guestbook_add(query.get("nick", "anon"), query.get("msg", ""))
    if selector == "/guestbook":
        gb = guestbook_load()[-10:]
        if gb:
            vars_dict["guestbook_list"] = "\n".join(
                f"- {e['nick']}: {e['msg']}  \033[90m({e['ts']})\033[0m" for e in gb)
        else:
            vars_dict["guestbook_list"] = "\033[90m(empty yet - sign first!)\033[0m"

    if len(content) > MAX_CONTENT_LEN:
        return "[Error: content too long]"

    # === Step 1: <python> blocks ===
    parts_after_python = []
    i = 0
    while i < len(content):
        start = content.find("<python>", i)
        if start == -1:
            parts_after_python.append(content[i:])
            break
        end = content.find("</python>", start)
        if end == -1:
            parts_after_python.append(content[i:])
            break
        parts_after_python.append(content[i:start])
        python_code = content[start + 8:end]
        output = restricted_exec(python_code, vars_dict)
        parts_after_python.append(output)
        i = end + 9
    content = "".join(parts_after_python)

    # === Step 2: interpolate {{var}} ===
    for key, value in vars_dict.items():
        content = content.replace(f"{{{{{key}}}}}", str(value))

    # === Step 3: <md> blocks (before media so ANSI output is not stripped) ===
    parts_after_md = []
    i = 0
    while i < len(content):
        start = content.find("<md>", i)
        if start == -1:
            parts_after_md.append(content[i:])
            break
        end = content.find("</md>", start)
        if end == -1:
            parts_after_md.append(content[i:])
            break
        parts_after_md.append(content[i:start])
        md_content = content[start + 4:end]
        parts_after_md.append(markdown_to_ansi(md_content))
        i = end + 5
    content = "".join(parts_after_md)

    # === Step 4: <img>...</img>, <img width=..>...</img> and <gif>...</gif> ===
    # <gif> = multi-frame animated GIF in one response (client animates it).
    # <img width=80> = explicit width; no width = auto (client terminal, clamp 20..160).
    import re as _re
    def _render_img_block(block: str) -> str:
        block = block.strip()
        if not block:
            return "[Error: empty image path]"
        try:
            import image_renderer as _ir
            path, w = _ir.parse_img_tag(block, default_width=img_width)
            return _ir.render_image(path, width=w)
        except ImportError:
            return image_to_ansi(block.strip().split()[0], width=0)
    # <img ...> con o sin atributos: <img>path</img> o <img width=80>path</img>
    content = _re.sub(r'<img(?:\s+width\s*=\s*(\d{1,3}))?\s*>(.*?)</img>',
                      lambda m: _render_img_block(
                          (f"width={m.group(1)} " if m.group(1) else "") + m.group(2).strip()
                      ), content, flags=_re.DOTALL)
    # <gif>path</gif> or <gif width=80>path</gif> - forces max_frames=24
    def _render_gif_block(m):
        inner = ((f"width={m.group(1)} " if m.group(1) else "") + m.group(2).strip()).strip()
        if not inner:
            return "[Error: empty GIF path]"
        try:
            import image_renderer as _ir
            path, w = _ir.parse_img_tag(inner, default_width=img_width)
            return _ir.render_image(path, width=w, max_frames=24)
        except ImportError:
            return image_to_ansi(inner.split()[0], width=0)
    content = _re.sub(r'<gif(?:\s+width\s*=\s*(\d{1,3}))?\s*>(.*?)</gif>',
                      _render_gif_block, content, flags=_re.DOTALL)

    # === Step 5: web-style forms <form action="/x"><input name=...></form> ===
    # No JS or cookies: the client does `send field=value` -> GET /x?field=value
    content = _re.sub(r'<form\s+action="([^"]+)"\s*>(.*?)</form>',
                      lambda m: render_form_block(m.group(1), m.group(2)),
                      content, flags=_re.DOTALL)
    # Bare <input> = auto-form pointing at the current selector
    def _solo_input(m):
        tag = m.group(0)
        return render_form_block(selector, tag)
    content = _re.sub(r'<input\s+name="[^"]+"(?:\s+prompt="[^"]*")?(?:\s+default="[^"]*")?\s*/?>',
                      _solo_input, content)

    result = content

    if len(result.encode('utf-8', errors='ignore')) > MAX_CONTENT_LEN:
        return "[Error: rendered content exceeds 1 MB]"

    return result

def _serve_selector(session, conn, selector: str, selectors_db) -> None:
    base_selector, fields = split_request(selector)

    img_width = 0
    if "W" in fields:
        try:
            img_width = max(20, min(160, int(''.join(c for c in fields["W"][:4] if c.isdigit()) or 0)))
        except ValueError:
            img_width = 0

    if len(base_selector) > MAX_SELECTOR_LEN:
        base_selector = base_selector[:MAX_SELECTOR_LEN]

    auth = verify_auth(base_selector, fields)
    if not QUIET:
        who = (auth.get("fingerprint") or "anon")[:16]
        logging.info(f"Request: '{base_selector}' (w={img_width or 'auto'}, id={who})")

    try:
        plaintext = render_selector(base_selector, selectors_db,
                                    img_width=img_width, auth=auth)
    except Exception as e:
        plaintext = f"[Render Error: {e}]"

    encrypted_response = session.encrypt(plaintext)
    conn.sendall(len(encrypted_response).to_bytes(4, 'big') + encrypted_response)


def handle_client(conn, addr, selectors_db):
    conn.settimeout(120)
    try:
        client_pubkey = recv_exact(conn, 32)
        if len(client_pubkey) != 32:
            return

        session = SecureSession(load_server_key())
        try:
            session.derive_shared_key(client_pubkey)
        except Exception as e:
            logging.error(f"ECDH failed with {addr}: {e}")
            return

        conn.sendall(session.get_public_key_bytes())

        while True:
            head = recv_exact(conn, 4)
            if len(head) != 4:
                break
            n = int.from_bytes(head, "big")
            legacy = not (0 < n <= MAX_ENCRYPTED_LEN)
            if legacy:
                raw_enc = head + (conn.recv(4096) or b"")
            else:
                raw_enc = recv_exact(conn, n)
            if not raw_enc:
                break
            try:
                selector = session.decrypt(raw_enc).strip()
            except Exception as e:
                logging.error(f"Selector decryption failed: {e}")
                break
            try:
                _serve_selector(session, conn, selector, selectors_db)
            except Exception as e:
                logging.error(f"Response encryption failed: {e}")
                break
            if legacy:
                break
    except Exception as e:
        logging.error(f"Connection error: {e}")
    finally:
        conn.close()

def main():
    logging.basicConfig(level=logging.ERROR if QUIET else logging.INFO,
                        format="%(asctime)s - %(levelname)s - %(message)s")
    selectors_db = load_selectors()
    if not QUIET:
        logging.info(f"Loaded selectors: {list(selectors_db.keys())}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(5)
    logging.info(f"[*] Gopher 2.0 listening on gopher://0.0.0.0:{PORT}/")

    try:
        while True:
            conn, addr = sock.accept()
            threading.Thread(target=handle_client, args=(conn, addr, selectors_db), daemon=True).start()
    except KeyboardInterrupt:
        logging.info("Server stopped.")
    finally:
        sock.close()

if __name__ == "__main__":
    main()
