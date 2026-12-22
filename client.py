#!/usr/bin/env python3
# client.py
import socket
import sys
import base64
import argparse
import logging
from urllib.parse import urlparse
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
import time
# === Clase SecureSession: ECDH + HKDF para clave AES ===
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
import os, sys
import identity as _identity

# === CONFIGURATION ===
MAX_RESPONSE_SIZE = 10 * 1024 * 1024  # 10 MB
MAX_SELECTOR_LEN = 512  # igual que servidor: formularios con ?query
MAX_ENCRYPTED_LEN = 64 * 1024

class SecureSession:
    """
    Negotiates an ephemeral AES key via ECDH (X25519) and HKDF.
    Provides encrypt/decrypt methods.
    """
    INFO = b"gopher2_key_derivation"
    AES_KEY_LEN = 32  # 256 bits

    def __init__(self):
        # Generate ephemeral key pair
        self._private_key = x25519.X25519PrivateKey.generate()
        self._shared_key = None
        self._aesgcm = None

    def get_public_key_fingerprint(self) -> str:
        """Return the SHA256 fingerprint of the public key."""
        pub_bytes = self.get_public_key_bytes()
        digest = hashes.Hash(hashes.SHA256())
        digest.update(pub_bytes)
        fingerprint = digest.finalize()
        # Formato: 00:11:22:... (como SSH)
        return ":".join(f"{b:02x}" for b in fingerprint)

    def get_public_key_bytes(self) -> bytes:
        """Return the serialized public key (32 bytes)."""
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )

    def derive_shared_key(self, peer_public_key_bytes: bytes):
        """Deriva la clave compartida usando ECDH + HKDF."""
        if len(peer_public_key_bytes) != 32:
            raise ValueError("Public key must be 32 bytes (X25519)")

        try:
            peer_public = x25519.X25519PublicKey.from_public_bytes(peer_public_key_bytes)
            shared_secret = self._private_key.exchange(peer_public)
        except Exception as e:
            raise ValueError(f"ECDH failed: {e}")

        # Derivar clave AES con HKDF
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=self.AES_KEY_LEN,
            salt=None,
            info=self.INFO,
        )
        aes_key = hkdf.derive(shared_secret)
        self._aesgcm = AESGCM(aes_key)

    def encrypt(self, plaintext: str) -> bytes:
        """Encrypt plaintext -> nonce (12) + ciphertext + tag (16)."""
        if self._aesgcm is None:
            raise RuntimeError("Shared key not derived")
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        nonce = os.urandom(12)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext

    def decrypt(self, data: bytes) -> str:
        """Decrypt nonce + ciphertext -> plaintext."""
        if self._aesgcm is None:
            raise RuntimeError("Shared key not derived")
        if len(data) < 28:  # 12 (nonce) + 16 (tag) minimum
            raise ValueError("Encrypted data too short")
        nonce = data[:12]
        ciphertext = data[12:]
        try:
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext.decode("utf-8", errors="replace")
        except Exception as e:
            raise ValueError(f"Authentication or decryption failed: {e}")



def decrypt_response(b64_data: str) -> str:
    try:
        data = base64.b64decode(b64_data)
        if len(data) < 12 + 16:  # nonce (12) + tag (16) minimum
            raise ValueError("Encrypted data too short")
        nonce = data[:12]
        ciphertext = data[12:]
        aesgcm = AESGCM(AES_KEY)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8", errors="replace")
    except InvalidTag:
        raise ValueError("Authentication failed: wrong key or corrupt data")
    except Exception as e:
        raise ValueError(f"Decryption error: {e}")


def get_known_hosts_path() -> str:
    return os.path.join(_identity.gopher2_home(), "known_hosts")

def save_server_fingerprint(host: str, port: int, fingerprint: str):
    os.makedirs(os.path.dirname(get_known_hosts_path()), exist_ok=True)
    with open(get_known_hosts_path(), "a") as f:
        f.write(f"{host}:{port} {fingerprint}\n")

def get_saved_fingerprint(host: str, port: int) -> str | None:
    try:
        with open(get_known_hosts_path()) as f:
            for line in f:
                parts = line.strip().split(" ", 1)
                if len(parts) == 2:
                    saved_addr, saved_fp = parts
                    if saved_addr == f"{host}:{port}":
                        return saved_fp
    except FileNotFoundError:
        return None
    return None


def forget_server_fingerprint(host: str, port: int) -> bool:
    path = get_known_hosts_path()
    try:
        with open(path) as f:
            lines = f.readlines()
    except FileNotFoundError:
        return False
    kept = [ln for ln in lines if not ln.startswith(f"{host}:{port} ")]
    if len(kept) == len(lines):
        return False
    with open(path, "w") as f:
        f.writelines(kept)
    return True
    
def _term_width(default: int = 80) -> int:
    try:
        import shutil
        return max(20, min(160, shutil.get_terminal_size(fallback=(default, 24)).columns))
    except Exception:
        return default


def recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


def socks5_connect(proxy: tuple[str, int], host: str, port: int,
                   timeout: float = 10.0) -> socket.socket:
    """Open a SOCKS5 tunnel (Tor: 127.0.0.1:9050) to host:port.
    Enables .onion without local DNS resolution."""
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if recv_exact(sock, 2) != b"\x05\x00":
            raise ValueError("SOCKS5: method not accepted")
        host_b = host.encode("idna")
        if len(host_b) > 255:
            raise ValueError("SOCKS5: host too long")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b
                     + port.to_bytes(2, "big"))
        resp = recv_exact(sock, 4)
        if len(resp) != 4 or resp[1] != 0:
            raise ValueError(f"SOCKS5: connection rejected ({resp[1] if len(resp) > 1 else '?'})")
        atyp = resp[3]
        if atyp == 1:
            recv_exact(sock, 6)
        elif atyp == 3:
            n = recv_exact(sock, 1)
            recv_exact(sock, (n[0] if n else 0) + 2)
        elif atyp == 4:
            recv_exact(sock, 18)
        return sock
    except Exception:
        sock.close()
        raise


_IDENTITY = None
_IDENTITY_LOCK = __import__("threading").Lock()


def get_identity() -> "_identity.Identity":
    global _IDENTITY
    with _IDENTITY_LOCK:
        if _IDENTITY is None:
            _IDENTITY = _identity.Identity.load_or_create()
        return _IDENTITY


class Gopher2Connection:
    """Persistent encrypted connection (X25519 + HKDF + AES-256-GCM).
    Reuses the socket across selectors and frames. SSH-style TOFU."""

    def __init__(self, host: str, port: int, socks: tuple[str, int] | None = None,
                 trust_prompt=None, timeout: float = 10.0):
        self.host = host
        self.port = port
        self.socks = socks
        self.trust_prompt = trust_prompt
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._session: SecureSession | None = None
        self.server_fingerprint: str | None = None

    def _open_socket(self) -> socket.socket:
        if self.socks:
            return socks5_connect(self.socks, self.host, self.port, self.timeout)
        return socket.create_connection((self.host, self.port), timeout=self.timeout)

    def connect(self) -> None:
        if self._sock is not None:
            return
        sock = self._open_socket()
        try:
            session = SecureSession()
            sock.sendall(session.get_public_key_bytes())
            server_pubkey = recv_exact(sock, 32)
            if len(server_pubkey) != 32:
                raise ValueError("Invalid server public key")
            session.derive_shared_key(server_pubkey)

            digest = hashes.Hash(hashes.SHA256())
            digest.update(server_pubkey)
            current_fingerprint = ":".join(f"{b:02x}" for b in digest.finalize())
            saved_fingerprint = get_saved_fingerprint(self.host, self.port)

            if saved_fingerprint is None:
                if self.trust_prompt is not None:
                    ok = self.trust_prompt(self.host, self.port, current_fingerprint)
                else:
                    print("Warning: unknown server key.", file=sys.stderr)
                    print(f"Fingerprint: {current_fingerprint}", file=sys.stderr)
                    print("Trust this server? (y/N): ", end="", file=sys.stderr)
                    ok = input().lower() == "y"
                if not ok:
                    raise RuntimeError("Connection aborted by user")
                save_server_fingerprint(self.host, self.port, current_fingerprint)
            elif saved_fingerprint != current_fingerprint:
                raise RuntimeError(
                    "SECURITY ALERT!\n"
                    "The server fingerprint has changed.\n"
                    f"Saved:   {saved_fingerprint}\n"
                    f"Current: {current_fingerprint}\n"
                    "Possible MITM attack."
                )
            self._sock, self._session = sock, session
            self.server_fingerprint = current_fingerprint
        except Exception:
            sock.close()
            raise

    def _fetch_once(self, selector: str, width: int | None, sign: bool) -> str:
        payload = selector
        if width:
            payload += f"\x1fW={int(width)}"
        if sign:
            ident = get_identity()
            ts = str(int(time.time()))
            nonce = os.urandom(8).hex()
            sig = ident.sign(f"{selector}|{ts}|{nonce}".encode())
            payload += (f"\x1fPK={ident.public_hex}\x1fTS={ts}"
                        f"\x1fN={nonce}\x1fSIG={sig}")
        encrypted = self._session.encrypt(payload)
        if len(encrypted) > MAX_ENCRYPTED_LEN:
            raise ValueError("Request too large")
        self._sock.sendall(len(encrypted).to_bytes(4, "big") + encrypted)
        len_bytes = recv_exact(self._sock, 4)
        if len(len_bytes) != 4:
            raise ValueError("No response length received")
        response_len = int.from_bytes(len_bytes, "big")
        if response_len > MAX_RESPONSE_SIZE:
            raise ValueError("Response too large")
        response_data = recv_exact(self._sock, response_len)
        if len(response_data) != response_len:
            raise ValueError("Incomplete response")
        return self._session.decrypt(response_data)

    def fetch(self, selector: str, width: int | None = None, sign: bool = True) -> str:
        last_error = None
        for attempt in range(2):
            try:
                self.connect()
                return self._fetch_once(selector, width, sign)
            except (ValueError, RuntimeError):
                raise
            except (OSError, InvalidTag) as e:
                last_error = e
                self.close()
                if attempt:
                    raise
        raise last_error  # pragma: no cover

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._session = None


def fetch_frames(conn: Gopher2Connection, base_selector: str,
                 max_frames: int = 100) -> list[str]:
    frames: list[str] = []
    base = base_selector.split("?", 1)[0].rstrip("/")
    for i in range(max_frames):
        content = conn.fetch(f"{base}/frame{i:02d}")
        if "ERROR 404" in content or "Selector no encontrado" in content:
            break
        frames.append(content)
    return frames


def fetch_gopher2(url: str, socks: tuple[str, int] | None = None,
                  trust_prompt=None) -> tuple[str, str, int, Gopher2Connection]:
    """
    Return (content, host, port, connection) so animation can follow.
    Sends terminal width (\\x1fW=NN) for server-side responsive rendering.
    """
    parsed = urlparse(url)
    if parsed.scheme != "gopher":
        raise ValueError("Solo se admite gopher://")

    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 7070
    selector = parsed.path or "/"
    if parsed.query:  # formularios: /hola?nombre=Neo (sin cookies)
        selector += "?" + parsed.query

    if len(selector) > MAX_SELECTOR_LEN:
        raise ValueError(f"Selector demasiado largo (> {MAX_SELECTOR_LEN} bytes)")

    conn = Gopher2Connection(host, port, socks=socks, trust_prompt=trust_prompt)
    content = conn.fetch(selector, width=_term_width())
    return content, host, port, conn

def play_animation_if_needed(base_selector: str, host: str, port: int, session: SecureSession):
    """
    Play the animation if base_selector == '/anim'.
    Se detiene al primer frame inexistente (detectado por contenido de error 404).
    Redibujado robusto: home-cursor + clear-down (sin `clear` ni trucos de
    single-line erase tricks that drift if a frame has extra/missing \\n).
    """
    base_selector = base_selector.split("?", 1)[0]
    if base_selector.rstrip('/') != '/anim':
        return False

    print("\033[90mStarting animation...\033[0m", file=sys.stderr)
    frame_count = 0
    delay = 0.15
    print("\033[?25l", end="", flush=True)

    try:
        for i in range(100):
            frame_selector = f"/anim/frame{i:02d}"
            print(f"\r\033[90mLoading {frame_selector}...\033[0m",
                  end="", file=sys.stderr, flush=True)

            try:
                # New secure connection for this frame
                with socket.create_connection((host, port), timeout=5) as sock2:
                    new_session = SecureSession()
                    sock2.sendall(new_session.get_public_key_bytes())

                    server_pubkey = sock2.recv(32)
                    if len(server_pubkey) != 32:
                        raise ValueError("Invalid server public key")

                    # Verificar huella (TOFU)
                    digest = hashes.Hash(hashes.SHA256())
                    digest.update(server_pubkey)
                    current_fingerprint = ":".join(f"{b:02x}" for b in digest.finalize())
                    saved_fingerprint = get_saved_fingerprint(host, port)
                    if saved_fingerprint != current_fingerprint:
                        raise RuntimeError("Server fingerprint changed during animation")

                    new_session.derive_shared_key(server_pubkey)
                    encrypted_selector = new_session.encrypt(frame_selector)
                    sock2.sendall(encrypted_selector)

                    # Recibir respuesta
                    len_bytes = sock2.recv(4)
                    if len(len_bytes) != 4:
                        raise ValueError("No length received")
                    response_len = int.from_bytes(len_bytes, 'big')
                    if response_len > MAX_RESPONSE_SIZE:
                        raise ValueError("Response too large")

                    response_data = b""
                    while len(response_data) < response_len:
                        chunk = sock2.recv(min(4096, response_len - len(response_data)))
                        if not chunk:
                            break
                        response_data += chunk

                    if len(response_data) != response_len:
                        raise ValueError("Incomplete response")

                    content = new_session.decrypt(response_data)

                    if "ERROR 404" in content:
                        if i == 0:
                            print("\033[91mError: first frame not available.\033[0m", file=sys.stderr)
                            return False
                        else:
                            time.sleep(0.3)
                            break

                    # Normalized frame: no trailing \n, first frame clears the
                    # screen, the rest reuse it with \033[H + \033[J
                    frame = content.rstrip("\n")
                    if frame_count == 0:
                        sys.stdout.write("\033[2J\033[H" + frame + "\033[J")
                    else:
                        sys.stdout.write("\033[H" + frame + "\033[J")
                    sys.stdout.flush()
                    frame_count += 1

            except (ValueError, RuntimeError, socket.timeout, ConnectionRefusedError, OSError) as e:
                if i == 0:
                    print(f"\n\033[91mCritical error loading first frame: {e}\033[0m", file=sys.stderr)
                    return False
                else:
                    time.sleep(0.3)
                    break
            except KeyboardInterrupt:
                print("\n\033[90mAnimation interrupted.\033[0m", file=sys.stderr)
                return True

            time.sleep(delay)
    finally:
        print("\033[?25h", end="", flush=True)

    print(f"\n\033[92mAnimation complete ({frame_count} frames).\033[0m", file=sys.stderr)
    return True
    
FRAME_SEP = "\x1eFRAME\x1e"
DUR_PREFIX = "\x1eDUR:"

def extract_links(content: str) -> tuple[str, list[str]]:
    """Split machine block \x1fLINKS:a|b\x1f -> (clean text, [urls])."""
    links: list[str] = []
    if "\x1fLINKS:" in content:
        pre, _, rest = content.partition("\x1fLINKS:")
        urls, _, post = rest.partition("\x1f")
        links = [u for u in urls.split("|") if u]
        content = pre + post
    return content, links

def extract_forms(content: str) -> tuple[str, list[dict]]:
    """Separa bloques \x1fFORM:{json}\x1f -> (texto limpio, [forms]).
    Formato servidor: {"action": "/hola", "fields": [{"name","prompt","default"}]}."""
    import json as _json
    forms: list[dict] = []
    while "\x1fFORM:" in content:
        pre, _, rest = content.partition("\x1fFORM:")
        payload, _, post = rest.partition("\x1f")
        try:
            f = _json.loads(payload)
            if isinstance(f, dict) and f.get("action") and f.get("fields"):
                forms.append(f)
        except Exception:
            pass
        content = pre + post
    return content, forms

def build_query(action: str, answers: dict) -> str:
    """action + dict -> '/base?k=v&...' con quote. Sin cookies."""
    import urllib.parse as _up
    base, _, existing = action.partition("?")
    qs = _up.urlencode({k: str(v)[:200] for k, v in answers.items()})
    if existing:
        qs = existing + ("&" + qs if qs else "")
    return base + ("?" + qs if qs else "")

def display_content(content: str) -> tuple[list[str], list[dict]]:
    """Display content. Multi-frame GIFs are animated. Returns (links, forms)."""
    frames, dur_ms = None, 120
    if FRAME_SEP in content or content.startswith(DUR_PREFIX):
        try:
            import image_renderer as _ir
            frames, dur_ms = _ir.split_animation(content)
        except ImportError:
            # Minimal fallback without the module
            dur_ms = 120
            if content.startswith(DUR_PREFIX):
                head, _, rest = content.partition("\x1e")
                content = rest
            frames = content.split(FRAME_SEP) if FRAME_SEP in content else [content]
    if frames and len(frames) > 1:
        delay = max(0.04, min(2.0, dur_ms / 1000.0))
        print("\033[?25l", end="", flush=True)
        try:
            # Redraw with home-cursor: tolerates frames of different height
            # and with/without a trailing \n.
            sys.stdout.write("\033[2J\033[H" + frames[0].rstrip("\n") + "\033[J")
            sys.stdout.flush()
            while True:
                for f in frames[1:] + frames[:1]:
                    time.sleep(delay)
                    sys.stdout.write("\033[H" + f.rstrip("\n") + "\033[J")
                    sys.stdout.flush()
        except KeyboardInterrupt:
            print("\n\033[90m[GIF stopped - Ctrl+C]\033[0m")
            txt, links = extract_links("".join(frames[:1]))
            _, forms = extract_forms(txt)
            return links, forms
        finally:
            print("\033[?25h", end="", flush=True)
        return [], []
    content, links = extract_links(content)
    content, forms = extract_forms(content)
    print(content, end="" if content.endswith("\n") else "\n")
    return links, forms

def _navigate(dest: str, host0: str, port0: int, history: list[str], idx: int) -> tuple[list[str], int, str, int]:
    """Resolve link (internal or gopher://) -> (history, idx, host, port)."""
    if dest.startswith("gopher://"):
        p = urlparse(dest)
        host0 = p.hostname or host0
        port0 = p.port or port0
        dest = (p.path or "/") + (("?" + p.query) if p.query else "")
    history = history[:idx + 1] + [dest]
    return history, idx + 1, host0, port0

def _submit_form(form: dict) -> dict:
    """Ask field by field in the terminal. Enter = default."""
    answers: dict = {}
    for f in form.get("fields", []):
        name = f.get("name", "?")
        prompt = f.get("prompt", name)
        default = f.get("default", "")
        hint = f" [{default}]" if default else ""
        try:
            val = input(f"\033[33m{prompt}{hint}:\033[0m ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        answers[name] = val if val else default
    return answers

def browse(start_url: str, socks: tuple[str, int] | None = None):
    """Browser mode (no trackers): back/forward history, go N, reload.
    Forms with `send` / `fill`. No cookies, no JS, no referer."""
    parsed0 = urlparse(start_url)
    host0, port0 = parsed0.hostname or "127.0.0.1", parsed0.port or 7070
    sel0 = (parsed0.path or "/") + (("?" + parsed0.query) if parsed0.query else "")
    history: list[str] = [sel0]
    idx = 0
    links: list[str] = []
    forms: list[dict] = []
    while True:
        sel = history[idx]
        base_sel = sel.split("?", 1)[0]
        url = f"gopher://{host0}:{port0}{sel}"
        print(f"\033[90m-- gopher2 {url} --\033[0m")
        try:
            content, host, port, session = fetch_gopher2(url, socks=socks)
            # Classic /anim/* flipbook still works (ignores ?query)
            if play_animation_if_needed(base_sel, host, port, session):
                links, forms = [], []
            else:
                links, forms = display_content(content)
        except Exception as e:
            print(f"\033[91mError: {e}\033[0m")
            links, forms = [], []
        hint = "\033[90m[back|fwd|reload|go N|/selector|q"
        if forms:
            hint += "|fill|send ...]"
        else:
            hint += "]"
        print(hint + "\033[0m")
        try:
            cmd = input(f"\033[1;36mgopher2:{sel}>\033[0m ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n\033[90mbye\033[0m")
            break
        if cmd in ("q", "quit", "exit"):
            break
        elif cmd in ("b", "back"):
            if idx > 0:
                idx -= 1
            else:
                print("\033[90m(no back)\033[0m")
        elif cmd in ("f", "fwd", "forward"):
            if idx < len(history) - 1:
                idx += 1
            else:
                print("\033[90m(no forward)\033[0m")
        elif cmd in ("r", "reload"):
            continue
        elif cmd.startswith("go "):
            try:
                n = int(cmd[3:].strip()) - 1
                if 0 <= n < len(links):
                    history, idx, host0, port0 = _navigate(links[n], host0, port0, history, idx)
                else:
                    print("\033[91mLink out of range\033[0m")
            except ValueError:
                print("\033[91mUsage: go N\033[0m")
        elif cmd.isdigit():
            n = int(cmd) - 1
            if 0 <= n < len(links):
                history, idx, host0, port0 = _navigate(links[n], host0, port0, history, idx)
            else:
                print("\033[91mLink out of range\033[0m")
        elif cmd in ("fill", "form", "send") and forms:
            # Interactive field by field against the first form
            answers = _submit_form(forms[0])
            dest = build_query(forms[0]["action"], answers)
            history, idx, host0, port0 = _navigate(dest, host0, port0, history, idx)
        elif cmd.startswith("send") and forms:
            # `send John` (1 field) or `send name=John, city=X`
            rest = cmd[4:].strip()
            form = forms[0]
            fields = [f["name"] for f in form.get("fields", [])]
            answers: dict = {}
            if not rest:
                answers = _submit_form(form)
            elif "=" not in rest and len(fields) == 1:
                answers = {fields[0]: rest}
            else:
                import re as _re
                for part in _re.split(r"[,&;]+", rest):
                    if "=" in part:
                        k, _, v = part.partition("=")
                        answers[k.strip()] = v.strip()
            if answers:
                dest = build_query(form["action"], answers)
                history, idx, host0, port0 = _navigate(dest, host0, port0, history, idx)
            else:
                print("\033[91mUsage: send name=value | send Value (1 field) | fill\033[0m")
        elif cmd.startswith("/"):
            history = history[:idx + 1] + [cmd]
            idx += 1
        elif cmd == "":
            continue
        else:
            print("\033[90mTip: link number, /selector, back, q"
                  + (", fill/send for forms" if forms else "") + "\033[0m")

def main():
    parser = argparse.ArgumentParser(
        description="Gopher 2.0 client: dynamic content, encryption, animations")
    parser.add_argument("url", nargs="?",
                        help="URL in the form gopher://host:port/selector")
    parser.add_argument("--browse", "-b", action="store_true",
                        help="Browser mode (history, numbered links, no trackers)")
    parser.add_argument("--socks5", metavar="HOST:PORT", default=None,
                        help="SOCKS5 proxy, e.g. 127.0.0.1:9050 (Tor) for .onion")
    parser.add_argument("--forget-host", metavar="HOST:PORT", default=None,
                        help="Forget the saved TOFU fingerprint for a host and exit")
    args = parser.parse_args()

    if args.forget_host:
        h, _, p = args.forget_host.rpartition(":")
        if not h:
            h, p = args.forget_host, "7070"
        removed = forget_server_fingerprint(h, int(p or 7070))
        print(f"{'Removed' if removed else 'No entry for'} {h}:{p or 7070}")
        return

    if not args.url:
        parser.error("url is required (or use --forget-host)")

    socks = None
    if args.socks5:
        h, _, p = args.socks5.partition(":")
        socks = (h, int(p or 9050))

    try:
        if args.browse:
            browse(args.url, socks=socks)
            return
        content, host, port, session = fetch_gopher2(args.url, socks=socks)
        _p = urlparse(args.url)
        selector = (_p.path or "/")

        if play_animation_if_needed(selector, host, port, session):
            return

        links, forms = display_content(content)
        if forms and not args.browse:
            print(f"\033[90m[TIP: use -b/--browse and the 'fill' command to "
                  f"complete {len(forms)} form(s)]\033[0m")

    except KeyboardInterrupt:
        sys.exit("\nInterrupted by user.")
    except Exception as e:
        sys.exit(f"Error: {e}")

if __name__ == "__main__":
    main()
