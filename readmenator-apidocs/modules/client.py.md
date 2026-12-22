# `client`

> Source: [client.py:1](../../client.py#L1) | language `py` | coverage 53.3% | [API index](../index.md)

client.py

## Contents

- **Classes:** [`SecureSession`](#securesession), [`Gopher2Connection`](#gopher2connection)
- **Functions:** [`decrypt_response`](#decrypt_response), [`get_known_hosts_path`](#get_known_hosts_path), [`save_server_fingerprint`](#save_server_fingerprint), [`get_saved_fingerprint`](#get_saved_fingerprint), [`forget_server_fingerprint`](#forget_server_fingerprint), [`recv_exact`](#recv_exact), [`socks5_connect`](#socks5_connect), [`get_identity`](#get_identity), [`fetch_frames`](#fetch_frames), [`fetch_gopher2`](#fetch_gopher2), [`play_animation_if_needed`](#play_animation_if_needed), [`extract_links`](#extract_links), [`extract_forms`](#extract_forms), [`build_query`](#build_query), [`display_content`](#display_content), [`browse`](#browse), [`main`](#main)
- **Constants:** [`MAX_RESPONSE_SIZE`](#max_response_size), [`MAX_SELECTOR_LEN`](#max_selector_len), [`MAX_ENCRYPTED_LEN`](#max_encrypted_len), [`FRAME_SEP`](#frame_sep), [`DUR_PREFIX`](#dur_prefix)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class SecureSession
    SecureSession : INFO
    SecureSession : AES_KEY_LEN
    SecureSession : __init__()
    SecureSession : get_public_key_fingerprint()
    SecureSession : get_public_key_bytes()
    SecureSession : derive_shared_key()
    SecureSession : encrypt()
    SecureSession : decrypt()
    class Gopher2Connection
    Gopher2Connection : __init__()
    Gopher2Connection : connect()
    Gopher2Connection : fetch()
    Gopher2Connection : close()
```

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_client_py__SecureSession_get_public_key_fingerprint(["SecureSession.get_public_key_fingerprint"])
    n_client_py__SecureSession_get_public_key_bytes(["SecureSession.get_public_key_bytes"])
    n_client_py__save_server_fingerprint(["save_server_fingerprint"])
    n_client_py__get_known_hosts_path(["get_known_hosts_path"])
    n_client_py__get_saved_fingerprint(["get_saved_fingerprint"])
    n_client_py__forget_server_fingerprint(["forget_server_fingerprint"])
    n_client_py__socks5_connect(["socks5_connect"])
    n_client_py__recv_exact(["recv_exact"])
    n_client_py__Gopher2Connection_connect(["Gopher2Connection.connect"])
    n_client_py__SecureSession___init__(["SecureSession.__init__"])
    n_client_py__SecureSession_derive_shared_key(["SecureSession.derive_shared_key"])
    n_client_py__Gopher2Connection_fetch(["Gopher2Connection.fetch"])
    n_client_py__Gopher2Connection_close(["Gopher2Connection.close"])
    n_client_py__fetch_gopher2(["fetch_gopher2"])
    n_client_py__Gopher2Connection___init__(["Gopher2Connection.__init__"])
    n_client_py__play_animation_if_needed(["play_animation_if_needed"])
    n_client_py__SecureSession_decrypt(["SecureSession.decrypt"])
    n_client_py__SecureSession_encrypt(["SecureSession.encrypt"])
    n_client_py__display_content(["display_content"])
    n_client_py__extract_forms(["extract_forms"])
    n_client_py__extract_links(["extract_links"])
    n_client_py__browse(["browse"])
    n_client_py__build_query(["build_query"])
    n_client_py__SecureSession_get_public_key_fingerprint --> n_client_py__SecureSession_get_public_key_bytes
    n_client_py__save_server_fingerprint --> n_client_py__get_known_hosts_path
    n_client_py__get_saved_fingerprint --> n_client_py__get_known_hosts_path
    n_client_py__forget_server_fingerprint --> n_client_py__get_known_hosts_path
    n_client_py__socks5_connect --> n_client_py__recv_exact
    n_client_py__Gopher2Connection_connect --> n_client_py__SecureSession___init__
    n_client_py__Gopher2Connection_connect --> n_client_py__SecureSession_derive_shared_key
    n_client_py__Gopher2Connection_connect --> n_client_py__SecureSession_get_public_key_bytes
    n_client_py__Gopher2Connection_connect --> n_client_py__get_saved_fingerprint
    n_client_py__Gopher2Connection_connect --> n_client_py__recv_exact
    n_client_py__Gopher2Connection_connect --> n_client_py__save_server_fingerprint
    n_client_py__Gopher2Connection_fetch --> n_client_py__Gopher2Connection_close
    n_client_py__Gopher2Connection_fetch --> n_client_py__Gopher2Connection_connect
    n_client_py__fetch_gopher2 --> n_client_py__Gopher2Connection___init__
    n_client_py__play_animation_if_needed --> n_client_py__SecureSession___init__
    n_client_py__play_animation_if_needed --> n_client_py__SecureSession_decrypt
    n_client_py__play_animation_if_needed --> n_client_py__SecureSession_derive_shared_key
    n_client_py__play_animation_if_needed --> n_client_py__SecureSession_encrypt
    n_client_py__play_animation_if_needed --> n_client_py__SecureSession_get_public_key_bytes
    n_client_py__play_animation_if_needed --> n_client_py__get_saved_fingerprint
    n_client_py__display_content --> n_client_py__extract_forms
    n_client_py__display_content --> n_client_py__extract_links
    n_client_py__browse --> n_client_py__build_query
    n_client_py__browse --> n_client_py__display_content
```

## Classes

<a id="securesession"></a>

### `SecureSession`

`class` | [client.py:26](../../client.py#L26)

```python
class SecureSession
```

Negotiates an ephemeral AES key via ECDH (X25519) and HKDF.

Provides encrypt/decrypt methods.

**Attributes**

| Name | Type | Default | Description |
|---|---|---|---|
| [`INFO`](#securesession-info) |  | `b'gopher2_key_derivation'` |  |
| [`AES_KEY_LEN`](#securesession-aes_key_len) |  | `32` |  |

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#securesession-__init__) | constructor |  |
| [`get_public_key_fingerprint`](#securesession-get_public_key_fingerprint) | method | Return the SHA256 fingerprint of the public key. |
| [`get_public_key_bytes`](#securesession-get_public_key_bytes) | method | Return the serialized public key (32 bytes). |
| [`derive_shared_key`](#securesession-derive_shared_key) | method | Deriva la clave compartida usando ECDH + HKDF. |
| [`encrypt`](#securesession-encrypt) | method | Encrypt plaintext -> nonce (12) + ciphertext + tag (16). |
| [`decrypt`](#securesession-decrypt) | method | Decrypt nonce + ciphertext -> plaintext. |

<a id="securesession-__init__"></a>

#### `SecureSession.__init__`

`constructor` | [client.py:34](../../client.py#L34)

```python
def __init__(self)
```

*Called by:* [`Gopher2Connection.connect`](#gopher2connection-connect), [`play_animation_if_needed`](#play_animation_if_needed)

<a id="securesession-get_public_key_fingerprint"></a>

#### `SecureSession.get_public_key_fingerprint`

`method` | [client.py:40](../../client.py#L40)

```python
def get_public_key_fingerprint(self) -> str
```

Return the SHA256 fingerprint of the public key.

**Returns:** `str`

*Calls:* [`SecureSession.get_public_key_bytes`](#securesession-get_public_key_bytes)

<a id="securesession-get_public_key_bytes"></a>

#### `SecureSession.get_public_key_bytes`

`method` | [client.py:49](../../client.py#L49)

```python
def get_public_key_bytes(self) -> bytes
```

Return the serialized public key (32 bytes).

**Returns:** `bytes`

*Called by:* [`Gopher2Connection.connect`](#gopher2connection-connect), [`SecureSession.get_public_key_fingerprint`](#securesession-get_public_key_fingerprint), [`play_animation_if_needed`](#play_animation_if_needed), [`handle_client`](server.py.md#handle_client)

<a id="securesession-derive_shared_key"></a>

#### `SecureSession.derive_shared_key`

`method` | [client.py:56](../../client.py#L56)

```python
def derive_shared_key(self, peer_public_key_bytes: bytes)
```

Deriva la clave compartida usando ECDH + HKDF.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `peer_public_key_bytes` | `bytes` |  |  |

**Raises**

- `ValueError`: (raised in the body, not documented)

*Called by:* [`Gopher2Connection.connect`](#gopher2connection-connect), [`play_animation_if_needed`](#play_animation_if_needed), [`handle_client`](server.py.md#handle_client)

<a id="securesession-encrypt"></a>

#### `SecureSession.encrypt`

`method` | [client.py:77](../../client.py#L77)

```python
def encrypt(self, plaintext: str) -> bytes
```

Encrypt plaintext -> nonce (12) + ciphertext + tag (16).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `plaintext` | `str` |  |  |

**Returns:** `bytes`

**Raises**

- `RuntimeError`: (raised in the body, not documented)

*Called by:* [`play_animation_if_needed`](#play_animation_if_needed)

<a id="securesession-decrypt"></a>

#### `SecureSession.decrypt`

`method` | [client.py:87](../../client.py#L87)

```python
def decrypt(self, data: bytes) -> str
```

Decrypt nonce + ciphertext -> plaintext.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `data` | `bytes` |  |  |

**Returns:** `str`

**Raises**

- `RuntimeError`: (raised in the body, not documented)
- `ValueError`: (raised in the body, not documented)

*Called by:* [`play_animation_if_needed`](#play_animation_if_needed), [`handle_client`](server.py.md#handle_client)

---

<a id="gopher2connection"></a>

### `Gopher2Connection`

`class` | [client.py:216](../../client.py#L216)

```python
class Gopher2Connection
```

Persistent encrypted connection (X25519 + HKDF + AES-256-GCM).

Reuses the socket across selectors and frames. SSH-style TOFU.

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#gopher2connection-__init__) | constructor |  |
| [`connect`](#gopher2connection-connect) | method |  |
| [`fetch`](#gopher2connection-fetch) | method |  |
| [`close`](#gopher2connection-close) | method |  |

<a id="gopher2connection-__init__"></a>

#### `Gopher2Connection.__init__`

`constructor` | [client.py:220](../../client.py#L220)

```python
def __init__(self, host: str, port: int, socks: tuple[str, int] | None = None, trust_prompt=None, timeout: float = 10.0)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `host` | `str` |  |  |
| `port` | `int` |  |  |
| `socks` | `tuple[str, int] \| None` | `None` |  |
| `trust_prompt` |  | `None` |  |
| `timeout` | `float` | `10.0` |  |

*Called by:* [`fetch_gopher2`](#fetch_gopher2)

<a id="gopher2connection-connect"></a>

#### `Gopher2Connection.connect`

`method` | [client.py:236](../../client.py#L236)

```python
def connect(self) -> None
```

**Raises**

- `RuntimeError`: (raised in the body, not documented)
- `ValueError`: (raised in the body, not documented)

*Calls:* [`SecureSession.__init__`](#securesession-__init__), [`SecureSession.derive_shared_key`](#securesession-derive_shared_key), [`SecureSession.get_public_key_bytes`](#securesession-get_public_key_bytes), [`get_saved_fingerprint`](#get_saved_fingerprint), [`recv_exact`](#recv_exact), [`save_server_fingerprint`](#save_server_fingerprint)

*Called by:* [`Gopher2Connection.fetch`](#gopher2connection-fetch)

<a id="gopher2connection-fetch"></a>

#### `Gopher2Connection.fetch`

`method` | [client.py:304](../../client.py#L304)

```python
def fetch(self, selector: str, width: int | None = None, sign: bool = True) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `selector` | `str` |  |  |
| `width` | `int \| None` | `None` |  |
| `sign` | `bool` | `True` |  |

**Returns:** `str`

*Calls:* [`Gopher2Connection.close`](#gopher2connection-close), [`Gopher2Connection.connect`](#gopher2connection-connect)

<a id="gopher2connection-close"></a>

#### `Gopher2Connection.close`

`method` | [client.py:319](../../client.py#L319)

```python
def close(self) -> None
```

*Called by:* [`Gopher2Connection.fetch`](#gopher2connection-fetch)

---

## Functions

<a id="decrypt_response"></a>

### `decrypt_response`

`function` | [client.py:103](../../client.py#L103)

```python
def decrypt_response(b64_data: str) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `b64_data` | `str` |  |  |

**Returns:** `str`

**Raises**

- `ValueError`: (raised in the body, not documented)

---

<a id="get_known_hosts_path"></a>

### `get_known_hosts_path`

`function` | [client.py:119](../../client.py#L119)

```python
def get_known_hosts_path() -> str
```

**Returns:** `str`

*Calls:* [`gopher2_home`](identity.py.md#gopher2_home)

*Called by:* [`forget_server_fingerprint`](#forget_server_fingerprint), [`get_saved_fingerprint`](#get_saved_fingerprint), [`save_server_fingerprint`](#save_server_fingerprint)

---

<a id="save_server_fingerprint"></a>

### `save_server_fingerprint`

`function` | [client.py:122](../../client.py#L122)

```python
def save_server_fingerprint(host: str, port: int, fingerprint: str)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `host` | `str` |  |  |
| `port` | `int` |  |  |
| `fingerprint` | `str` |  |  |

*Calls:* [`get_known_hosts_path`](#get_known_hosts_path)

*Called by:* [`Gopher2Connection.connect`](#gopher2connection-connect)

---

<a id="get_saved_fingerprint"></a>

### `get_saved_fingerprint`

`function` | [client.py:127](../../client.py#L127)

```python
def get_saved_fingerprint(host: str, port: int) -> str | None
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `host` | `str` |  |  |
| `port` | `int` |  |  |

**Returns:** `str | None`

*Calls:* [`get_known_hosts_path`](#get_known_hosts_path)

*Called by:* [`Gopher2Connection.connect`](#gopher2connection-connect), [`play_animation_if_needed`](#play_animation_if_needed)

---

<a id="forget_server_fingerprint"></a>

### `forget_server_fingerprint`

`function` | [client.py:141](../../client.py#L141)

```python
def forget_server_fingerprint(host: str, port: int) -> bool
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `host` | `str` |  |  |
| `port` | `int` |  |  |

**Returns:** `bool`

*Calls:* [`get_known_hosts_path`](#get_known_hosts_path)

*Called by:* [`main`](#main)

---

<a id="recv_exact"></a>

### `recv_exact`

`function` | [client.py:163](../../client.py#L163)

```python
def recv_exact(sock: socket.socket, n: int) -> bytes
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `sock` | `socket.socket` |  |  |
| `n` | `int` |  |  |

**Returns:** `bytes`

*Called by:* [`Gopher2Connection.connect`](#gopher2connection-connect), [`socks5_connect`](#socks5_connect)

---

<a id="socks5_connect"></a>

### `socks5_connect`

`function` | [client.py:173](../../client.py#L173)

```python
def socks5_connect(proxy: tuple[str, int], host: str, port: int, timeout: float = 10.0) -> socket.socket
```

Open a SOCKS5 tunnel (Tor: 127.0.0.1:9050) to host:port.

Enables .onion without local DNS resolution.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `proxy` | `tuple[str, int]` |  |  |
| `host` | `str` |  |  |
| `port` | `int` |  |  |
| `timeout` | `float` | `10.0` |  |

**Returns:** `socket.socket`

**Raises**

- `ValueError`: (raised in the body, not documented)

*Calls:* [`recv_exact`](#recv_exact)

---

<a id="get_identity"></a>

### `get_identity`

`function` | [client.py:208](../../client.py#L208)

```python
def get_identity() -> '_identity.Identity'
```

**Returns:** `'_identity.Identity'`

*Calls:* [`Identity.load_or_create`](identity.py.md#identity-load_or_create)

---

<a id="fetch_frames"></a>

### `fetch_frames`

`function` | [client.py:329](../../client.py#L329)

```python
def fetch_frames(conn: Gopher2Connection, base_selector: str, max_frames: int = 100) -> list[str]
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `conn` | `Gopher2Connection` |  |  |
| `base_selector` | `str` |  |  |
| `max_frames` | `int` | `100` |  |

**Returns:** `list[str]`

---

<a id="fetch_gopher2"></a>

### `fetch_gopher2`

`function` | [client.py:341](../../client.py#L341)

```python
def fetch_gopher2(url: str, socks: tuple[str, int] | None = None, trust_prompt=None) -> tuple[str, str, int, Gopher2Connection]
```

Return (content, host, port, connection) so animation can follow.

Sends terminal width (\x1fW=NN) for server-side responsive rendering.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `str` |  |  |
| `socks` | `tuple[str, int] \| None` | `None` |  |
| `trust_prompt` |  | `None` |  |

**Returns:** `tuple[str, str, int, Gopher2Connection]`

**Raises**

- `ValueError`: (raised in the body, not documented)

*Calls:* [`Gopher2Connection.__init__`](#gopher2connection-__init__)

*Called by:* [`browse`](#browse), [`main`](#main)

---

<a id="play_animation_if_needed"></a>

### `play_animation_if_needed`

`function` | [client.py:364](../../client.py#L364)

```python
def play_animation_if_needed(base_selector: str, host: str, port: int, session: SecureSession)
```

Play the animation if base_selector == '/anim'.

Se detiene al primer frame inexistente (detectado por contenido de error 404). Redibujado robusto: home-cursor + clear-down (sin `clear` ni trucos de single-line erase tricks that drift if a frame has extra/missing \n).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `base_selector` | `str` |  |  |
| `host` | `str` |  |  |
| `port` | `int` |  |  |
| `session` | `SecureSession` |  |  |

**Raises**

- `RuntimeError`: (raised in the body, not documented)
- `ValueError`: (raised in the body, not documented)

*Calls:* [`SecureSession.__init__`](#securesession-__init__), [`SecureSession.decrypt`](#securesession-decrypt), [`SecureSession.derive_shared_key`](#securesession-derive_shared_key), [`SecureSession.encrypt`](#securesession-encrypt), [`SecureSession.get_public_key_bytes`](#securesession-get_public_key_bytes), [`get_saved_fingerprint`](#get_saved_fingerprint)

*Called by:* [`browse`](#browse), [`main`](#main)

---

<a id="extract_links"></a>

### `extract_links`

`function` | [client.py:467](../../client.py#L467)

```python
def extract_links(content: str) -> tuple[str, list[str]]
```

Split machine block LINKS:a|b -> (clean text, [urls]).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `content` | `str` |  |  |

**Returns:** `tuple[str, list[str]]`

*Called by:* [`display_content`](#display_content)

---

<a id="extract_forms"></a>

### `extract_forms`

`function` | [client.py:477](../../client.py#L477)

```python
def extract_forms(content: str) -> tuple[str, list[dict]]
```

Separa bloques FORM:{json} -> (texto limpio, [forms]).

Formato servidor: {"action": "/hola", "fields": [{"name","prompt","default"}]}.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `content` | `str` |  |  |

**Returns:** `tuple[str, list[dict]]`

*Called by:* [`display_content`](#display_content)

---

<a id="build_query"></a>

### `build_query`

`function` | [client.py:494](../../client.py#L494)

```python
def build_query(action: str, answers: dict) -> str
```

action + dict -> '/base?k=v&...' con quote.

Sin cookies.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `action` | `str` |  |  |
| `answers` | `dict` |  |  |

**Returns:** `str`

*Called by:* [`browse`](#browse)

---

<a id="display_content"></a>

### `display_content`

`function` | [client.py:503](../../client.py#L503)

```python
def display_content(content: str) -> tuple[list[str], list[dict]]
```

Display content.

Multi-frame GIFs are animated. Returns (links, forms).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `content` | `str` |  |  |

**Returns:** `tuple[list[str], list[dict]]`

*Calls:* [`extract_forms`](#extract_forms), [`extract_links`](#extract_links)

*Called by:* [`browse`](#browse), [`main`](#main)

---

<a id="browse"></a>

### `browse`

`function` | [client.py:569](../../client.py#L569)

```python
def browse(start_url: str, socks: tuple[str, int] | None = None)
```

Browser mode (no trackers): back/forward history, go N, reload.

Forms with `send` / `fill`. No cookies, no JS, no referer.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `start_url` | `str` |  |  |
| `socks` | `tuple[str, int] \| None` | `None` |  |

*Calls:* [`build_query`](#build_query), [`display_content`](#display_content), [`fetch_gopher2`](#fetch_gopher2), [`play_animation_if_needed`](#play_animation_if_needed)

*Called by:* [`main`](#main)

---

<a id="main"></a>

### `main`

`function` | [client.py:669](../../client.py#L669)

```python
def main()
```

*Calls:* [`browse`](#browse), [`display_content`](#display_content), [`fetch_gopher2`](#fetch_gopher2), [`forget_server_fingerprint`](#forget_server_fingerprint), [`play_animation_if_needed`](#play_animation_if_needed)

---

## Constants

<a id="max_response_size"></a>

### `MAX_RESPONSE_SIZE`

`constant` | [client.py:22](../../client.py#L22)

```python
MAX_RESPONSE_SIZE = 10 * 1024 * 1024
```

---

<a id="max_selector_len"></a>

### `MAX_SELECTOR_LEN`

`constant` | [client.py:23](../../client.py#L23)

```python
MAX_SELECTOR_LEN = 512
```

---

<a id="max_encrypted_len"></a>

### `MAX_ENCRYPTED_LEN`

`constant` | [client.py:24](../../client.py#L24)

```python
MAX_ENCRYPTED_LEN = 64 * 1024
```

---

<a id="frame_sep"></a>

### `FRAME_SEP`

`constant` | [client.py:464](../../client.py#L464)

```python
FRAME_SEP = '\x1eFRAME\x1e'
```

---

<a id="dur_prefix"></a>

### `DUR_PREFIX`

`constant` | [client.py:465](../../client.py#L465)

```python
DUR_PREFIX = '\x1eDUR:'
```

---
