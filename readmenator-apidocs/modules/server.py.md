# `server`

> Source: [server.py:1](../../server.py#L1) | language `py` | coverage 32.0% | [API index](../index.md)

server.py

## Contents

- **Classes:** [`SecureSession`](#securesession)
- **Functions:** [`load_server_key`](#load_server_key), [`recv_exact`](#recv_exact), [`load_authorized_keys`](#load_authorized_keys), [`split_request`](#split_request), [`verify_auth`](#verify_auth), [`markdown_to_ansi`](#markdown_to_ansi), [`load_selectors`](#load_selectors), [`safe_print`](#safe_print), [`restricted_exec`](#restricted_exec), [`image_to_ansi`](#image_to_ansi), [`parse_query`](#parse_query), [`sanitize_text`](#sanitize_text), [`guestbook_load`](#guestbook_load), [`guestbook_add`](#guestbook_add), [`render_form_block`](#render_form_block), [`render_selector`](#render_selector), [`handle_client`](#handle_client), [`main`](#main)
- **Constants:** [`HOST`](#host), [`PORT`](#port), [`SELECTORS_FILE`](#selectors_file), [`AUTHORIZED_KEYS_FILE`](#authorized_keys_file), [`MAX_SELECTOR_LEN`](#max_selector_len), [`MAX_CONTENT_LEN`](#max_content_len), [`MAX_PYTHON_OUTPUT`](#max_python_output), [`PYTHON_TIMEOUT`](#python_timeout), [`MAX_ENCRYPTED_LEN`](#max_encrypted_len), [`AUTH_MAX_SKEW`](#auth_max_skew), [`QUIET`](#quiet), [`GUESTBOOK_FILE`](#guestbook_file), [`GUESTBOOK_MAX`](#guestbook_max)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_server_py__verify_auth(["verify_auth"])
    n_server_py__load_authorized_keys(["load_authorized_keys"])
    n_server_py__guestbook_add(["guestbook_add"])
    n_server_py__guestbook_load(["guestbook_load"])
    n_server_py__sanitize_text(["sanitize_text"])
    n_server_py__render_form_block(["render_form_block"])
    n_server_py__render_selector(["render_selector"])
    n_server_py__image_to_ansi(["image_to_ansi"])
    n_server_py__markdown_to_ansi(["markdown_to_ansi"])
    n_server_py__parse_query(["parse_query"])
    n_server_py__restricted_exec(["restricted_exec"])
    n_server_py__handle_client(["handle_client"])
    n_server_py__SecureSession___init__(["SecureSession.__init__"])
    n_server_py__load_server_key(["load_server_key"])
    n_server_py__recv_exact(["recv_exact"])
    n_server_py__main(["main"])
    n_server_py__load_selectors(["load_selectors"])
    n_identity_py__Identity_verify["identity.Identity.verify"]
    n_identity_py__fingerprint["identity.fingerprint"]
    n_client_py__SecureSession_decrypt["client.SecureSession.decrypt"]
    n_client_py__SecureSession_derive_shared_key["client.SecureSession.derive_shared_key"]
    n_client_py__SecureSession_get_public_key_bytes["client.SecureSession.get_public_key_bytes"]
    n_server_py__verify_auth --> n_server_py__load_authorized_keys
    n_server_py__guestbook_add --> n_server_py__guestbook_load
    n_server_py__guestbook_add --> n_server_py__sanitize_text
    n_server_py__render_form_block --> n_server_py__sanitize_text
    n_server_py__render_selector --> n_server_py__guestbook_add
    n_server_py__render_selector --> n_server_py__guestbook_load
    n_server_py__render_selector --> n_server_py__image_to_ansi
    n_server_py__render_selector --> n_server_py__markdown_to_ansi
    n_server_py__render_selector --> n_server_py__parse_query
    n_server_py__render_selector --> n_server_py__render_form_block
    n_server_py__render_selector --> n_server_py__restricted_exec
    n_server_py__render_selector --> n_server_py__sanitize_text
    n_server_py__handle_client --> n_server_py__SecureSession___init__
    n_server_py__handle_client --> n_server_py__load_server_key
    n_server_py__handle_client --> n_server_py__recv_exact
    n_server_py__main --> n_server_py__load_selectors
    n_server_py__verify_auth -.-> n_identity_py__Identity_verify
    n_server_py__verify_auth -.-> n_identity_py__fingerprint
    n_server_py__handle_client -.-> n_client_py__SecureSession_decrypt
    n_server_py__handle_client -.-> n_client_py__SecureSession_derive_shared_key
    n_server_py__handle_client -.-> n_client_py__SecureSession_get_public_key_bytes
```

## Classes

<a id="securesession"></a>

### `SecureSession`

`class` | [server.py:30](../../server.py#L30)

```python
class SecureSession
```

**Attributes**

| Name | Type | Default | Description |
|---|---|---|---|
| [`INFO`](#securesession-info) |  | `b'gopher2_key_derivation'` |  |
| [`AES_KEY_LEN`](#securesession-aes_key_len) |  | `32` |  |

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#securesession-__init__) | constructor |  |
| [`get_public_key_bytes`](#securesession-get_public_key_bytes) | method |  |
| [`derive_shared_key`](#securesession-derive_shared_key) | method |  |
| [`encrypt`](#securesession-encrypt) | method |  |
| [`decrypt`](#securesession-decrypt) | method |  |

<a id="securesession-__init__"></a>

#### `SecureSession.__init__`

`constructor` | [server.py:34](../../server.py#L34)

```python
def __init__(self, private_key=None)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `private_key` |  | `None` |  |

*Called by:* [`handle_client`](#handle_client)

<a id="securesession-get_public_key_bytes"></a>

#### `SecureSession.get_public_key_bytes`

`method` | [server.py:41](../../server.py#L41)

```python
def get_public_key_bytes(self) -> bytes
```

**Returns:** `bytes`

<a id="securesession-derive_shared_key"></a>

#### `SecureSession.derive_shared_key`

`method` | [server.py:47](../../server.py#L47)

```python
def derive_shared_key(self, peer_public_key_bytes: bytes)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `peer_public_key_bytes` | `bytes` |  |  |

**Raises**

- `ValueError`: (raised in the body, not documented)

<a id="securesession-encrypt"></a>

#### `SecureSession.encrypt`

`method` | [server.py:64](../../server.py#L64)

```python
def encrypt(self, plaintext: str) -> bytes
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `plaintext` | `str` |  |  |

**Returns:** `bytes`

**Raises**

- `RuntimeError`: (raised in the body, not documented)

<a id="securesession-decrypt"></a>

#### `SecureSession.decrypt`

`method` | [server.py:72](../../server.py#L72)

```python
def decrypt(self, data: bytes) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `data` | `bytes` |  |  |

**Returns:** `str`

**Raises**

- `RuntimeError`: (raised in the body, not documented)
- `ValueError`: (raised in the body, not documented)

---

## Functions

<a id="load_server_key"></a>

### `load_server_key`

`function` | [server.py:97](../../server.py#L97)

```python
def load_server_key()
```

*Called by:* [`handle_client`](#handle_client)

---

<a id="recv_exact"></a>

### `recv_exact`

`function` | [server.py:128](../../server.py#L128)

```python
def recv_exact(conn, n: int) -> bytes
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `conn` |  |  |  |
| `n` | `int` |  |  |

**Returns:** `bytes`

*Called by:* [`handle_client`](#handle_client)

---

<a id="load_authorized_keys"></a>

### `load_authorized_keys`

`function` | [server.py:154](../../server.py#L154)

```python
def load_authorized_keys() -> set
```

**Returns:** `set`

*Called by:* [`verify_auth`](#verify_auth)

---

<a id="split_request"></a>

### `split_request`

`function` | [server.py:162](../../server.py#L162)

```python
def split_request(selector: str) -> tuple[str, dict]
```

Separa 'selector\x1fW=NN\x1fPK=..\x1fTS=..\x1fSIG=..' en (selector, campos).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `selector` | `str` |  |  |

**Returns:** `tuple[str, dict]`

---

<a id="verify_auth"></a>

### `verify_auth`

`function` | [server.py:176](../../server.py#L176)

```python
def verify_auth(base_selector: str, fields: dict) -> dict
```

Ed25519 signature over 'selector|ts[|nonce]'.

Key proof, no username.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `base_selector` | `str` |  |  |
| `fields` | `dict` |  |  |

**Returns:** `dict`

*Calls:* [`Identity.verify`](identity.py.md#identity-verify), [`fingerprint`](identity.py.md#fingerprint), [`load_authorized_keys`](#load_authorized_keys)

---

<a id="markdown_to_ansi"></a>

### `markdown_to_ansi`

`function` | [server.py:218](../../server.py#L218)

```python
def markdown_to_ansi(md_text: str) -> str
```

Markdown -> ANSI.

Sabor web (titulares, links numerados, code, hr) sin JS ni trackers. Links [txt](/sel) se vuelven '[n] txt' + tabla al final.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `md_text` | `str` |  |  |

**Returns:** `str`

*Called by:* [`render_selector`](#render_selector)

---

<a id="load_selectors"></a>

### `load_selectors`

`function` | [server.py:302](../../server.py#L302)

```python
def load_selectors()
```

*Called by:* [`main`](#main)

---

<a id="safe_print"></a>

### `safe_print`

`function` | [server.py:330](../../server.py#L330)

```python
def safe_print(*args, **kwargs)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `*args` |  |  |  |
| `**kwargs` |  |  |  |

---

<a id="restricted_exec"></a>

### `restricted_exec`

`function` | [server.py:334](../../server.py#L334)

```python
def restricted_exec(code: str, context_vars: dict) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `code` | `str` |  |  |
| `context_vars` | `dict` |  |  |

**Returns:** `str`

*Called by:* [`render_selector`](#render_selector)

---

<a id="image_to_ansi"></a>

### `image_to_ansi`

`function` | [server.py:392](../../server.py#L392)

```python
def image_to_ansi(image_path: str, width: int = 0) -> str
```

Thin wrapper over image_renderer (fast + GIF + cache). width=0 -> auto from terminal.

Keeps strict /public/ path sanitizing.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `image_path` | `str` |  |  |
| `width` | `int` | `0` |  |

**Returns:** `str`

*Called by:* [`render_selector`](#render_selector)

---

<a id="parse_query"></a>

### `parse_query`

`function` | [server.py:407](../../server.py#L407)

```python
def parse_query(selector: str) -> tuple[str, dict]
```

Parte '/base?nombre=Juan&edad=22' -> ('/base', {'nombre':'Juan',...}).

Anti-injection sanitizing: keys [a-zA-Z0-9_], max 32 chars, values max 200.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `selector` | `str` |  |  |

**Returns:** `tuple[str, dict]`

*Called by:* [`render_selector`](#render_selector)

---

<a id="sanitize_text"></a>

### `sanitize_text`

`function` | [server.py:427](../../server.py#L427)

```python
def sanitize_text(s: str, maxlen: int = 200) -> str
```

Strip ANSI, newlines and control chars for guestbook/user vars.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `s` | `str` |  |  |
| `maxlen` | `int` | `200` |  |

**Returns:** `str`

*Called by:* [`guestbook_add`](#guestbook_add), [`render_form_block`](#render_form_block), [`render_selector`](#render_selector)

---

<a id="guestbook_load"></a>

### `guestbook_load`

`function` | [server.py:438](../../server.py#L438)

```python
def guestbook_load() -> list
```

**Returns:** `list`

*Called by:* [`guestbook_add`](#guestbook_add), [`render_selector`](#render_selector)

---

<a id="guestbook_add"></a>

### `guestbook_add`

`function` | [server.py:446](../../server.py#L446)

```python
def guestbook_add(nick: str, msg: str)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nick` | `str` |  |  |
| `msg` | `str` |  |  |

*Calls:* [`guestbook_load`](#guestbook_load), [`sanitize_text`](#sanitize_text)

*Called by:* [`render_selector`](#render_selector)

---

<a id="render_form_block"></a>

### `render_form_block`

`function` | [server.py:457](../../server.py#L457)

```python
def render_form_block(action: str, inner: str) -> str
```

Turn <form action> + <input ...> into ANSI text + a machine block \x1fFORM:{json}\x1f so the client knows what to ask for.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `action` | `str` |  |  |
| `inner` | `str` |  |  |

**Returns:** `str`

*Calls:* [`sanitize_text`](#sanitize_text)

*Called by:* [`render_selector`](#render_selector)

---

<a id="render_selector"></a>

### `render_selector`

`function` | [server.py:490](../../server.py#L490)

```python
def render_selector(selector: str, selectors_db: dict, img_width: int = 0, auth: dict | None = None) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `selector` | `str` |  |  |
| `selectors_db` | `dict` |  |  |
| `img_width` | `int` | `0` |  |
| `auth` | `dict \| None` | `None` |  |

**Returns:** `str`

*Calls:* [`guestbook_add`](#guestbook_add), [`guestbook_load`](#guestbook_load), [`image_to_ansi`](#image_to_ansi), [`markdown_to_ansi`](#markdown_to_ansi), [`parse_query`](#parse_query), [`render_form_block`](#render_form_block), [`restricted_exec`](#restricted_exec), [`sanitize_text`](#sanitize_text)

---

<a id="handle_client"></a>

### `handle_client`

`function` | [server.py:667](../../server.py#L667)

```python
def handle_client(conn, addr, selectors_db)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `conn` |  |  |  |
| `addr` |  |  |  |
| `selectors_db` |  |  |  |

*Calls:* [`SecureSession.decrypt`](client.py.md#securesession-decrypt), [`SecureSession.derive_shared_key`](client.py.md#securesession-derive_shared_key), [`SecureSession.get_public_key_bytes`](client.py.md#securesession-get_public_key_bytes), [`SecureSession.__init__`](#securesession-__init__), [`load_server_key`](#load_server_key), [`recv_exact`](#recv_exact)

---

<a id="main"></a>

### `main`

`function` | [server.py:712](../../server.py#L712)

```python
def main()
```

*Calls:* [`load_selectors`](#load_selectors)

---

## Constants

<a id="host"></a>

### `HOST`

`constant` | [server.py:113](../../server.py#L113)

```python
HOST = '0.0.0.0'
```

---

<a id="port"></a>

### `PORT`

`constant` | [server.py:114](../../server.py#L114)

```python
PORT = 7070
```

---

<a id="selectors_file"></a>

### `SELECTORS_FILE`

`constant` | [server.py:115](../../server.py#L115)

```python
SELECTORS_FILE = 'selectors.json'
```

---

<a id="authorized_keys_file"></a>

### `AUTHORIZED_KEYS_FILE`

`constant` | [server.py:116](../../server.py#L116)

```python
AUTHORIZED_KEYS_FILE = 'server_authorized_keys'
```

---

<a id="max_selector_len"></a>

### `MAX_SELECTOR_LEN`

`constant` | [server.py:117](../../server.py#L117)

```python
MAX_SELECTOR_LEN = 512
```

---

<a id="max_content_len"></a>

### `MAX_CONTENT_LEN`

`constant` | [server.py:118](../../server.py#L118)

```python
MAX_CONTENT_LEN = 1024 * 1024
```

---

<a id="max_python_output"></a>

### `MAX_PYTHON_OUTPUT`

`constant` | [server.py:119](../../server.py#L119)

```python
MAX_PYTHON_OUTPUT = 50 * 1024
```

---

<a id="python_timeout"></a>

### `PYTHON_TIMEOUT`

`constant` | [server.py:120](../../server.py#L120)

```python
PYTHON_TIMEOUT = 30.0
```

---

<a id="max_encrypted_len"></a>

### `MAX_ENCRYPTED_LEN`

`constant` | [server.py:121](../../server.py#L121)

```python
MAX_ENCRYPTED_LEN = 64 * 1024
```

---

<a id="auth_max_skew"></a>

### `AUTH_MAX_SKEW`

`constant` | [server.py:122](../../server.py#L122)

```python
AUTH_MAX_SKEW = 120
```

---

<a id="quiet"></a>

### `QUIET`

`constant` | [server.py:123](../../server.py#L123)

```python
QUIET = os.environ.get('GOPHER2_QUIET') == '1'
```

---

<a id="guestbook_file"></a>

### `GUESTBOOK_FILE`

`constant` | [server.py:435](../../server.py#L435)

```python
GUESTBOOK_FILE = 'guestbook.json'
```

---

<a id="guestbook_max"></a>

### `GUESTBOOK_MAX`

`constant` | [server.py:436](../../server.py#L436)

```python
GUESTBOOK_MAX = 50
```

---
