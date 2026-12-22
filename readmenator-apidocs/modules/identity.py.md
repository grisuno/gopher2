# `identity`

> Source: [identity.py:1](../../identity.py#L1) | language `py` | coverage 5.0% | [API index](../index.md)

identity.py

## Contents

- **Classes:** [`Identity`](#identity), [`TrustStore`](#truststore)
- **Functions:** [`gopher2_home`](#gopher2_home), [`identity_path`](#identity_path), [`trust_path`](#trust_path), [`fingerprint`](#fingerprint), [`main`](#main)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class Identity
    Identity : __init__()
    Identity : load_or_create()
    Identity : public_hex()
    Identity : fingerprint()
    Identity : sign()
    Identity : verify()
    class TrustStore
    TrustStore : __init__()
    TrustStore : get()
    TrustStore : set_level()
    TrustStore : attest()
    TrustStore : verify_attestation()
    TrustStore : score()
```

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_identity_py__identity_path(["identity_path"])
    n_identity_py__gopher2_home(["gopher2_home"])
    n_identity_py__trust_path(["trust_path"])
    n_identity_py__Identity_load_or_create(["Identity.load_or_create"])
    n_identity_py__Identity_fingerprint(["Identity.fingerprint"])
    n_identity_py__fingerprint(["fingerprint"])
    n_identity_py__TrustStore___init__(["TrustStore.__init__"])
    n_identity_py__TrustStore_set_level(["TrustStore.set_level"])
    n_identity_py__TrustStore_get(["TrustStore.get"])
    n_identity_py__TrustStore_attest(["TrustStore.attest"])
    n_identity_py__Identity_sign(["Identity.sign"])
    n_identity_py__TrustStore_verify_attestation(["TrustStore.verify_attestation"])
    n_identity_py__Identity_verify(["Identity.verify"])
    n_identity_py__TrustStore_score(["TrustStore.score"])
    n_identity_py__main(["main"])
    n_identity_py__identity_path --> n_identity_py__gopher2_home
    n_identity_py__trust_path --> n_identity_py__gopher2_home
    n_identity_py__Identity_load_or_create --> n_identity_py__identity_path
    n_identity_py__Identity_fingerprint --> n_identity_py__fingerprint
    n_identity_py__TrustStore___init__ --> n_identity_py__trust_path
    n_identity_py__TrustStore_set_level --> n_identity_py__TrustStore_get
    n_identity_py__TrustStore_attest --> n_identity_py__Identity_sign
    n_identity_py__TrustStore_attest --> n_identity_py__TrustStore_get
    n_identity_py__TrustStore_verify_attestation --> n_identity_py__Identity_verify
    n_identity_py__TrustStore_score --> n_identity_py__TrustStore_get
    n_identity_py__TrustStore_score --> n_identity_py__TrustStore_verify_attestation
    n_identity_py__main --> n_identity_py__Identity_load_or_create
    n_identity_py__main --> n_identity_py__TrustStore___init__
    n_identity_py__main --> n_identity_py__TrustStore_attest
    n_identity_py__main --> n_identity_py__TrustStore_get
    n_identity_py__main --> n_identity_py__TrustStore_score
    n_identity_py__main --> n_identity_py__TrustStore_set_level
    n_identity_py__main --> n_identity_py__gopher2_home
```

## Classes

<a id="identity"></a>

### `Identity`

`class` | [identity.py:32](../../identity.py#L32)

```python
class Identity
```

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#identity-__init__) | constructor |  |
| [`load_or_create`](#identity-load_or_create) | classmethod |  |
| [`public_hex`](#identity-public_hex) | property |  |
| [`fingerprint`](#identity-fingerprint) | property |  |
| [`sign`](#identity-sign) | method |  |
| [`verify`](#identity-verify) | staticmethod |  |

<a id="identity-__init__"></a>

#### `Identity.__init__`

`constructor` | [identity.py:33](../../identity.py#L33)

```python
def __init__(self, private_key)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `private_key` |  |  |  |

<a id="identity-load_or_create"></a>

#### `Identity.load_or_create`

`classmethod` | [identity.py:37](../../identity.py#L37)

Decorators: `@classmethod`

```python
def load_or_create(cls, path: str | None = None) -> 'Identity'
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `path` | `str \| None` | `None` |  |

**Returns:** `'Identity'`

*Calls:* [`identity_path`](#identity_path)

*Called by:* [`get_identity`](client.py.md#get_identity), [`main`](#main)

<a id="identity-public_hex"></a>

#### `Identity.public_hex`

`property` | [identity.py:56](../../identity.py#L56)

Decorators: `@property`

```python
def public_hex(self) -> str
```

**Returns:** `str`

<a id="identity-fingerprint"></a>

#### `Identity.fingerprint`

`property` | [identity.py:62](../../identity.py#L62)

Decorators: `@property`

```python
def fingerprint(self) -> str
```

**Returns:** `str`

*Calls:* [`fingerprint`](#fingerprint)

<a id="identity-sign"></a>

#### `Identity.sign`

`method` | [identity.py:65](../../identity.py#L65)

```python
def sign(self, data: bytes) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `data` | `bytes` |  |  |

**Returns:** `str`

*Called by:* [`TrustStore.attest`](#truststore-attest)

<a id="identity-verify"></a>

#### `Identity.verify`

`staticmethod` | [identity.py:69](../../identity.py#L69)

Decorators: `@staticmethod`

```python
def verify(pub_hex: str, data: bytes, sig_hex: str) -> bool
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pub_hex` | `str` |  |  |
| `data` | `bytes` |  |  |
| `sig_hex` | `str` |  |  |

**Returns:** `bool`

*Called by:* [`TrustStore.verify_attestation`](#truststore-verify_attestation), [`verify_auth`](server.py.md#verify_auth)

---

<a id="truststore"></a>

### `TrustStore`

`class` | [identity.py:78](../../identity.py#L78)

```python
class TrustStore
```

**Members**

| Member | Kind | Summary |
|---|---|---|
| [`__init__`](#truststore-__init__) | constructor |  |
| [`get`](#truststore-get) | method |  |
| [`set_level`](#truststore-set_level) | method |  |
| [`attest`](#truststore-attest) | method |  |
| [`verify_attestation`](#truststore-verify_attestation) | staticmethod |  |
| [`score`](#truststore-score) | method |  |

<a id="truststore-__init__"></a>

#### `TrustStore.__init__`

`constructor` | [identity.py:79](../../identity.py#L79)

```python
def __init__(self, path: str | None = None)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `path` | `str \| None` | `None` |  |

*Calls:* [`trust_path`](#trust_path)

*Called by:* [`main`](#main)

<a id="truststore-get"></a>

#### `TrustStore.get`

`method` | [identity.py:98](../../identity.py#L98)

```python
def get(self, peer: str) -> dict
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `peer` | `str` |  |  |

**Returns:** `dict`

*Called by:* [`TrustStore.attest`](#truststore-attest), [`TrustStore.score`](#truststore-score), [`TrustStore.set_level`](#truststore-set_level), [`main`](#main)

<a id="truststore-set_level"></a>

#### `TrustStore.set_level`

`method` | [identity.py:106](../../identity.py#L106)

```python
def set_level(self, peer: str, level: int, notes: str = '') -> dict
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `peer` | `str` |  |  |
| `level` | `int` |  |  |
| `notes` | `str` | `''` |  |

**Returns:** `dict`

*Calls:* [`TrustStore.get`](#truststore-get)

*Called by:* [`main`](#main)

<a id="truststore-attest"></a>

#### `TrustStore.attest`

`method` | [identity.py:114](../../identity.py#L114)

```python
def attest(self, peer: str, identity: Identity) -> dict
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `peer` | `str` |  |  |
| `identity` | `Identity` |  |  |

**Returns:** `dict`

*Calls:* [`Identity.sign`](#identity-sign), [`TrustStore.get`](#truststore-get)

*Called by:* [`main`](#main)

<a id="truststore-verify_attestation"></a>

#### `TrustStore.verify_attestation`

`staticmethod` | [identity.py:130](../../identity.py#L130)

Decorators: `@staticmethod`

```python
def verify_attestation(att: dict) -> bool
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `att` | `dict` |  |  |

**Returns:** `bool`

*Calls:* [`Identity.verify`](#identity-verify)

*Called by:* [`TrustStore.score`](#truststore-score)

<a id="truststore-score"></a>

#### `TrustStore.score`

`method` | [identity.py:137](../../identity.py#L137)

```python
def score(self, peer: str) -> int
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `peer` | `str` |  |  |

**Returns:** `int`

*Calls:* [`TrustStore.get`](#truststore-get), [`TrustStore.verify_attestation`](#truststore-verify_attestation)

*Called by:* [`main`](#main)

---

## Functions

<a id="gopher2_home"></a>

### `gopher2_home`

`function` | [identity.py:13](../../identity.py#L13)

```python
def gopher2_home() -> str
```

**Returns:** `str`

*Called by:* [`get_known_hosts_path`](client.py.md#get_known_hosts_path), [`identity_path`](#identity_path), [`main`](#main), [`trust_path`](#trust_path)

---

<a id="identity_path"></a>

### `identity_path`

`function` | [identity.py:17](../../identity.py#L17)

```python
def identity_path() -> str
```

**Returns:** `str`

*Calls:* [`gopher2_home`](#gopher2_home)

*Called by:* [`Identity.load_or_create`](#identity-load_or_create)

---

<a id="trust_path"></a>

### `trust_path`

`function` | [identity.py:21](../../identity.py#L21)

```python
def trust_path() -> str
```

**Returns:** `str`

*Calls:* [`gopher2_home`](#gopher2_home)

*Called by:* [`TrustStore.__init__`](#truststore-__init__)

---

<a id="fingerprint"></a>

### `fingerprint`

`function` | [identity.py:25](../../identity.py#L25)

```python
def fingerprint(pub_hex: str) -> str
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pub_hex` | `str` |  |  |

**Returns:** `str`

*Called by:* [`Identity.fingerprint`](#identity-fingerprint), [`verify_auth`](server.py.md#verify_auth)

---

<a id="main"></a>

### `main`

`function` | [identity.py:150](../../identity.py#L150)

```python
def main(argv=None)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `argv` |  | `None` |  |

*Calls:* [`Identity.load_or_create`](#identity-load_or_create), [`TrustStore.__init__`](#truststore-__init__), [`TrustStore.attest`](#truststore-attest), [`TrustStore.get`](#truststore-get), [`TrustStore.score`](#truststore-score), [`TrustStore.set_level`](#truststore-set_level), [`gopher2_home`](#gopher2_home)

---
