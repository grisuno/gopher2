# gopher2 Architecture and Execution Flows

[Back to index](index.md)

## Architecture Overview

3 components stacked in 2 dependency tiers (weighted Eades-Lin-Smyth ordering: arrows point from dependent to dependency, top to bottom). Labels are import counts, thick arrows the top quartile; 0 transitively implied edges are omitted. Dashed red arrows are upward dependencies: the smallest set of imports that closes every cycle and breaks the layering. Cyan components hold entry points. Interactive version: `readmenator-apidocs/index.html#/flows`.

Upward dependencies to fix first: `root: server` -> `root: tui` (1 imports)

```mermaid
flowchart TB
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    subgraph lane_0["Tier 1 - entry / orchestration"]
        direction LR
        n_c0["root: tui<br/>4 files, 139 symbols<br/>Core / utility"]:::entry
        n_d__root_["(root)<br/>1 files, 2 symbols<br/>Core / utility"]:::default
    end
    subgraph lane_1["Tier 2 - foundation"]
        direction LR
        n_c1["root: server<br/>3 files, 51 symbols<br/>Presentation / entry"]:::entry
    end
    n_c0 ==>|"2"| n_c1
    n_c0 <-.-|"1 upward"| n_c1
    linkStyle 1 stroke:#f87171,stroke-width:2px;
    n_c0 ~~~ n_c1
```

---

## Execution Flows

Entry points are scored from `__main__` guards, `main` functions, entry-style names and files, and call-graph sources. Each flow walks resolved calls in call-site order (depth <= 4, <= 40 steps); numbers give the call order, dashed arrows revisit an already expanded callee, red arrows are recursion. Interactive version with zoom and per-node docs: `readmenator-apidocs/index.html#/flows`.

### `server.main`

`server.py:712`, score 9: entry-style name `main`; defined in entry file `server.py`; called from the `__main__` guard.

Control flow:

```mermaid
flowchart TB
    classDef decision fill:#1e1b4b,stroke:#a78bfa,color:#ede9fe;
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_s1(["start server.main"]):::entry
    n_s2["load_selectors()"]:::default
    n_s3{"not QUIET?"}:::decision
    n_s4[/"try"/]:::default
    n_s5{{"while True"}}:::decision
    n_s6["close()"]:::default
    n_s7(["end"]):::entry
    n_s1 --> n_s2
    n_s2 --> n_s3
    n_s3 -->|"yes"| n_s4
    n_s3 -->|"no"| n_s4
    n_s4 --> n_s5
    n_s5 -.->|"each"| n_s5
    n_s5 -->|"done"| n_s6
    n_s4 -->|"except KeyboardInterrupt"| n_s6
    n_s6 --> n_s7
    linkStyle 5 stroke:#f87171,stroke-width:2px;
```

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_server_py__main["server.main<br/>server.py:712"]:::entry
    n_server_py__load_selectors["server.load_selectors<br/>server.py:302"]:::default
    n_server_py__main -->|"1"| n_server_py__load_selectors
```

### `client (__main__)`

`client.py:719`, score 8: `if __name__ == "__main__"` guard.

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    classDef external fill:#1a1530,stroke:#a78bfa,color:#ede9fe;
    n_client_py___main_["client (__main__)<br/>client.py"]:::entry
    n_client_py__main["client.main<br/>client.py:669"]:::default
    n_client_py__forget_server_fingerprint["client.forget_server_fingerprint<br/>client.py:141"]:::default
    n_client_py__get_known_hosts_path["client.get_known_hosts_path<br/>client.py:119"]:::default
    n_identity_py__gopher2_home["identity.gopher2_home<br/>identity.py:13"]:::external
    n_client_py__browse["client.browse<br/>Browser mode (no trackers): back/forward hist...<br/>client.py:569"]:::default
    n_client_py__fetch_gopher2["client.fetch_gopher2<br/>Return (content, host, port, connection) so a...<br/>client.py:341"]:::default
    n_client_py__Gopher2Connection["client.Gopher2Connection<br/>Persistent encrypted connection (X25519 + HKD...<br/>client.py:216"]:::default
    n_client_py___term_width["client._term_width<br/>client.py:155"]:::default
    n_client_py__play_animation_if_needed["client.play_animation_if_needed<br/>Play the animation if base_selector == '/anim'.<br/>client.py:364"]:::default
    n_client_py__SecureSession["client.SecureSession<br/>Negotiates an ephemeral AES key via ECDH (X25...<br/>client.py:26"]:::default
    n_client_py__get_public_key_bytes["client.SecureSession.get_public_key_bytes<br/>Return the serialized public key (32 bytes).<br/>client.py:49"]:::default
    n_client_py__get_saved_fingerprint["client.get_saved_fingerprint<br/>client.py:127"]:::default
    n_client_py__derive_shared_key["client.SecureSession.derive_shared_key<br/>Deriva la clave compartida usando ECDH + HKDF.<br/>client.py:56"]:::default
    n_client_py__encrypt["client.SecureSession.encrypt<br/>Encrypt plaintext -#gt; nonce (12) + ciphertext...<br/>client.py:77"]:::default
    n_client_py__decrypt["client.SecureSession.decrypt<br/>Decrypt nonce + ciphertext -#gt; plaintext.<br/>client.py:87"]:::default
    n_client_py__display_content["client.display_content<br/>Display content.<br/>client.py:503"]:::default
    n_client_py__extract_links["client.extract_links<br/>Split machine block LINKS:a|b -#gt; (clean text,...<br/>client.py:467"]:::default
    n_client_py__extract_forms["client.extract_forms<br/>Separa bloques FORM:{json} -#gt; (texto limpio,...<br/>client.py:477"]:::default
    n_client_py___navigate["client._navigate<br/>Resolve link (internal or gopher://) -#gt; (hist...<br/>client.py:543"]:::default
    n_client_py___submit_form["client._submit_form<br/>Ask field by field in the terminal.<br/>client.py:553"]:::default
    n_client_py__build_query["client.build_query<br/>action + dict -#gt; '/base?k=v&...' con quote.<br/>client.py:494"]:::default
    n_client_py___main_ -->|"1"| n_client_py__main
    n_client_py__main -->|"1"| n_client_py__forget_server_fingerprint
    n_client_py__forget_server_fingerprint -->|"1"| n_client_py__get_known_hosts_path
    n_client_py__get_known_hosts_path -->|"1"| n_identity_py__gopher2_home
    n_client_py__main -->|"2"| n_client_py__browse
    n_client_py__browse -->|"1"| n_client_py__fetch_gopher2
    n_client_py__fetch_gopher2 -->|"1"| n_client_py__Gopher2Connection
    n_client_py__fetch_gopher2 -->|"2"| n_client_py___term_width
    n_client_py__browse -->|"2"| n_client_py__play_animation_if_needed
    n_client_py__play_animation_if_needed -->|"1"| n_client_py__SecureSession
    n_client_py__play_animation_if_needed -->|"2"| n_client_py__get_public_key_bytes
    n_client_py__play_animation_if_needed -->|"3"| n_client_py__get_saved_fingerprint
    n_client_py__play_animation_if_needed -->|"4"| n_client_py__derive_shared_key
    n_client_py__play_animation_if_needed -->|"5"| n_client_py__encrypt
    n_client_py__play_animation_if_needed -->|"6"| n_client_py__decrypt
    n_client_py__browse -->|"3"| n_client_py__display_content
    n_client_py__display_content -->|"1"| n_client_py__extract_links
    n_client_py__display_content -->|"2"| n_client_py__extract_forms
    n_client_py__browse -->|"4"| n_client_py___navigate
    n_client_py__browse -->|"5"| n_client_py___submit_form
    n_client_py__browse -->|"6"| n_client_py__build_query
    n_client_py__main -.-> n_client_py__fetch_gopher2
    n_client_py__main -.-> n_client_py__play_animation_if_needed
    n_client_py__main -.-> n_client_py__display_content
```

Cross-file sequence:

```mermaid
sequenceDiagram
    autonumber
    participant p_client_py as client.py
    participant p_identity_py as identity.py
    p_client_py->>p_identity_py: gopher2_home()
```

### `identity (__main__)`

`identity.py:186`, score 8: `if __name__ == "__main__"` guard.

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_identity_py___main_["identity (__main__)<br/>identity.py"]:::entry
    n_identity_py__main["identity.main<br/>identity.py:150"]:::default
    n_identity_py__load_or_create["identity.Identity.load_or_create<br/>identity.py:37"]:::default
    n_identity_py__identity_path["identity.identity_path<br/>identity.py:17"]:::default
    n_identity_py__gopher2_home["identity.gopher2_home<br/>identity.py:13"]:::default
    n_identity_py__TrustStore["identity.TrustStore<br/>identity.py:78"]:::default
    n_identity_py__attest["identity.TrustStore.attest<br/>identity.py:114"]:::default
    n_identity_py__sign["identity.Identity.sign<br/>identity.py:65"]:::default
    n_identity_py__get["identity.TrustStore.get<br/>identity.py:98"]:::default
    n_identity_py___save["identity.TrustStore._save<br/>identity.py:91"]:::default
    n_identity_py__set_level["identity.TrustStore.set_level<br/>identity.py:106"]:::default
    n_identity_py__score["identity.TrustStore.score<br/>identity.py:137"]:::default
    n_identity_py__verify_attestation["identity.TrustStore.verify_attestation<br/>identity.py:130"]:::default
    n_identity_py__verify["identity.Identity.verify<br/>identity.py:69"]:::default
    n_identity_py___main_ -->|"1"| n_identity_py__main
    n_identity_py__main -->|"1"| n_identity_py__load_or_create
    n_identity_py__load_or_create -->|"1"| n_identity_py__identity_path
    n_identity_py__identity_path -->|"1"| n_identity_py__gopher2_home
    n_identity_py__main -->|"2"| n_identity_py__gopher2_home
    n_identity_py__main -->|"3"| n_identity_py__TrustStore
    n_identity_py__main -->|"4"| n_identity_py__attest
    n_identity_py__attest -->|"1"| n_identity_py__sign
    n_identity_py__attest -->|"2"| n_identity_py__get
    n_identity_py__attest -->|"3"| n_identity_py___save
    n_identity_py__main -->|"5"| n_identity_py__set_level
    n_identity_py__set_level -.-> n_identity_py__get
    n_identity_py__set_level -.-> n_identity_py___save
    n_identity_py__main -.-> n_identity_py__get
    n_identity_py__main -->|"6"| n_identity_py__score
    n_identity_py__score -.-> n_identity_py__get
    n_identity_py__score -->|"1"| n_identity_py__verify_attestation
    n_identity_py__verify_attestation -->|"1"| n_identity_py__verify
```

---
