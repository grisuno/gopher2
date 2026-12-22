# Architecture

## Internal Dependencies

- `client.py` -> `identity.py`
- `client.py` -> `image_renderer.py`
- `server.py` -> `ansi_widgets.py`
- `server.py` -> `identity.py`
- `server.py` -> `image_renderer.py`
- `tests/test_smoke.py` -> `client.py`
- `tests/test_smoke.py` -> `identity.py`
- `tests/test_smoke.py` -> `image_renderer.py`
- `tui.py` -> `app.py`
- `tui.py` -> `client.py`
- `tui.py` -> `identity.py`
- `tui.py` -> `image_renderer.py`

## External Imports

- `ansi_widgets.py` -> math, time, typing
- `app.py` -> os
- `client.py` -> argparse, base64, cryptography.exceptions, cryptography.hazmat.primitives, cryptography.hazmat.primitives.asymmetric, cryptography.hazmat.primitives.ciphers.aead, cryptography.hazmat.primitives.kdf.hkdf, json, logging, os, re, shutil, socket, sys, time, urllib.parse
- `identity.py` -> argparse, cryptography.hazmat.primitives, cryptography.hazmat.primitives.asymmetric, json, os, sys, time
- `image_renderer.py` -> PIL, functools, os, re, shutil, typing
- `server.py` -> PIL, cryptography.hazmat.primitives, cryptography.hazmat.primitives.asymmetric, cryptography.hazmat.primitives.ciphers.aead, cryptography.hazmat.primitives.kdf.hkdf, datetime, html, io, json, logging, os, re, signal, socket, sys, threading, time, urllib.parse
- `tests/test_smoke.py` -> os, sys
- `tui.py` -> argparse, functools, json, os, rich.text, textual, textual.binding, textual.command, textual.containers, textual.screen, textual.widgets, threading, time, urllib.parse
