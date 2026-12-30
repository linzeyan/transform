# Transform (Rust WASM Playground)

A lightweight Rust/WebAssembly rewrite of the original `transform-go` toolbox. It provides a browser UI (`www/`) backed entirely by the `wasm_core` crate compiled to WebAssembly. Current features include:

- UUID & ULID generation (v1-v8, GUID uppercase)
- User-Agent catalog with quick filtering
- Base16, 32, 64, 85 and 91 on one page, both ways, from text or a file; hash digests
- Encryption with a shared key (AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305, XChaCha20-Poly1305, Ascon), a password, or a post-quantum (PQC) key pair: ML-KEM-768 + X25519 in [age](https://age-encryption.org) files, ML-KEM-1024 in CMS files ([with OpenSSL](#ml-kem-1024-files-and-openssl))
- SSH key pairs in OpenSSH format: post-quantum (PQC) ML-DSA-87 + ECDSA P-384 (OpenSSH 10.7 or later) and ML-DSA-44 + Ed25519 (10.6 or later), or ECDSA P-521 and P-384
- URL & JWT encode/decode helpers
- Number-base converter, IPv4 calculator
- Cron expressions in words, field by field, with their next runs in any zone, and a builder that writes them
- JSON ⇄ YAML/TOML/XML/JSON Schema/Go Struct conversions
- Markdown ⇄ HTML pair tool driven by the wasm module
- HTML and SVG preview in a sandbox, with scripts and network off until you turn them on; an SVG can be saved as a PNG of any width or copied as a data URI
- Regular expressions as JavaScript runs them: matches marked in the text, their groups, and replacements
- JSON Path ([RFC 9535](https://www.rfc-editor.org/rfc/rfc9535)): the values a path picks, or where each of them is
- Colours in every CSS notation, with their WCAG contrast and eleven shades
- curl commands as code in JavaScript, Python, Go, Rust, Swift, Java, C#, PHP and Ruby

The page speaks English and Traditional Chinese (正體中文). It follows the browser's language, and the menu in the sidebar changes it.

### ML-KEM-1024 files and OpenSSL

OpenSSL 3.6 or later opens the CMS files the page writes, and the page takes keys made by OpenSSL:

```bash
openssl genpkey -algorithm ML-KEM-1024 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem

openssl cms -decrypt -inform DER -in report.pdf.p7m -inkey private.pem -out report.pdf  # a file
openssl cms -decrypt -inform PEM -in message.pem -inkey private.pem                     # text copied from the page
```

The page opens what `openssl cms -encrypt` writes for an ML-KEM-1024 certificate when it is run with `-binary -aes-256-gcm` and without `-stream`.

## Project layout

```
transform/
├── Makefile             # convenience tasks (fmt, lint, build)
├── wasm_core/           # Rust crate compiled to WebAssembly
├── scripts/             # check-i18n.mjs: every text on the page has a translation
└── www/                 # static frontend (vanilla JS + CSS), translations in www/i18n/
```

## Prerequisites

- Rust toolchain (1.78+ recommended) with `wasm32-unknown-unknown` target
- `wasm-pack` in `PATH` for `make build`
- Node/npm (only if you plan to serve `www/` via your own dev server)

Install requirements:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack # if not already installed
```

## Common tasks

```bash
make fmt          # cargo fmt on wasm_core
make lint         # cargo clippy -D warnings (passes after this change)
make check-i18n   # fails on text without a translation (also part of build)
make build        # wasm-pack build --target web --out-dir www/pkg
make serve        # simple static dev server for www/ (see Makefile)
```

You can also run tests directly:

```bash
cd wasm_core
cargo test
```

## Running locally

1. Build the wasm bundle:
   ```bash
   make build
   ```
2. Serve the `www/` directory (use `make serve` or your own static server).
3. Visit `http://localhost:3000` (default from the Makefile server) to use the tools.

## Continuous integration

GitHub Actions (`.github/workflows/ci.yml`) ensures formatting, linting, and tests stay green on every push/PR.

## Sponsor

Donations are voluntary and don't unlock anything. Besides Ko-fi, you can send [USDT or BTC](https://linzeyan.github.io/support/).

<a href="https://ko-fi.com/C7A32D2NFU"><img height="36" src="https://storage.ko-fi.com/cdn/kofi6.png?v=6" alt="Buy Me a Coffee at ko-fi.com"></a>
