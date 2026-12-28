# Transform (Rust WASM Playground)

A lightweight Rust/WebAssembly rewrite of the original `transform-go` toolbox. It provides a browser UI (`www/`) backed entirely by the `wasm_core` crate compiled to WebAssembly. Current features include:

- UUID & ULID generation (v1-v8, GUID uppercase)
- User-Agent catalog with quick filtering
- Base encoders/decoders + hash digests
- Encryption with a shared key (AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305, XChaCha20-Poly1305, Ascon), a password or a post-quantum key pair ([age](https://age-encryption.org) files)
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
