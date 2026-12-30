/* tslint:disable */
/* eslint-disable */
/**
 * Wasm entry point that installs a panic hook so Rust panics appear in the browser console.
 */
export function wasm_start(): void;
/**
 * Decodes a text payload and returns the raw bytes so callers can trigger file downloads
 * when the decoded data is not valid UTF-8.
 */
export function decode_content_bytes(kind: string, input: string): Uint8Array;
/**
 * Hashes input bytes with common digests (MD5, SHA1/2/3, CRC32/64, FNV, Adler) and
 * returns a JS map keyed by algorithm name so callers can render many digests at once.
 */
export function hash_content(input: string): any;
/**
 * Hashes arbitrary bytes (including uploaded files) using the same digest set used for text.
 */
export function hash_content_bytes(input: Uint8Array): any;
/**
 * Computes HMAC digests (SHA1/2/3 families) for the provided key+message and
 * returns them as a JS map, keeping the UI preview in sync with the plain-hash output.
 */
export function hash_content_hmac(input: string, key: string): any;
/**
 * Formats or minifies structured content (JSON, XML, YAML, TOML) while preserving semantics,
 * mirroring the "Prettify / Minify" buttons in the UI.
 */
export function format_content_text(format: string, input: string, minify: boolean): string;
/**
 * Converts image bytes (JPG/PNG/WebP/AVIF) and returns data URLs for download in the UI.
 */
export function convert_image_format(from: string, to: string, bytes: Uint8Array, options: any): any;
/**
 * Converts one image file, stamping the watermark first when one is given.
 */
export function convert_image_file(from: string, to: string, bytes: Uint8Array, file_name: string, options: any, watermark: any): ConvertedImage;
/**
 * Converts Markdown to HTML using the same rules as the web playground so previews
 * look identical between Rust tests and the browser.
 */
export function markdown_to_html_text(input: string): string;
/**
 * Converts HTML snippets back into Markdown, enabling round-trip formatting checks in tests/UI.
 */
export function html_to_markdown_text(input: string): string;
/**
 * Parses a number expressed in binary/octal/decimal/hex and returns all four representations,
 * making it easy for the UI to cross-display values (e.g., `0x10` → `"16"` and `"10000"`).
 */
export function convert_number_base(base: string, value: string): any;
/**
 * Converts a numeric value between bit/byte units (bit, byte, kilo/mega/giga/tera in both)
 * returning a JS map so the UI can show every unit side-by-side.
 */
export function convert_units(unit: string, value: string): any;
/**
 * Computes HMAC digests for arbitrary bytes (such as file payloads) so file hashing
 * behaves consistently with text hashing in the UI.
 */
export function hash_content_hmac_bytes(input: Uint8Array, key: Uint8Array): any;
/**
 * Produces a bcrypt hash with an optional pre-specified salt; errors if the cost is outside 4-31.
 * Example: providing your own 22-char bcrypt-base64 salt keeps results reproducible in tests.
 */
export function bcrypt_hash(password: string, cost: number, salt_b64?: string | null): string;
/**
 * Verifies a plaintext password against a bcrypt hash, returning `true` on success without panics.
 */
export function bcrypt_verify(password: string, hash: string): boolean;
/**
 * Hashes a password with Argon2 (i/d/id) using caller-supplied parameters; generates a random salt
 * when one is not provided and returns the encoded PHC string ready for verification elsewhere.
 */
export function argon2_hash(password: string, salt_b64: string | null | undefined, time_cost: number, memory_kib: number, parallelism: number, hash_len: number, variant: string): string;
/**
 * Verifies a password against an Argon2 PHC string, returning `false` for mismatches
 * and bubbling up malformed encodings as JavaScript errors for clearer UI messaging.
 */
export function argon2_verify(password: string, encoded: string): boolean;
/**
 * Converts between structured-text formats (JSON, YAML, TOML, XML, etc.) using the shared
 * `convert` helpers so the web UI can provide format-to-format transforms in one call.
 */
export function transform_format(from: string, to: string, input: string): string;
export function convert_tabular_format(from: string, to: string, data: Uint8Array): TabularConversionResult;
/**
 * Inspects IPv4/IPv6 strings, CIDR blocks, or IPv4 ranges and returns a rich
 * breakdown (network, broadcast, total hosts, binary masks) for display in the UI.
 */
export function ipv4_info(input: string): any;
/**
 * Percent-encodes a string for URL query contexts while keeping spaces as `+`
 * to match the browser form-encoding convention.
 */
export function url_encode(input: string): string;
/**
 * Decodes URL-encoded strings, treating `+` as space to align with form submissions.
 */
export function url_decode(input: string): string;
/**
 * Builds an HMAC-signed JWT from a JSON payload and secret, defaulting to HS256 when
 * the algorithm input is empty; returns the compact token string.
 */
export function jwt_encode(payload_input: string, secret: string, algorithm: string): string;
/**
 * Decodes a JWT, returning pretty-printed header/payload text plus the algorithm and raw
 * signature segment; with a secret, HS256/384/512 signatures are checked against it.
 */
export function jwt_decode(token: string, secret: string): any;
/**
 * The lines that differ between two texts, with the changed words in each
 * marked: `{ blocks: [{ old_start, new_start, old, new }], stats }`.
 */
export function generate_text_diff(old_text: string, new_text: string): any;
/**
 * Generate unified diff format string (git-style diff)
 */
export function generate_unified_text_diff(old_text: string, new_text: string, old_name: string, new_name: string): string;
/**
 * Generates UUID-style identifiers across all supported variants (v1-v8, GUID, ULID).
 * Returns a JS map keyed by the variant name so the UI can render every example side by side.
 */
export function generate_uuids(): any;
export function generate_user_agents(browser: string, os: string): any;
/**
 * Every encoding of a text or a file as `{ text, length }`: what the page shows of it.
 */
export function encode_content_preview(data: Uint8Array, limit: number): any;
/**
 * One encoding, whole.
 */
export function encode_content_as(kind: string, data: Uint8Array): string;
/**
 * Parses MySQL `CREATE TABLE` DDL and emits deterministic sample `INSERT` statements,
 * letting the frontend show plausible rows without connecting to a database.
 */
export function generate_insert_statements(schema: string, rows: number, overrides: any): string;
/**
 * Parses MySQL DDL and returns column-level metadata (type, default, enum values, min/max)
 * so the UI can surface validation hints next to each field.
 */
export function inspect_schema(schema: string): any;
/**
 * Parses one or more PEM/DER certificates (including full chains) and surfaces
 * human-readable metadata for each certificate so the UI can render details
 * without shipping OpenSSL to the browser.
 */
export function inspect_certificates(input: string): any;
/**
 * Computes a TOTP value following RFC 6238 for the supplied Base32 secret and parameters.
 * Example: `totp_token("JBSWY3DPEHPK3PXP", "SHA256", 30, 6)` returns a code plus metadata.
 */
export function totp_token(secret: string, algorithm: string, period: number, digits: number): any;
/**
 * Decodes a text payload using the specified format (Base32/64/85/91 or hex) and returns UTF-8 text.
 * On failure the error message matches the variant, making it easier to surface in the UI.
 */
export function decode_content(kind: string, input: string): string;
/**
 * Generates `count` random strings with per-class minimums (digits/upper/lower/symbols),
 * exclusion lists, and optional leading-zero guard—mirrors the "password / random string" UI.
 */
export function random_number_sequences(length: number, count: number, allow_leading_zero: boolean, digits: string, include_lowercase: boolean, include_uppercase: boolean, symbols: string, exclude_chars: string, min_digits: number, min_lowercase: number, min_uppercase: number, min_symbols: number): any;
/**
 * Generates digit-only sequences within an inclusive numeric range while enforcing the UI length
 * cap; used when the Random tool is restricted to numbers without leading zeros.
 */
export function random_numeric_range_sequences(count: number, min: string, max: string, max_length: number): any;
/**
 * Generates an unencrypted SSH key pair in OpenSSH format.
 * `key_type`: "mldsa87-p384", "mldsa44-ed25519", "ecdsa-p521" or "ecdsa-p384". `comment`:
 * appended to the public key. Security-key types (`*-sk`) need the hardware token, so a page
 * can't make them.
 */
export function generate_ssh_key(key_type: string, comment: string): any;
/**
 * Renders a 250×250 QR code for OTP, WiFi, or custom payloads. Accepts a kind (otp/wifi/custom),
 * output format (png/jpg/svg/webp), and a JSON payload that mirrors the UI fields.
 */
export function generate_qr_code(kind: string, format: string, payload: any): any;
/**
 * Parses one or more QR codes embedded in a bitmap (PNG/JPG/WebP/AVIF) and
 * returns their textual payloads. Useful for the QR Parse UI so users can
 * upload any screenshot/photo and copy decoded contents.
 */
export function parse_qr_codes(bytes: Uint8Array): any;
/**
 * Encodes the given text into multiple bases (Base32/64/85/91, hex) and returns a JS map keyed
 * by the encoding name—handy for previewing many encodings from a single input.
 */
export function encode_content(input: string): any;
/**
 * Any colour CSS can write, in all its other notations.
 */
export function read_color(text: string): any;
/**
 * The WCAG 2 contrast ratio of `text` on `back`, from 1 to 21, as an 8-bit screen shows them.
 */
export function color_contrast(text: string, back: string): number;
/**
 * Encrypts bytes (UTF-8 text or a file's contents) with a key both sides share, and
 * returns `ciphertextB64` with the `keyB64` and `nonceB64` that open it.
 *
 * `algorithm`: `aes-256-gcm`, `aes-192-gcm`, `aes-128-gcm`, `aes-256-gcm-siv`,
 * `chacha20-poly1305`, `xchacha20-poly1305` or `ascon-aead128`.
 * `key`, `nonce`: Base64, hex or plain characters; one left out is drawn at random.
 */
export function encrypt_bytes(algorithm: string, plaintext: Uint8Array, key?: string | null, nonce?: string | null): any;
/**
 * Decrypts a ciphertext given as Base64 or hex, an armored age file or a CMS file. `key`
 * is the shared key, the password or the private key; the last two take no `nonce`.
 */
export function decrypt_bytes(algorithm: string, ciphertext: string, key: string, nonce: string): Uint8Array;
/**
 * Encrypts a file. With a shared key: the nonce, drawn fresh, then the ciphertext with
 * its tag. With a password or a public key: an age file, or for `cms-ml-kem-1024` a CMS
 * file in DER.
 */
export function encrypt_file(algorithm: string, data: Uint8Array, key: string): Uint8Array;
/**
 * Reads back what `encrypt_file` wrote.
 */
export function decrypt_file(algorithm: string, data: Uint8Array, key: string): Uint8Array;
/**
 * Encrypts bytes into text that survives a chat or a mail. `algorithm` is `age-password`
 * (`key` is the password) or `age-key-pair` (`key` is the public key, `age1pq…`), which
 * `age -d` opens, or `cms-ml-kem-1024` (`key` is the public key in PEM), which
 * `openssl cms -decrypt -inform PEM -inkey private.pem` opens.
 */
export function encrypt_armored(algorithm: string, plaintext: Uint8Array, key: string): string;
/**
 * A new `publicKey` and `privateKey`. For `age-key-pair`, `age1pq1…` and
 * `AGE-SECRET-KEY-PQ-1…` as `age-keygen -pq` makes them; for `cms-ml-kem-1024`, both in
 * PEM as `openssl genpkey -algorithm ML-KEM-1024` makes them.
 */
export function generate_key_pair(algorithm: string): any;
/**
 * The input format menu: Auto, every format above, then Custom.
 */
export function timestamp_formats(): any;
/**
 * Reads `input` as `format` (an id from `timestamp_formats`, "auto", or "custom"
 * with a strftime `pattern`).
 */
export function read_timestamp(input: string, format: string, pattern: string): any;
/**
 * Writes the instant `seconds`.`nanos` in every form, local ones at
 * `offset_seconds` east of UTC, and once per strftime pattern in `patterns`.
 */
export function format_timestamp(seconds: string, nanos: number, offset_seconds: number, patterns: string[]): any;
/**
 * The request of a curl command in `language`: one of `code::LANGUAGES`.
 */
export function convert_curl(command: string, language: string): any;
export function list_ascii_fonts(): any;
export function generate_ascii_art(text: string, font: string, width?: number | null, align?: string | null): string;
/**
 * The values at `path`, or, with `paths`, where each of them is.
 */
export function query_json(json: string, path: string, paths: boolean): any;
/**
 * `language`: `zh-Hant` for the schedule's words in Chinese; anything else, or nothing,
 * is English. Names and errors are always English: the page translates those itself.
 */
export function read_cron(expression: string, language?: string | null): any;
/**
 * The next `count` times after the wall-clock time `after` (seconds counted as if it
 * were UTC), as wall-clock seconds in the same frame.
 */
export function cron_runs(expression: string, after: number, count: number): Float64Array;
/**
 * One converted image, its bytes as they go into the file.
 */
export class ConvertedImage {
  private constructor();
  free(): void;
  [Symbol.dispose](): void;
  readonly downloadName: string;
  readonly mime: string;
  readonly bytes: Uint8Array;
  readonly width: number;
  readonly format: string;
  readonly height: number;
}
/**
 * Tabular conversion entrypoint for binary/text table files (Parquet, Avro, Arrow IPC/Feather,
 * CSV/TSV, JSON). Returns bytes plus metadata so the frontend can stream a download.
 */
export class TabularConversionResult {
  private constructor();
  free(): void;
  [Symbol.dispose](): void;
  readonly bytes: Uint8Array;
  readonly file_name: string;
  readonly mime_type: string;
  readonly row_count: bigint;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
  readonly memory: WebAssembly.Memory;
  readonly __wbg_convertedimage_free: (a: number, b: number) => void;
  readonly __wbg_tabularconversionresult_free: (a: number, b: number) => void;
  readonly argon2_hash: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number, number];
  readonly argon2_verify: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly bcrypt_hash: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
  readonly bcrypt_verify: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly convert_image_file: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: any, j: any) => [number, number, number];
  readonly convert_image_format: (a: number, b: number, c: number, d: number, e: number, f: number, g: any) => [number, number, number];
  readonly convert_number_base: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly convert_tabular_format: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
  readonly convert_units: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly convertedimage_bytes: (a: number) => any;
  readonly convertedimage_downloadName: (a: number) => [number, number];
  readonly convertedimage_format: (a: number) => [number, number];
  readonly convertedimage_height: (a: number) => number;
  readonly convertedimage_mime: (a: number) => [number, number];
  readonly convertedimage_width: (a: number) => number;
  readonly decode_content: (a: number, b: number, c: number, d: number) => [number, number, number, number];
  readonly decode_content_bytes: (a: number, b: number, c: number, d: number) => [number, number, number, number];
  readonly encode_content: (a: number, b: number) => [number, number, number];
  readonly encode_content_as: (a: number, b: number, c: number, d: number) => [number, number, number, number];
  readonly encode_content_preview: (a: number, b: number, c: number) => [number, number, number];
  readonly format_content_text: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
  readonly generate_insert_statements: (a: number, b: number, c: number, d: any) => [number, number, number, number];
  readonly generate_qr_code: (a: number, b: number, c: number, d: number, e: any) => [number, number, number];
  readonly generate_ssh_key: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly generate_text_diff: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly generate_unified_text_diff: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
  readonly generate_user_agents: (a: number, b: number, c: number, d: number) => any;
  readonly generate_uuids: () => any;
  readonly hash_content: (a: number, b: number) => [number, number, number];
  readonly hash_content_bytes: (a: number, b: number) => [number, number, number];
  readonly hash_content_hmac: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly hash_content_hmac_bytes: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly html_to_markdown_text: (a: number, b: number) => [number, number, number, number];
  readonly inspect_certificates: (a: number, b: number) => [number, number, number];
  readonly inspect_schema: (a: number, b: number) => [number, number, number];
  readonly ipv4_info: (a: number, b: number) => [number, number, number];
  readonly jwt_decode: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly jwt_encode: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
  readonly markdown_to_html_text: (a: number, b: number) => [number, number, number, number];
  readonly parse_qr_codes: (a: number, b: number) => [number, number, number];
  readonly random_number_sequences: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number, o: number) => [number, number, number];
  readonly random_numeric_range_sequences: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
  readonly tabularconversionresult_bytes: (a: number) => any;
  readonly tabularconversionresult_file_name: (a: number) => [number, number];
  readonly tabularconversionresult_mime_type: (a: number) => [number, number];
  readonly tabularconversionresult_row_count: (a: number) => bigint;
  readonly totp_token: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
  readonly transform_format: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
  readonly url_decode: (a: number, b: number) => [number, number, number, number];
  readonly url_encode: (a: number, b: number) => [number, number];
  readonly wasm_start: () => void;
  readonly color_contrast: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly read_color: (a: number, b: number) => [number, number, number];
  readonly decrypt_bytes: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
  readonly decrypt_file: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
  readonly encrypt_armored: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
  readonly encrypt_bytes: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
  readonly encrypt_file: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
  readonly format_timestamp: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
  readonly generate_key_pair: (a: number, b: number) => [number, number, number];
  readonly read_timestamp: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
  readonly timestamp_formats: () => [number, number, number];
  readonly convert_curl: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly generate_ascii_art: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
  readonly list_ascii_fonts: () => [number, number, number];
  readonly query_json: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
  readonly cron_runs: (a: number, b: number, c: number, d: number) => [number, number, number, number];
  readonly read_cron: (a: number, b: number, c: number, d: number) => [number, number, number];
  readonly rust_zstd_wasm_shim_calloc: (a: number, b: number) => number;
  readonly rust_zstd_wasm_shim_free: (a: number) => void;
  readonly rust_zstd_wasm_shim_malloc: (a: number) => number;
  readonly rust_zstd_wasm_shim_memcmp: (a: number, b: number, c: number) => number;
  readonly rust_zstd_wasm_shim_memcpy: (a: number, b: number, c: number) => number;
  readonly rust_zstd_wasm_shim_memmove: (a: number, b: number, c: number) => number;
  readonly rust_zstd_wasm_shim_memset: (a: number, b: number, c: number) => number;
  readonly rust_zstd_wasm_shim_qsort: (a: number, b: number, c: number, d: number) => void;
  readonly __wbindgen_malloc: (a: number, b: number) => number;
  readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
  readonly __wbindgen_exn_store: (a: number) => void;
  readonly __externref_table_alloc: () => number;
  readonly __wbindgen_externrefs: WebAssembly.Table;
  readonly __wbindgen_free: (a: number, b: number, c: number) => void;
  readonly __externref_table_dealloc: (a: number) => void;
  readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;
/**
* Instantiates the given `module`, which can either be bytes or
* a precompiled `WebAssembly.Module`.
*
* @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
*
* @returns {InitOutput}
*/
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
* If `module_or_path` is {RequestInfo} or {URL}, makes a request and
* for everything else, calls `WebAssembly.instantiate` directly.
*
* @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
*
* @returns {Promise<InitOutput>}
*/
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
