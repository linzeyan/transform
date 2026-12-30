// Front-end controller for the Rust/Wasm toolkit. Each workspace (converter,
// coder, IPv4, SQL inserts, etc.) communicates with wasm exports so the UI can
// stay deterministic and reflect the behaviors described in the spec session.

// Global error handler to suppress Cursor IDE extension errors that don't affect functionality
// This addresses the "Cannot read properties of undefined (reading 'control')" error that occurs
// when the Cursor IDE extension tries to detect form controls for autocomplete functionality.
// The error is caused by the extension expecting certain DOM properties that may be undefined
// during certain timing conditions, but doesn't affect the actual application functionality.
window.addEventListener('error', (event) => {
    // Suppress specific Cursor IDE extension errors related to form control detection
    if (
        event.error &&
        event.error.message &&
        event.error.message.includes("Cannot read properties of undefined (reading 'control')") &&
        event.filename &&
        event.filename.includes('content_script.js')
    ) {
        event.preventDefault();
        console.warn('Suppressed Cursor IDE extension error:', event.error.message);
        return false;
    }
});

// Suppress unhandled promise rejections from Cursor IDE extension
window.addEventListener('unhandledrejection', (event) => {
    if (
        event.reason &&
        event.reason.message &&
        event.reason.message.includes("Cannot read properties of undefined (reading 'control')")
    ) {
        event.preventDefault();
        console.warn('Suppressed Cursor IDE extension promise rejection:', event.reason.message);
    }
});

import initWasm, {
    generate_uuids,
    generate_user_agents,
    generate_ascii_art,
    convert_number_base,
    convert_units,
    convert_image_file,
    convert_tabular_format,
    ipv4_info,
    url_encode,
    url_decode,
    jwt_encode,
    jwt_decode,
    encode_content_as,
    encode_content_preview,
    decode_content_bytes,
    hash_content,
    hash_content_bytes,
    hash_content_hmac,
    hash_content_hmac_bytes,
    transform_format,
    format_content_text,
    markdown_to_html_text,
    html_to_markdown_text,
    random_number_sequences,
    random_numeric_range_sequences,
    generate_insert_statements,
    generate_qr_code,
    inspect_schema,
    read_timestamp,
    format_timestamp,
    timestamp_formats,
    read_cron,
    cron_runs,
    totp_token,
    bcrypt_hash,
    bcrypt_verify,
    argon2_hash,
    argon2_verify,
    generate_ssh_key,
    inspect_certificates,
    encrypt_bytes,
    decrypt_bytes,
    encrypt_file,
    decrypt_file,
    encrypt_armored,
    generate_key_pair,
    generate_text_diff,
    generate_unified_text_diff,
    parse_qr_codes,
    list_ascii_fonts,
    query_json,
    read_color,
    color_contrast,
    convert_curl,
} from './pkg/wasm_core.js';
import { lang, say, source, t, translatePage } from './i18n.js';

const formats = [
    'JSON',
    'Go Struct',
    'YAML',
    'TOML',
    'XML',
    'JSON Schema',
    'GraphQL Schema',
    'Protobuf',
    'TOON',
    'MsgPack',
];

const tabularFormats = ['Parquet', 'Avro', 'Arrow IPC', 'Feather', 'CSV', 'TSV', 'JSON'];
const tabularExtensions = { 'Arrow IPC': 'arrow' };

// Image converter supports these formats.
const imageFormats = ['original', 'jpg', 'png', 'webp', 'avif'];
const imageFormatLabels = {
    original: t('Original (keep format)'),
    jpg: 'JPG',
    png: 'PNG',
    webp: 'WebP',
    avif: 'AVIF',
};
// Per-format tunables the Rust encoder actually supports.
const imageFormatOptions = {
    jpg: [
        { key: 'quality', type: 'range', min: 1, max: 100, label: t('Quality'), defaultValue: 85 },
        {
            key: 'background',
            type: 'color',
            label: t('Background'),
            hint: t('JPG has no transparency; transparent areas get this colour'),
            defaultValue: '#ffffff',
        },
    ],
    png: [
        {
            key: 'compression',
            type: 'range',
            min: 0,
            max: 9,
            label: t('Compression'),
            hint: t('0 = store, 9 = maximum'),
            defaultValue: 6,
        },
    ],
    // WebP stays pure-Rust; quality uses pre-quantization before the lossless encoder.
    webp: [
        {
            key: 'quality',
            type: 'range',
            min: 1,
            max: 100,
            label: t('Quality'),
            hint: t('100 = lossless; lower reduces the colours first'),
            defaultValue: 100,
        },
    ],
    avif: [
        { key: 'quality', type: 'range', min: 1, max: 100, label: t('Quality'), defaultValue: 80 },
        {
            key: 'speed',
            type: 'range',
            min: 1,
            max: 10,
            label: t('Speed'),
            hint: t('1 = smallest file, 10 = fastest'),
            defaultValue: 4,
        },
        { key: 'lossless', type: 'checkbox', label: t('Lossless'), defaultValue: false },
    ],
};

const samples = {
    JSON: '{\n  "name": "Ricky",\n  "age": 27\n}',
    XML: `<root>\n  <name>Ricky</name>\n  <age>27</age>\n</root>`,
    'Go Struct': 'type AutoGenerated struct {\n  UserID string `json:"user_id"`\n}\n',
    YAML: 'name: Ricky\nage: 27',
    TOML: 'name = "Ricky"\nage = 27',
    'JSON Schema': `{
  "type": "object",
  "properties": {
    "name": { "type": "string" },
    "age": { "type": "number" }
  },
  "required": ["name"]
}`,
    'GraphQL Schema': `type AutoGenerated {
  userID: String!
}`,
    Protobuf: `message AutoGenerated {
  string user_id = 1;
}`,
    TOON: `users[2]{id,name}:
  1,Alice
  2,Bob`,
    MsgPack: 'Paste base64 MsgPack here...',
};

// Sample PEM chain used by the SSL Inspector demo and tests.
const sampleCertificateChain = `-----BEGIN CERTIFICATE-----
MIIDtDCCApygAwIBAgIJAKXzsY4GAceGMA0GCSqGSIb3DQEBCwUAMEIxCzAJBgNV
BAYTAlVTMRcwFQYDVQQKDA5UcmFuc2Zvcm0gVGVzdDEaMBgGA1UEAwwRVHJhbnNm
b3JtIFJvb3QgQ0EwHhcNMjUxMTI2MDcxMDUwWhcNMjgwMjI5MDcxMDUwWjA/MQsw
CQYDVQQGEwJVUzEXMBUGA1UECgwOVHJhbnNmb3JtIFRlc3QxFzAVBgNVBAMMDnRy
YW5zZm9ybS50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArjn9
UsyxJJxoH/EwemSWnb2bQEpvURklKM5P5+wmzEWALvwiwViquTCq6hjhiEU5Cfb6
bME1cgWBmsCEGK4S33IzbTdqUupaupNf2YFr0a7mRoXZtDIFGfb/3W4xg8Sp5lDd
fRvr/5QGtZCAhXoABwjI8pF5A3TGWVh37xZNrofmx1o2cbS31Vg9cTZ+YXT/72Xf
hkQBjom9SxRdO3Bub36TTdcStV8Bl9H4FNvRE9WUpY8L5qvpJETI3yJw/SD/qH7n
GGRrQYA8vQEroNaqWQGGpcurxlhsRgAew5w9UlxP5BrVUdBt5781IWfjKHlFPJD8
u4/x3mkP5jfDVQvPPwIDAQABo4GvMIGsMAkGA1UdEwQCMAAwCwYDVR0PBAQDAgWg
MB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcDAjAzBgNVHREELDAqgg50cmFu
c2Zvcm0udGVzdIISd3d3LnRyYW5zZm9ybS50ZXN0hwQKAAABMB8GA1UdIwQYMBaA
FLJcA4w4HHt9Hko8hEHCeRmhpjOAMB0GA1UdDgQWBBTLTRYdFR4zUPFcxs3dlaiE
umhy1zANBgkqhkiG9w0BAQsFAAOCAQEAruMCZG4bgXDz1BXCaMWztRoJzUvRyen9
ug4atu5Rz03WT1jVfCvp4dcupEMQYWrW1OIXF3IdpaXOOKzm44/EDu95G/mlTIST
88ao8+nDqGqM/ZPmeU1FjFF83FhrwOFOpwpWXJ+fwbzJ2ZPfG2x4BduR3l8Ykhrm
m/qhC4+gjwVBpayuTJLwnqd/7g5Vw4y+bJn87SP8qO051C/2TQWSDXEAt7YetOE8
XnNTHBPJLu6zcQ35a+aMa2GhYM02WfJUT7pgyER49Jzws0PwQT6kX9OOydabcGaK
3VQQjdHISXmkytGzcoquq0K0xjyZeadc7mzZT3n2IIg3V8HoB+Egow==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDRjCCAi6gAwIBAgIJAMiPjBY38LqXMA0GCSqGSIb3DQEBCwUAMEIxCzAJBgNV
BAYTAlVTMRcwFQYDVQQKDA5UcmFuc2Zvcm0gVGVzdDEaMBgGA1UEAwwRVHJhbnNm
b3JtIFJvb3QgQ0EwHhcNMjUxMTI2MDcwOTU0WhcNMzUxMTI0MDcwOTU0WjBCMQsw
CQYDVQQGEwJVUzEXMBUGA1UECgwOVHJhbnNmb3JtIFRlc3QxGjAYBgNVBAMMEVRy
YW5zZm9ybSBSb290IENBMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA
8+de/n9QrCXYpuJLQ5A4NBcxu08d7N8uWfzDX3v4gsDG39EVknas4XI47fd2HN7+
k7ZZjg5t0KfQqVFmve/NImypSrlpok58NeSS2xcd/dQMX+31kTOqkoZcIsB9zrC9
0meZoJeKUdm1XTRXBb2j8KTDK6pP2PQySjf0MKEBNzw0vWhxO+nOmmy+TooHm+b4
qm5LsI27+uRx6u8iX26vwj4VoOcSMJvZM96RqImP0BfjHDT9lAqn4Flmg+TrR6Pk
h+2YHZcfHPnSAj+YAgxtFObsi0XpQZQapRiAmBQ7wovac4Yg/5Q1SSrRrUrvhR+F
M8Ux5PUJG/vce6LBgtrXLQIDAQABoz8wPTAPBgNVHRMECDAGAQH/AgEBMAsGA1Ud
DwQEAwIBhjAdBgNVHQ4EFgQUslwDjDgce30eSjyEQcJ5GaGmM4AwDQYJKoZIhvcN
AQELBQADggEBAB7DNWMSBAqNUZng2ALnC762ldv9oVljcnZwtPQOwbsLbbo4bNVr
Nyk1jOUY0PbIFtrMsbyCC4cOGBNYw1jHwKDTTyAMKEOaC/TjMMPz0kfZUTef79CD
KDpRTfzl2hJ+mRFkvJWVE6c7aSL9KGwynucW3SH6jFoIBFOUN9dsXO/XD+SRrByz
MWcQDTVseSO0jCgWsQwJSI/je4rJ9AZXmdw/wYq3yuklUAYGKkwNP8mpilYe5W5l
pe5Q2Xh4BdECbU15Txl0bzQ5QcIghAEUnGrvaFwFu1vVmsJeuRxE3MdFLW3d4d/u
F9EJGaYGzbulnbQjpZQQjsje552DD4+qsXI=
-----END CERTIFICATE-----`;

const supportedFormats = new Set(formats);

const unitKeys = [
    'bit',
    'byte',
    'kilobit',
    'kilobyte',
    'megabit',
    'megabyte',
    'gigabit',
    'gigabyte',
    'terabit',
    'terabyte',
];

// Rows of the Timestamp tool: [label, key in format_timestamp's result].
const timestampUnixRows = [
    [t('Seconds'), 'seconds'],
    [t('Milliseconds'), 'milliseconds'],
    [t('Microseconds'), 'microseconds'],
    [t('Nanoseconds'), 'nanoseconds'],
];
const timestampTextRows = [
    ['ISO 8601', 'iso8601'],
    ['RFC 3339 (ns)', 'rfc3339'],
    ['RFC 2822', 'rfc2822'],
    ['ISO 9075 (SQL)', 'iso9075'],
    [t('SQL datetime'), 'sql_datetime'],
    [t('SQL date'), 'sql_date'],
];
const timestampFormatsKey = 'transform.timestamp.formats';
const timestampDefaultFormats = ['%Y/%m/%d %H:%M', '%d.%m.%y'];

const digitCharacters = '0123456789';
const specialCharacters = [
    '!',
    '@',
    '#',
    '$',
    '%',
    '^',
    '&',
    '*',
    '-',
    '_',
    '+',
    '=',
    '~',
    '?',
    '/',
    '\\',
    '|',
    '[',
    ']',
    '(',
    ')',
    '{',
    '}',
    "'",
    '"',
    '.',
    ',',
    ':',
    ';',
    '`',
];

const coderTools = [
    {
        id: 'coder-base',
        label: t('Base Encode/Decode'),
        description: t('Base16, Base32, Base64, Base85 and Base91 either way, from text or a file'),
    },
    {
        id: 'coder-hash',
        mode: 'hash',
        label: t('Hash'),
        description: t('MD5, SHA-1, SHA-2, SHA-3, CRC and FNV, plain or HMAC'),
    },
    {
        id: 'coder-url',
        pair: 'url',
        label: t('URL Encode/Decode'),
        description: t('Percent-encoding either way, with the query as rows'),
    },
    {
        id: 'coder-jwt',
        pair: 'jwt',
        label: t('JWT Encode/Decode'),
        description: t('Read a token, or sign a payload with HS256/384/512'),
    },
    {
        id: 'coder-kdf',
        mode: 'kdf',
        label: t('Password Hashers'),
        description: t('Bcrypt and Argon2: hash a password, or check one against a stored hash'),
    },
    {
        id: 'security-crypto',
        label: t('Encrypt / Decrypt'),
        description: t(
            'With a key, a password or a post-quantum (PQC) key pair: AES-GCM, ChaCha20, ML-KEM'
        ),
    },
    {
        id: 'security-ssl',
        label: t('SSL Inspector'),
        description: t('Every field of a PEM certificate or a whole chain'),
    },
];

const encodingGroups = [
    {
        id: 'base16',
        label: 'Base16',
        variants: [{ key: 'hex_upper', label: 'Hex' }],
    },
    {
        id: 'base32',
        label: 'Base32',
        variants: [
            { key: 'base32_standard', label: t('Standard') },
            { key: 'base32_standard_no_padding', label: t('No padding') },
            { key: 'base32_hex', label: t('Hex alphabet') },
            { key: 'base32_hex_no_padding', label: t('Hex alphabet, no padding') },
        ],
    },
    {
        id: 'base64',
        label: 'Base64',
        variants: [
            { key: 'base64_standard', label: t('Standard') },
            { key: 'base64_raw_standard', label: t('No padding') },
            { key: 'base64_url', label: t('URL-safe') },
            { key: 'base64_raw_url', label: t('URL-safe, no padding') },
        ],
    },
    {
        id: 'base85',
        label: 'Base85',
        variants: [{ key: 'base85_ascii85', label: 'ASCII85' }],
    },
    {
        id: 'base91',
        label: 'Base91',
        variants: [{ key: 'base91', label: 'basE91' }],
    },
];

const encodingVariantMap = new Map();
const allEncodingVariants = [];
encodingGroups.forEach((group) => {
    group.variants.forEach((variant) => {
        encodingVariantMap.set(variant.key, {
            group: group.label,
            label: variant.label,
        });
        allEncodingVariants.push({ ...variant, group: group.label });
    });
});

const hashGroups = [
    {
        label: t('Message Digest'),
        // Two files with one MD5 or SHA-1 can be made on purpose; an HMAC does not mind.
        caution: t('for checking files, not for security'),
        keys: ['md5', 'sha1'],
    },
    {
        label: 'SHA-2',
        keys: ['sha224', 'sha256', 'sha384', 'sha512', 'sha512_224', 'sha512_256'],
    },
    {
        label: 'SHA-3',
        keys: ['sha3_224', 'sha3_256', 'sha3_384', 'sha3_512'],
    },
    {
        label: t('Checksums'),
        keys: ['crc32_ieee', 'crc32_castagnoli', 'crc64_iso', 'crc64_ecma', 'adler32'],
    },
    {
        label: 'FNV',
        keys: ['fnv32', 'fnv32a', 'fnv64', 'fnv64a', 'fnv128', 'fnv128a'],
    },
];

const hashLabels = {
    md5: 'MD5',
    sha1: 'SHA-1',
    sha224: 'SHA-224',
    sha256: 'SHA-256',
    sha384: 'SHA-384',
    sha512: 'SHA-512',
    sha512_224: 'SHA-512/224',
    sha512_256: 'SHA-512/256',
    crc32_ieee: 'CRC32 (IEEE)',
    crc32_castagnoli: 'CRC32 (Castagnoli)',
    crc64_iso: 'CRC64 (ISO)',
    crc64_ecma: 'CRC64 (ECMA)',
    adler32: 'Adler32',
    fnv32: 'FNV-1 32',
    fnv32a: 'FNV-1a 32',
    fnv64: 'FNV-1 64',
    fnv64a: 'FNV-1a 64',
    fnv128: 'FNV-1 128',
    fnv128a: 'FNV-1a 128',
    sha3_224: 'SHA3-224',
    sha3_256: 'SHA3-256',
    sha3_384: 'SHA3-384',
    sha3_512: 'SHA3-512',
};

const cryptoSuites = {
    'aes-256-gcm': {
        kind: 'shared',
        keyLen: 32,
        hint: t('The common default. The same nonce must never be used twice with one key.'),
    },
    'aes-192-gcm': {
        kind: 'shared',
        keyLen: 24,
        hint: t('AES-GCM with a 24-byte key, for systems that ask for that length.'),
    },
    'aes-128-gcm': {
        kind: 'shared',
        keyLen: 16,
        hint: t('AES-GCM with a 16-byte key, the cipher every TLS 1.3 server has to support.'),
    },
    'aes-256-gcm-siv': {
        kind: 'shared',
        keyLen: 32,
        hint: t(
            'Like AES-GCM, but a nonce used twice by mistake only reveals that two texts are equal.'
        ),
    },
    'chacha20-poly1305': {
        kind: 'shared',
        keyLen: 32,
        hint: t('As strong as AES-256-GCM, and faster on chips without AES instructions.'),
    },
    'xchacha20-poly1305': {
        kind: 'shared',
        keyLen: 32,
        hint: t(
            'ChaCha20 with a 24-byte nonce, long enough to draw at random without ever repeating.'
        ),
    },
    'ascon-aead128': {
        kind: 'shared',
        keyLen: 16,
        hint: t("NIST's 2025 standard for small devices (SP 800-232)."),
    },
    'age-password': {
        kind: 'password',
        format: 'age',
        hint: t('An age file anyone with the password can open, here or with age -d.'),
    },
    'age-key-pair': {
        kind: 'pair',
        format: 'age',
        publicKey: 'age1pq1…',
        privateKey: 'AGE-SECRET-KEY-PQ-1…',
        hint: t(
            'The public key locks, only the private key opens: keep it. Stays safe as long as either ML-KEM or X25519 does.'
        ),
    },
    'cms-ml-kem-1024': {
        kind: 'pair',
        format: 'cms',
        publicKey: '-----BEGIN PUBLIC KEY-----',
        privateKey: '-----BEGIN PRIVATE KEY-----',
        hint: t(
            'The public key locks, only the private key opens: keep it. The highest level of ML-KEM, which CNSA 2.0 requires.'
        ),
    },
};

// What a password or a key pair makes. The other algorithms make bare ciphertext.
const cryptoFormats = {
    age: {
        extension: 'age',
        textName: 'encrypted.age',
        made: t('age file · open it here or with age -d'),
        placeholder: t('Paste an age file: -----BEGIN AGE ENCRYPTED FILE-----'),
        elsewhere: t(
            'This is an age file: pick ML-KEM-768 + X25519, or age with a password, to open it'
        ),
    },
    cms: {
        extension: 'p7m',
        textName: 'encrypted.pem',
        made: t('CMS file · open it here or with OpenSSL 3.6 and later'),
        placeholder: t('Paste a CMS file: -----BEGIN CMS-----'),
        elsewhere: t('This is a CMS file: pick ML-KEM-1024 to open it'),
    },
};

const coderPanes = {
    encode: {
        result: t('Encodings'),
        empty: t('Encodings appear here as you type'),
        placeholder: t('Type or paste text'),
        file: t('Any file · nothing leaves this page'),
    },
    decode: {
        result: t('Decoded'),
        empty: t('Paste encoded text'),
        file: t('A file of encoded text · nothing leaves this page'),
        placeholder: t('Paste Base16, Base32, Base64, Base85 or Base91 text'),
    },
    hash: {
        result: t('Digests'),
        empty: t('Digests appear here as you type'),
        placeholder: t('Type or paste text'),
        file: t('Any file · nothing leaves this page'),
    },
};

const pairToolConfigs = {
    'coder-url': {
        type: 'url',
        inputLabel: t('Text'),
        inputHint: t('encodes as you type'),
        inputPlaceholder: 'https://example.com/search?q=Taipei 101',
        outputLabel: t('Encoded'),
        outputHint: t('or paste here to decode'),
        outputPlaceholder: 'https%3A%2F%2Fexample.com%2Fsearch%3Fq%3DTaipei101',
    },
    'coder-jwt': {
        type: 'jwt',
        inputLabel: t('Payload (JSON)'),
        inputHint: t('signed with the algorithm and secret above'),
        inputPlaceholder: '{\n  "sub": "1234567890",\n  "name": "John Doe"\n}',
        outputLabel: t('Token'),
        outputHint: t('or paste a token to decode'),
        outputPlaceholder: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9....',
    },
    'converter-html-md': {
        type: 'markdown',
        inputLabel: 'Markdown',
        inputHint: t('renders HTML as you type'),
        inputPlaceholder: '# Title\n\n- item 1\n- item 2',
        outputLabel: 'HTML',
        outputHint: t('or paste HTML to get Markdown'),
        outputPlaceholder: '<h1>Title</h1>',
    },
};

const toolGroups = [
    {
        name: t('Convert'),
        tools: [
            {
                id: 'format',
                label: t('Format Converter'),
                description: t('JSON, YAML, TOML, XML, Go, Protobuf, GraphQL and more, either way'),
            },
            {
                id: 'converter-image',
                label: t('Image Converter'),
                description: t('JPG, PNG, WebP and AVIF, keeping transparency; SVG too'),
            },
            {
                id: 'converter-html-md',
                label: 'HTML ↔ Markdown',
                description: t('Markdown to HTML and back'),
            },
            {
                id: 'converter-number-bases',
                label: t('Number Bases'),
                description: t('Binary, octal, decimal and hex'),
            },
            {
                id: 'converter-units',
                label: t('Unit Converter'),
                description: t('Bits, bytes and their binary multiples'),
            },
            {
                id: 'converter-timestamp',
                label: t('Timestamp'),
                description: t('Unix time and date formats, either way'),
            },
            {
                id: 'converter-ipv4',
                label: t('IP Tools'),
                description: t('IPv4 and IPv6 addresses, CIDR blocks and ranges'),
            },
            {
                id: 'converter-diff',
                label: t('Text Diff'),
                description: t('Two texts side by side, the changed words marked'),
            },
            {
                id: 'converter-color',
                label: t('Colour'),
                description: t(
                    'HEX, rgb(), hsl(), oklch(), color() and the rest, with contrast and shades'
                ),
            },
            {
                id: 'converter-curl',
                label: t('cURL to Code'),
                description: t('A curl command as code in JavaScript, Python, Go and six more'),
            },
        ],
    },
    {
        name: t('Encode & secure'),
        tools: coderTools.map((tool) => ({
            id: tool.id,
            label: tool.label,
            description: tool.description,
        })),
    },
    {
        name: t('nav|Generate'),
        tools: [
            {
                id: 'generator-uuid',
                label: 'UUID',
                description: t('Every UUID version, a GUID and a ULID, new on demand'),
            },
            {
                id: 'generator-useragent',
                label: 'User-Agent',
                description: t('Current user-agent strings by browser and platform'),
            },
            {
                id: 'generator-random',
                label: t('Random'),
                description: t('Random strings from the characters you pick'),
            },
            {
                id: 'generator-ascii',
                label: t('ASCII Art'),
                description: t('Text drawn in FIGlet fonts'),
            },
            {
                id: 'generator-qr',
                label: 'QR Code',
                description: t('A QR code for an authenticator, a Wi-Fi network or any text'),
            },
            {
                id: 'generator-qr-parse',
                label: t('QR Parse'),
                description: t('Read every QR code in images'),
            },
            {
                id: 'generator-totp',
                label: 'TOTP',
                description: t('The current one-time password for a secret'),
            },
            {
                id: 'generator-cron',
                label: 'Cron',
                description: t(
                    'Crontab schedules in words with their next runs, or built field by field'
                ),
            },
            {
                id: 'generator-sql',
                label: t('SQL Inserts'),
                description: t('Sample rows for a MySQL table, JSON or JSON Schema'),
            },
            {
                id: 'generator-ssh',
                label: t('SSH Key'),
                description: t('Post-quantum (PQC) or ECDSA key pairs in OpenSSH format'),
            },
        ],
    },
    {
        name: t('Inspect'),
        tools: [
            {
                id: 'regex',
                label: t('Regex'),
                description: t(
                    'Test a JavaScript regular expression: its matches, groups and replacements'
                ),
            },
            {
                id: 'json-path',
                label: 'JSON Path',
                description: t('Pick parts out of a JSON document with a path'),
            },
            {
                id: 'fingerprint-browser',
                label: t('Browser Fingerprint'),
                description: t('What this browser tells every site without asking'),
            },
            {
                id: 'preview',
                label: t('HTML / SVG Preview'),
                description: t('A page in a sandbox or a picture, redrawn as you type'),
            },
        ],
    },
];

const toolIcons = {
    format: 'json',
    'converter-image': 'file-media',
    'converter-html-md': 'markdown',
    'converter-number-bases': 'symbol-numeric',
    'converter-units': 'symbol-ruler',
    'converter-timestamp': 'calendar',
    'converter-ipv4': 'globe',
    'converter-diff': 'diff',
    'coder-base': 'file-binary',
    'coder-hash': 'key',
    'coder-url': 'link',
    'coder-jwt': 'shield',
    'coder-kdf': 'lock',
    'security-crypto': 'lock',
    'security-ssl': 'workspace-trusted',
    'generator-uuid': 'symbol-constant',
    'generator-useragent': 'browser',
    'generator-random': 'symbol-string',
    'generator-ascii': 'text-size',
    'generator-qr': 'symbol-namespace',
    'generator-qr-parse': 'device-camera',
    'generator-totp': 'watch',
    'generator-cron': 'clockface',
    'generator-sql': 'database',
    'generator-ssh': 'remote',
    'fingerprint-browser': 'eye',
    preview: 'open-preview',
    regex: 'regex',
    'json-path': 'list-tree',
    'converter-color': 'symbol-color',
    'converter-curl': 'terminal',
};

const workspaceByTool = {
    format: 'converterWorkspace',
    'converter-image': 'imageWorkspace',
    'converter-html-md': 'pairWorkspace',
    'converter-number-bases': 'numberWorkspace',
    'converter-units': 'unitWorkspace',
    'converter-timestamp': 'timestampWorkspace',
    'converter-ipv4': 'ipv4Workspace',
    'converter-diff': 'diffWorkspace',
    'coder-base': 'coderWorkspace',
    'coder-hash': 'coderWorkspace',
    'coder-url': 'pairWorkspace',
    'coder-jwt': 'pairWorkspace',
    'coder-kdf': 'kdfWorkspace',
    'security-crypto': 'cryptoWorkspace',
    'generator-uuid': 'uuidWorkspace',
    'generator-useragent': 'userAgentWorkspace',
    'generator-random': 'randomWorkspace',
    'generator-ascii': 'asciiWorkspace',
    'generator-qr': 'qrWorkspace',
    'generator-qr-parse': 'qrParseWorkspace',
    'generator-totp': 'totpWorkspace',
    'generator-cron': 'cronWorkspace',
    'generator-sql': 'dataWorkspace',
    'generator-ssh': 'sshWorkspace',
    'fingerprint-browser': 'fingerprintWorkspace',
    preview: 'previewWorkspace',
    regex: 'regexWorkspace',
    'json-path': 'jsonPathWorkspace',
    'converter-color': 'colorWorkspace',
    'converter-curl': 'curlWorkspace',
    'security-ssl': 'certWorkspace',
};

const imageTools = new Set(['converter-image']);
const coderMainTools = new Set(['coder-base', 'coder-hash']);
const pairTools = new Set(['converter-html-md', 'coder-url', 'coder-jwt']);
const kdfTools = new Set(['coder-kdf']);
const numberTools = new Set(['converter-number-bases']);
const unitTools = new Set(['converter-units']);
const timestampTools = new Set(['converter-timestamp']);
const ipv4Tools = new Set(['converter-ipv4']);
const fingerprintTools = new Set(['fingerprint-browser']);
const certTools = new Set(['security-ssl']);
const cryptoToolSet = new Set(['security-crypto']);
const uuidToolSet = new Set(['generator-uuid']);
const userAgentToolSet = new Set(['generator-useragent']);
const randomToolSet = new Set(['generator-random']);
const asciiToolSet = new Set(['generator-ascii']);
const totpToolSet = new Set(['generator-totp']);
const cronToolSet = new Set(['generator-cron']);
const qrToolSet = new Set(['generator-qr', 'generator-qr-parse']);
const dataToolSet = new Set(['generator-sql']);
const sshToolSet = new Set(['generator-ssh']);
const implementedTools = new Set([
    'format',
    'converter-image',
    'converter-html-md',
    'generator-uuid',
    'generator-useragent',
    'converter-number-bases',
    'converter-units',
    'converter-timestamp',
    'converter-ipv4',
    'converter-diff',
    'coder-base',
    'coder-hash',
    'coder-url',
    'coder-jwt',
    'coder-kdf',
    'security-crypto',
    'generator-ascii',
    'generator-random',
    'generator-qr',
    'generator-qr-parse',
    'generator-totp',
    'generator-cron',
    'generator-sql',
    'generator-ssh',
    'fingerprint-browser',
    'preview',
    'regex',
    'json-path',
    'converter-color',
    'converter-curl',
    'security-ssl',
]);

const toolInfo = {};
toolGroups.forEach((group) => {
    group.tools.forEach((tool) => {
        toolInfo[tool.id] = {
            ...tool,
            workspace: workspaceByTool[tool.id] || 'converterWorkspace',
        };
    });
});

const elements = {};
const workspaceIds = [
    'converterWorkspace',
    'imageWorkspace',
    'coderWorkspace',
    'pairWorkspace',
    'numberWorkspace',
    'unitWorkspace',
    'timestampWorkspace',
    'ipv4Workspace',
    'diffWorkspace',
    'kdfWorkspace',
    'cryptoWorkspace',
    'uuidWorkspace',
    'userAgentWorkspace',
    'randomWorkspace',
    'asciiWorkspace',
    'qrWorkspace',
    'qrParseWorkspace',
    'totpWorkspace',
    'cronWorkspace',
    'dataWorkspace',
    'sshWorkspace',
    'fingerprintWorkspace',
    'previewWorkspace',
    'regexWorkspace',
    'jsonPathWorkspace',
    'colorWorkspace',
    'curlWorkspace',
    'certWorkspace',
];

const hashPrefix = '#/';
let suppressHashUpdate = false;

// Single source of truth for UI state/timers. Most handlers only mutate this
// object, then re-render the relevant panel.
const state = {
    currentTool: 'format',
    wasmReady: false,
    uuids: {},
    coderMode: 'encode',
    baseDirection: 'encode',
    hashEncoding: 'base16',
    hashUseHmac: false,
    coder: {
        inputMode: 'text',
        fileBytes: null,
        fileName: '',
        decodedBytes: null,
        // What the rows on show encode.
        encodedBytes: null,
    },
    currentPairTool: null,
    pairSyncing: false,
    pairLastSource: 'input',
    urlQueryParams: [],
    urlBase: '',
    urlHash: '',
    urlHadQuestionMark: false,
    // Image converter keeps the selected file and last conversion handy for downloads.
    image: {
        files: [],
        fileBytes: null,
        fileName: '',
        fileSize: 0,
        detectedFormat: '',
        targetFormat: 'webp',
        previewUrl: '',
        result: null,
        batchResults: [],
        optionsByFormat: {
            jpg: { quality: 85 },
            png: { compression: 6 },
            // Default WebP quality stays lossless unless the slider is moved.
            webp: { quality: 100 },
            avif: { quality: 80, speed: 4, lossless: false },
        },
        watermark: {
            enabled: false,
            text: 'Transform',
            opacity: 35,
            rotation: 30,
            spacing: 32,
            fontSize: 32,
            color: '#ffffff',
            direction: 'both',
        },
    },
    numberSyncing: false,
    unitSyncing: false,
    random: {
        // Drawn from once Symbols is ticked: all of them until some are turned off.
        symbols: new Set(specialCharacters),
        results: [],
        meta: '',
        timer: null,
    },
    ascii: { align: 'left', timer: null },
    qr: { mode: 'otp', result: null, timer: null, logo: null, cornersLinked: true },
    ssh: { key: null },
    // Ticks while the input is relative to now ("now - 3d").
    timestampTimer: null,
    totpTimer: null,
    // The last reading, and the timer that keeps "next runs" from going stale.
    cron: { reading: null, timer: null },
    diffTimer: null,
    // The old text's lines (the unchanged ones are drawn from them), the drawn
    // change blocks, which one Next/Previous is on, and what the header says of them all.
    diff: { left: [], changes: [], current: -1, summary: '' },
    dataOverrides: {},
    dataTables: [],
    dataSchemaTimer: null,
    dataTimer: null,
    dataError: '',
    formatKey: null,
    tabular: {
        files: [],
        from: 'JSON',
        to: 'Parquet',
        converting: false,
    },
    qrParse: {
        files: [],
        results: [],
        run: 0,
    },
    fingerprintFacts: [],
    kdf: { active: 'bcrypt', verifyTimer: null },
    certTimer: null,
    preview: {
        kind: 'html',
        // The frame's width in CSS pixels; 0 is as wide as the pane.
        width: 0,
        fit: true,
        back: 'light',
        svg: null,
        // The picture as text, with its xmlns; empty while it cannot be drawn.
        source: '',
        timer: null,
    },
    // `deadline` runs while the worker does.
    regex: { mode: 'match', worker: null, deadline: null, outdated: false, timer: null },
    jsonPath: { paths: false, timer: null },
    colorTimer: null,
    curlTimer: null,
    crypto: {
        direction: 'encrypt',
        inputMode: 'text',
        files: [],
        results: [],
        textResult: null,
        // The last nonce this page drew, so a rerun never encrypts with it again.
        madeNonce: '',
        // The last key this page drew: replaced when it no longer fits, unlike one typed in.
        madeKey: '',
        // Which algorithm the key pair on show is for, and the pairs of the others.
        pairAlgorithm: '',
        pairs: {},
        timer: null,
    },
};

let coderTimer = null;
let convertTimer = null;
let pairTimer = null;
let pairCost = 0;

// One of each version; the label says what the version is made of.
const uuidVersions = [
    ['v1', t('v1 · time')],
    ['v2', 'v2 · DCE'],
    ['v3', 'v3 · MD5'],
    ['v4', t('v4 · random')],
    ['v5', 'v5 · SHA-1'],
    ['v6', t('v6 · time, sorted')],
    ['v7', t('v7 · Unix ms, sorted')],
    ['v8', t('v8 · custom')],
    ['guid', 'GUID'],
    ['ulid', 'ULID'],
];

const qrContentLabels = { otp: t('Account'), wifi: t('Network'), custom: t('Text') };

function toolIdFromHash(rawHash) {
    const normalized = (rawHash || '').trim();
    if (!normalized || normalized === '#') return null;
    const withoutHash = normalized.startsWith(hashPrefix)
        ? normalized.slice(hashPrefix.length)
        : normalized.replace(/^#/, '');
    return implementedTools.has(withoutHash) ? withoutHash : null;
}

function hashForTool(toolId) {
    return `${hashPrefix}${toolId}`;
}

function updateHashForTool(toolId) {
    if (suppressHashUpdate) return;
    const next = hashForTool(toolId);
    if (window.location.hash !== next) {
        // Keep history tidy while reflecting the active tool in the URL.
        history.replaceState(null, '', next);
    }
}

function syncToolFromHash(initial = false) {
    const toolId = toolIdFromHash(window.location.hash);
    if (toolId && toolId !== state.currentTool) {
        suppressHashUpdate = true;
        selectTool(toolId);
        suppressHashUpdate = false;
    } else if (initial && !toolId) {
        updateHashForTool(state.currentTool);
    }
}

// Embed mode (VSCode's tool tabs): a host serves <html class="embed">; ?embed=1 does the
// same in a plain browser for debugging.
if (new URLSearchParams(location.search).get('embed') === '1') {
    document.documentElement.classList.add('embed');
}
const embedded = document.documentElement.classList.contains('embed');
// Webviews ignore <a download>, so embedded saves go to the host. acquireVsCodeApi may be
// called only once per page, and is missing when ?embed=1 is opened in a plain browser.
const host = embedded && typeof acquireVsCodeApi === 'function' ? acquireVsCodeApi() : null;

// Saves a Blob or a data: URL as `name`: a download on the website, the host's save dialog
// when embedded.
async function saveFile(data, name) {
    if (!host) {
        const url = typeof data === 'string' ? data : URL.createObjectURL(data);
        const link = document.createElement('a');
        link.href = url;
        link.download = name;
        document.body.appendChild(link);
        link.click();
        link.remove();
        if (url !== data) setTimeout(() => URL.revokeObjectURL(url), 0);
        return;
    }
    let mime;
    let bytes;
    if (typeof data === 'string') {
        const comma = data.indexOf(',');
        const meta = data.slice('data:'.length, comma);
        const body = data.slice(comma + 1);
        mime = meta.split(';')[0];
        bytes = meta.endsWith(';base64')
            ? Uint8Array.from(atob(body), (c) => c.charCodeAt(0))
            : new TextEncoder().encode(decodeURIComponent(body));
    } else {
        mime = data.type;
        bytes = new Uint8Array(await data.arrayBuffer());
    }
    host.postMessage({ type: 'transform.save', name, mime, bytes });
}

// Where a host's selection goes when it opens a tool with one (`transform.input`), and
// which field `Replace Selection` sends back. A pair tool converts either way, so the
// text goes to the side it looks like; a tool whose answer is a list of results, or
// that reads the text rather than rewrites it, has no `output`.
const pairSides = (encoded) =>
    encoded
        ? { input: 'pairOutput', output: 'pairInput' }
        : { input: 'pairInput', output: 'pairOutput' };
// A selection is text: a coder left in File mode would fill a hidden field.
function coderTextFields() {
    if (state.coder.inputMode === 'file') setCoderInputMode('text');
    return { input: 'coderInput' };
}

// Auto finds an encoding in nearly any word, so only a strict alphabet that gives text counts.
function readsAsEncoded(text) {
    try {
        const { key, bytes } = decodeAuto(text.trim());
        return !permissiveAlphabets.has(key) && readableText(bytes) !== null;
    } catch {
        return false;
    }
}

const embedFields = {
    format: () => ({ input: 'input', output: 'output' }),
    'converter-html-md': (text) => pairSides(/^\s*</.test(text)),
    'coder-url': (text) => pairSides(/%[0-9A-Fa-f]{2}/.test(text)),
    'coder-jwt': () => ({ input: 'pairOutput' }),
    'coder-base': (text) => {
        setBaseDirection(readsAsEncoded(text) ? 'decode' : 'encode');
        return coderTextFields();
    },
    'coder-hash': () => coderTextFields(),
    'converter-ipv4': () => ({ input: 'ipv4Input' }),
    'converter-timestamp': () => ({ input: 'timestampInput' }),
    // The selection is the original; what it is compared with gets pasted beside it.
    'converter-diff': () => ({ input: 'diffLeftInput' }),
    'generator-cron': () => ({ input: 'cronInput' }),
    // Drawn at once rather than after the typing pause, so Replace takes the new art.
    'generator-ascii': () => ({
        input: 'asciiInput',
        output: 'asciiOutput',
        run: runAsciiGenerator,
    }),
    'security-ssl': () => ({ input: 'certInput' }),
    'generator-sql': () => ({ input: 'dataSchema' }),
    regex: (text) => ({ input: regexLiteral(text) ? 'regexPattern' : 'regexText' }),
    'json-path': () => ({ input: 'jsonPathInput' }),
    'converter-color': () => ({ input: 'colorInput' }),
    'converter-curl': () => ({ input: 'curlInput', output: 'curlOutput' }),
};

let replaceSlot = null;

// One button, in the header of whichever pane holds the result: the selection it
// replaces is one place in one file, so it goes after one use.
function offerReplace(output) {
    replaceSlot?.remove();
    replaceSlot = null;
    const header = output?.closest('.pane')?.querySelector('.pane-head');
    if (!header) return;
    // Among the header's own buttons, so it wraps and is styled with them;
    // a header without any gets a group of its own, removed with the button.
    let actions = header.querySelector('.pane-actions');
    if (!actions) {
        actions = document.createElement('div');
        actions.className = 'pane-actions';
        header.appendChild(actions);
    }
    const replaceButton = document.createElement('button');
    replaceButton.type = 'button';
    // The reason the tab was opened, so it is the pane's primary action and comes first.
    replaceButton.className = 'btn primary';
    replaceButton.innerHTML =
        '<svg class="i"><use href="#i-replace" /></svg>' + t('Replace Selection');
    replaceButton.addEventListener('click', () => {
        const text = 'value' in output ? output.value : output.textContent;
        host.postMessage({ type: 'transform.replace', text });
        offerReplace(null);
    });
    actions.prepend(replaceButton);
    replaceSlot = actions.childElementCount > 1 ? replaceButton : actions;
}

function receiveHostInput({ text, format, replace }) {
    const fields = embedFields[state.currentTool]?.(text);
    const input = fields && document.getElementById(fields.input);
    if (!input) return;
    if (format && elements.from && [...elements.from.options].some((o) => o.value === format)) {
        elements.from.value = format;
        elements.from.dispatchEvent(new Event('change', { bubbles: true }));
    }
    input.value = text;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    fields.run?.();
    offerReplace(replace && fields.output ? document.getElementById(fields.output) : null);
}

if (host) {
    window.addEventListener('message', (event) => {
        if (event.data?.type === 'transform.input') receiveHostInput(event.data);
    });
}

const isMac = /mac|iphone|ipad/i.test(navigator.userAgentData?.platform ?? navigator.platform);

// Where Save puts the output, and which format a dropped file is in.
const formatExtensions = {
    JSON: 'json',
    'Go Struct': 'go',
    YAML: 'yaml',
    TOML: 'toml',
    XML: 'xml',
    'JSON Schema': 'schema.json',
    'GraphQL Schema': 'graphql',
    Protobuf: 'proto',
    TOON: 'toon',
};

const formatByExtension = {
    json: 'JSON',
    yaml: 'YAML',
    yml: 'YAML',
    toml: 'TOML',
    xml: 'XML',
    go: 'Go Struct',
    graphql: 'GraphQL Schema',
    gql: 'GraphQL Schema',
    proto: 'Protobuf',
    toon: 'TOON',
};

// Success shows as the result itself, so the header only carries what needs reading.
const quietStatuses = new Set(['Ready', 'Done', 'Cleared']);

// Timestamp: one input read by wasm, which knows the formats; zones by name come
// from the browser's tz database (Intl), which the wasm build doesn't carry.
const timestampHelp = t(
    'Unix time in s, ms, µs or ns · ISO 8601 · RFC 2822 · SQL · log lines · UUID, ULID, ObjectId · now - 1h30m, 3 days ago'
);

async function boot() {
    translatePage();
    cacheElements();
    initLanguage();
    initTabularControls();
    initTimestampControls();
    fillZoneSelect(elements.cronZone);
    renderSymbolButtons();
    initCoderControls();
    renderSidebar();
    bindUI();
    labelShortcuts();
    syncToolFromHash(true);
    selectTool(state.currentTool);
    setStatus(t('Loading WebAssembly...'), false);
    try {
        await initWasm();
        state.wasmReady = true;
        setStatus('Ready', false);
        if (
            isPairTool(state.currentTool) &&
            ((elements.pairInput && elements.pairInput.value.trim()) ||
                (elements.pairOutput && elements.pairOutput.value.trim()))
        ) {
            runPairConversion(state.pairLastSource);
        }
        if (isNumberTool(state.currentTool)) {
            const hasNumberValue = [
                elements.numberBinary,
                elements.numberOctal,
                elements.numberDecimal,
                elements.numberHex,
            ].some((input) => input && input.value.trim());
            if (hasNumberValue) {
                runNumberConversion('decimal');
            }
        }
        if (isIPv4Tool(state.currentTool) && elements.ipv4Input?.value.trim()) {
            runIPv4Conversion();
        }
        renderTimestampFormats();
        if (isTimestampTool(state.currentTool)) {
            runTimestamp();
        }
        if (coderMainTools.has(state.currentTool)) runCoder();
        if (isCryptoTool(state.currentTool)) renderCryptoMode();
        if (isCertTool(state.currentTool)) runCertInspector();
        activateGeneratorTool(state.currentTool);
        // Before this a host's text would only meet "Waiting for WebAssembly...".
        host?.postMessage({ type: 'transform.ready' });
    } catch (err) {
        console.error(err);
        setStatus(t('Failed to load WebAssembly: {reason}', { reason: err.message }), true);
    }
}

function initLanguage() {
    elements.language.value = lang;
    let used = false;
    for (const type of ['input', 'drop']) {
        document.addEventListener(type, ({ target }) => {
            used ||= target !== elements.language && target !== elements.toolSearch;
        });
    }
    elements.language.addEventListener('change', () => {
        if (used && !window.confirm(t('This reloads the page and clears what you typed. Go on?'))) {
            elements.language.value = lang;
            return;
        }
        try {
            localStorage.setItem('transform.lang', elements.language.value);
        } catch {
            elements.language.value = lang;
            setStatus(t('This browser lets no page save a choice, so the language stays'), true);
            return;
        }
        location.reload();
    });
}

function cacheElements() {
    elements.app = document.getElementById('app');
    elements.language = document.getElementById('language');
    elements.navToggle = document.getElementById('navToggle');
    elements.toolSearch = document.getElementById('toolSearch');
    elements.toolGroups = document.getElementById('toolGroups');
    elements.toolName = document.getElementById('toolName');
    elements.toolDesc = document.getElementById('toolDesc');
    elements.formatModeText = document.getElementById('formatModeText');
    elements.formatModeFiles = document.getElementById('formatModeFiles');
    elements.textFormats = document.getElementById('textFormats');
    elements.fileFormats = document.getElementById('fileFormats');
    elements.fileActions = document.getElementById('fileActions');
    elements.formatText = document.getElementById('formatText');
    elements.formatFiles = document.getElementById('formatFiles');
    elements.inputLabel = document.getElementById('inputLabel');
    elements.outputLabel = document.getElementById('outputLabel');
    elements.inputMeta = document.getElementById('inputMeta');
    elements.outputMeta = document.getElementById('outputMeta');
    elements.outputEmpty = document.getElementById('outputEmpty');
    elements.outputEmptyTitle = document.getElementById('outputEmptyTitle');
    elements.saveOutput = document.getElementById('saveOutput');
    elements.from = document.getElementById('fromSelect');
    elements.to = document.getElementById('toSelect');
    elements.swap = document.getElementById('swap');
    elements.input = document.getElementById('input');
    elements.output = document.getElementById('output');
    elements.copy = document.getElementById('copy');
    elements.clear = document.getElementById('clear');
    elements.formatInput = document.getElementById('formatInput');
    elements.minifyInput = document.getElementById('minifyInput');
    elements.formatOutput = document.getElementById('formatOutput');
    elements.minifyOutput = document.getElementById('minifyOutput');
    elements.status = document.getElementById('status');
    elements.tabularDrop = document.getElementById('tabularDrop');
    elements.tabularFile = document.getElementById('tabularFile');
    elements.tabularFrom = document.getElementById('tabularFrom');
    elements.tabularTo = document.getElementById('tabularTo');
    elements.tabularConvert = document.getElementById('tabularConvert');
    elements.tabularDownload = document.getElementById('tabularDownload');
    elements.tabularStatus = document.getElementById('tabularStatus');
    elements.tabularFiles = document.getElementById('tabularFiles');
    elements.tabularFileList = document.getElementById('tabularFileList');

    // Defensive fix for Cursor IDE extension compatibility
    // Ensure form elements have expected properties to prevent extension errors
    setTimeout(() => {
        const formElements = document.querySelectorAll('input, select, textarea');
        formElements.forEach((element) => {
            if (!element.control) {
                element.control = element; // Self-reference for compatibility
            }
            // Ensure proper form association
            if (!element.form && element.closest('form')) {
                element.form = element.closest('form');
            }
        });
    }, 100);
    elements.imageWorkspace = document.getElementById('imageWorkspace');
    elements.imageDrop = document.getElementById('imageDrop');
    elements.imageFile = document.getElementById('imageFile');
    elements.imageTargetFormat = document.getElementById('imageTargetFormat');
    elements.imageConvert = document.getElementById('imageConvert');
    elements.imageDownload = document.getElementById('imageDownload');
    elements.imageInputMeta = document.getElementById('imageInputMeta');
    elements.imagePreviews = document.getElementById('imagePreviews');
    elements.imageOriginalPreview = document.getElementById('imageOriginalPreview');
    elements.imageOriginalMeta = document.getElementById('imageOriginalMeta');
    elements.imageOutputPreview = document.getElementById('imageOutputPreview');
    elements.imageOutputMeta = document.getElementById('imageOutputMeta');
    elements.imageError = document.getElementById('imageError');
    elements.imageOptions = document.getElementById('imageOptions');
    elements.imageBatchTable = document.getElementById('imageBatchTable');
    elements.imageBatchList = document.getElementById('imageBatchList');
    elements.imageWatermarkControls = document.getElementById('imageWatermarkControls');
    elements.watermarkText = document.getElementById('watermarkText');
    elements.watermarkOpacity = document.getElementById('watermarkOpacity');
    elements.watermarkRotation = document.getElementById('watermarkRotation');
    elements.watermarkSpacing = document.getElementById('watermarkSpacing');
    elements.watermarkFontSize = document.getElementById('watermarkFontSize');
    elements.watermarkColor = document.getElementById('watermarkColor');
    elements.watermarkToggle = document.getElementById('watermarkToggle');
    elements.watermarkDirection = document.getElementById('watermarkDirection');
    elements.watermarkOpacityValue = document.getElementById('watermarkOpacityValue');
    elements.watermarkRotationValue = document.getElementById('watermarkRotationValue');
    elements.watermarkSpacingValue = document.getElementById('watermarkSpacingValue');
    elements.watermarkFontSizeValue = document.getElementById('watermarkFontSizeValue');
    elements.coderWorkspace = document.getElementById('coderWorkspace');
    elements.baseDirection = document.getElementById('baseDirection');
    elements.baseDirEncode = document.getElementById('baseDirEncode');
    elements.baseDirDecode = document.getElementById('baseDirDecode');
    elements.coderModeText = document.getElementById('coderModeText');
    elements.coderModeFile = document.getElementById('coderModeFile');
    elements.decodeVariantWrap = document.getElementById('decodeVariantWrap');
    elements.decodeVariant = document.getElementById('decodeVariant');
    elements.encodeLowerWrap = document.getElementById('encodeLowerWrap');
    elements.encodeLower = document.getElementById('encodeLower');
    elements.hashControls = document.getElementById('hashControls');
    elements.hashEncoding = document.getElementById('hashEncoding');
    elements.hashUpperWrap = document.getElementById('hashUpperWrap');
    elements.hashUpper = document.getElementById('hashUpper');
    elements.hashUseHmac = document.getElementById('hashUseHmac');
    elements.hashSecretWrap = document.getElementById('hashSecretWrap');
    elements.hashHmacSecret = document.getElementById('hashHmacSecret');
    elements.coderInputLabel = document.getElementById('coderInputLabel');
    elements.coderInputMeta = document.getElementById('coderInputMeta');
    elements.coderInput = document.getElementById('coderInput');
    elements.coderFilePane = document.getElementById('coderFilePane');
    elements.coderDrop = document.getElementById('coderDrop');
    elements.coderDropMeta = document.getElementById('coderDropMeta');
    elements.coderFile = document.getElementById('coderFile');
    elements.coderResultHeading = document.getElementById('coderResultHeading');
    elements.coderResultMeta = document.getElementById('coderResultMeta');
    elements.coderResultActions = document.getElementById('coderResultActions');
    elements.coderDownloadDecoded = document.getElementById('coderDownloadDecoded');
    elements.coderOutput = document.getElementById('coderOutput');
    elements.coderResults = document.getElementById('coderResults');
    elements.pairWorkspace = document.getElementById('pairWorkspace');
    elements.pairInput = document.getElementById('pairInput');
    elements.pairOutput = document.getElementById('pairOutput');
    elements.pairInputLabel = document.getElementById('pairInputLabel');
    elements.pairOutputLabel = document.getElementById('pairOutputLabel');
    elements.pairInputHint = document.getElementById('pairInputHint');
    elements.pairOutputHint = document.getElementById('pairOutputHint');
    elements.jwtControls = document.getElementById('jwtControls');
    elements.jwtAlgorithm = document.getElementById('jwtAlgorithm');
    elements.jwtSecret = document.getElementById('jwtSecret');
    elements.jwtSecretNote = document.getElementById('jwtSecretNote');
    elements.pairOutputMeta = document.getElementById('pairOutputMeta');
    elements.urlQuerySection = document.getElementById('urlQuerySection');
    elements.urlQueryTable = document.getElementById('urlQueryTable');
    elements.urlQueryAdd = document.getElementById('urlQueryAdd');
    elements.urlQueryEmpty = document.getElementById('urlQueryEmpty');
    elements.kdfWorkspace = document.getElementById('kdfWorkspace');
    elements.kdfAlgoBcrypt = document.getElementById('kdfAlgoBcrypt');
    elements.kdfAlgoArgon = document.getElementById('kdfAlgoArgon');
    elements.bcryptOptions = document.getElementById('bcryptOptions');
    elements.argonOptions = document.getElementById('argonOptions');
    elements.bcryptCost = document.getElementById('bcryptCost');
    elements.argonType = document.getElementById('argonType');
    elements.argonMem = document.getElementById('argonMem');
    elements.argonTime = document.getElementById('argonTime');
    elements.argonParallelism = document.getElementById('argonParallelism');
    elements.argonHashLen = document.getElementById('argonHashLen');
    elements.kdfGenerate = document.getElementById('kdfGenerate');
    elements.kdfPassword = document.getElementById('kdfPassword');
    elements.kdfShowPassword = document.getElementById('kdfShowPassword');
    elements.kdfSalt = document.getElementById('kdfSalt');
    elements.kdfOutputMeta = document.getElementById('kdfOutputMeta');
    elements.kdfOutputLabel = document.getElementById('kdfOutputLabel');
    elements.kdfOutput = document.getElementById('kdfOutput');
    elements.kdfVerifyHash = document.getElementById('kdfVerifyHash');
    elements.kdfVerdict = document.getElementById('kdfVerdict');
    elements.numberWorkspace = document.getElementById('numberWorkspace');
    elements.numberBinary = document.getElementById('numberBinary');
    elements.numberOctal = document.getElementById('numberOctal');
    elements.numberDecimal = document.getElementById('numberDecimal');
    elements.numberHex = document.getElementById('numberHex');
    elements.unitWorkspace = document.getElementById('unitWorkspace');
    unitKeys.forEach((key) => {
        const id = `unit${capitalize(key)}`;
        elements[id] = document.getElementById(id);
    });
    elements.ipv4Workspace = document.getElementById('ipv4Workspace');
    elements.ipv4Input = document.getElementById('ipv4Input');
    elements.ipv4Results = document.getElementById('ipv4Results');
    elements.uuidUpper = document.getElementById('uuidUpper');
    elements.uuidRegenerate = document.getElementById('uuidRegenerate');
    elements.uuidList = document.getElementById('uuidList');
    elements.uaBrowser = document.getElementById('uaBrowser');
    elements.uaOS = document.getElementById('uaOS');
    elements.uaCount = document.getElementById('uaCount');
    elements.uaResults = document.getElementById('uaResults');
    elements.sshType = document.getElementById('sshType');
    elements.sshComment = document.getElementById('sshComment');
    elements.sshNote = document.getElementById('sshNote');
    elements.sshGenerate = document.getElementById('sshGenerate');
    elements.sshFingerprint = document.getElementById('sshFingerprint');
    elements.sshSavePublic = document.getElementById('sshSavePublic');
    elements.sshPublic = document.getElementById('sshPublic');
    elements.sshSavePrivate = document.getElementById('sshSavePrivate');
    elements.sshPrivate = document.getElementById('sshPrivate');
    elements.fingerprintSearch = document.getElementById('fingerprintSearch');
    elements.fingerprintCount = document.getElementById('fingerprintCount');
    elements.fingerprintRefresh = document.getElementById('fingerprintRefresh');
    elements.fingerprintCopyAll = document.getElementById('fingerprintCopyAll');
    elements.fingerprintGrid = document.getElementById('fingerprintGrid');
    elements.randomLength = document.getElementById('randomLength');
    elements.randomCount = document.getElementById('randomCount');
    elements.randomIncludeDigits = document.getElementById('randomIncludeDigits');
    elements.randomIncludeLower = document.getElementById('randomIncludeLower');
    elements.randomIncludeUpper = document.getElementById('randomIncludeUpper');
    elements.randomIncludeSymbols = document.getElementById('randomIncludeSymbols');
    elements.randomExclude = document.getElementById('randomExclude');
    elements.randomGenerate = document.getElementById('randomGenerate');
    elements.randomSymbolsGroup = document.getElementById('randomSymbolsGroup');
    elements.randomSymbolToggles = document.getElementById('randomSymbolToggles');
    elements.randomMinimums = document.getElementById('randomMinimums');
    elements.randomMinDigitsRow = document.getElementById('randomMinDigitsRow');
    elements.randomMinDigits = document.getElementById('randomMinDigits');
    elements.randomMinLowerRow = document.getElementById('randomMinLowerRow');
    elements.randomMinLower = document.getElementById('randomMinLower');
    elements.randomMinUpperRow = document.getElementById('randomMinUpperRow');
    elements.randomMinUpper = document.getElementById('randomMinUpper');
    elements.randomMinSymbolsRow = document.getElementById('randomMinSymbolsRow');
    elements.randomMinSymbols = document.getElementById('randomMinSymbols');
    elements.randomDigitOptions = document.getElementById('randomDigitOptions');
    elements.randomAllowZero = document.getElementById('randomAllowZero');
    elements.randomDigitRangeRow = document.getElementById('randomDigitRangeRow');
    elements.randomDigitMin = document.getElementById('randomDigitMin');
    elements.randomDigitMax = document.getElementById('randomDigitMax');
    elements.randomMeta = document.getElementById('randomMeta');
    elements.randomCopyAll = document.getElementById('randomCopyAll');
    elements.randomError = document.getElementById('randomError');
    elements.randomResults = document.getElementById('randomResults');
    elements.asciiFont = document.getElementById('asciiFont');
    elements.asciiWidth = document.getElementById('asciiWidth');
    elements.asciiAlignLeft = document.getElementById('asciiAlignLeft');
    elements.asciiAlignCenter = document.getElementById('asciiAlignCenter');
    elements.asciiAlignRight = document.getElementById('asciiAlignRight');
    elements.asciiInput = document.getElementById('asciiInput');
    elements.asciiMeta = document.getElementById('asciiMeta');
    elements.asciiDownload = document.getElementById('asciiDownload');
    elements.asciiError = document.getElementById('asciiError');
    elements.asciiOutput = document.getElementById('asciiOutput');
    elements.qrModeOtp = document.getElementById('qrModeOtp');
    elements.qrModeWifi = document.getElementById('qrModeWifi');
    elements.qrModeCustom = document.getElementById('qrModeCustom');
    elements.qrEccLevel = document.getElementById('qrEccLevel');
    elements.qrFormat = document.getElementById('qrFormat');
    elements.qrContentLabel = document.getElementById('qrContentLabel');
    elements.qrFields = document.getElementById('qrFields');
    elements.qrOtpIssuer = document.getElementById('qrOtpIssuer');
    elements.qrOtpAccount = document.getElementById('qrOtpAccount');
    elements.qrOtpSecret = document.getElementById('qrOtpSecret');
    elements.qrOtpAlgorithm = document.getElementById('qrOtpAlgorithm');
    elements.qrOtpPeriod = document.getElementById('qrOtpPeriod');
    elements.qrOtpDigits = document.getElementById('qrOtpDigits');
    elements.qrWifiSsid = document.getElementById('qrWifiSsid');
    elements.qrWifiType = document.getElementById('qrWifiType');
    elements.qrWifiPassRow = document.getElementById('qrWifiPassRow');
    elements.qrWifiPass = document.getElementById('qrWifiPass');
    elements.qrCustomString = document.getElementById('qrCustomString');
    elements.qrMeta = document.getElementById('qrMeta');
    elements.qrDownload = document.getElementById('qrDownload');
    elements.qrError = document.getElementById('qrError');
    elements.qrPreview = document.getElementById('qrPreview');
    elements.qrPayload = document.getElementById('qrPayload');
    elements.qrVerdict = document.getElementById('qrVerdict');
    elements.qrDark = document.getElementById('qrDark');
    elements.qrCorners = document.getElementById('qrCorners');
    elements.qrLight = document.getElementById('qrLight');
    elements.qrLogoChoose = document.getElementById('qrLogoChoose');
    elements.qrLogoRemove = document.getElementById('qrLogoRemove');
    elements.qrLogoFile = document.getElementById('qrLogoFile');
    elements.qrLogoSizeRow = document.getElementById('qrLogoSizeRow');
    elements.qrLogoSize = document.getElementById('qrLogoSize');
    elements.qrLogoSizeValue = document.getElementById('qrLogoSizeValue');
    elements.qrStyleReset = document.getElementById('qrStyleReset');
    elements.qrParseDrop = document.getElementById('qrParseDrop');
    elements.qrParseFile = document.getElementById('qrParseFile');
    elements.qrParseResults = document.getElementById('qrParseResults');
    elements.totpAlgorithm = document.getElementById('totpAlgorithm');
    elements.totpPeriod = document.getElementById('totpPeriod');
    elements.totpDigits = document.getElementById('totpDigits');
    elements.totpSecret = document.getElementById('totpSecret');
    elements.totpError = document.getElementById('totpError');
    elements.totpResult = document.getElementById('totpResult');
    elements.totpCode = document.getElementById('totpCode');
    elements.totpBar = document.getElementById('totpBar');
    elements.totpRemaining = document.getElementById('totpRemaining');
    elements.dataRows = document.getElementById('dataRows');
    elements.dataGenerate = document.getElementById('dataGenerate');
    elements.dataSchema = document.getElementById('dataSchema');
    elements.dataColumnEditor = document.getElementById('dataColumnEditor');
    elements.dataOutputLabel = document.getElementById('dataOutputLabel');
    elements.dataOutputMeta = document.getElementById('dataOutputMeta');
    elements.dataSave = document.getElementById('dataSave');
    elements.dataError = document.getElementById('dataError');
    elements.dataOutput = document.getElementById('dataOutput');
    elements.timestampFormat = document.getElementById('timestampFormat');
    elements.timestampPattern = document.getElementById('timestampPattern');
    elements.timestampInput = document.getElementById('timestampInput');
    elements.timestampZone = document.getElementById('timestampZone');
    elements.timestampNow = document.getElementById('timestampNow');
    elements.timestampKind = document.getElementById('timestampKind');
    elements.timestampWords = document.getElementById('timestampWords');
    elements.timestampHelp = document.getElementById('timestampHelp');
    elements.timestampUnix = document.getElementById('timestampUnix');
    elements.timestampRelative = document.getElementById('timestampRelative');
    elements.timestampCustom = document.getElementById('timestampCustom');
    elements.timestampAddFormat = document.getElementById('timestampAddFormat');
    elements.timestampUtc = document.getElementById('timestampUtc');
    elements.timestampLocal = document.getElementById('timestampLocal');
    elements.timestampZoneLabel = document.getElementById('timestampZoneLabel');
    elements.cronInput = document.getElementById('cronInput');
    elements.cronSeconds = document.getElementById('cronSeconds');
    elements.cronZone = document.getElementById('cronZone');
    elements.cronAlias = document.getElementById('cronAlias');
    elements.cronWords = document.getElementById('cronWords');
    elements.cronFields = document.getElementById('cronFields');
    elements.cronSchedule = document.getElementById('cronSchedule');
    elements.cronRuns = document.getElementById('cronRuns');
    elements.cronZoneLabel = document.getElementById('cronZoneLabel');
    elements.cronBuild = document.getElementById('cronBuild');
    elements.cronExamples = document.getElementById('cronExamples');
    elements.hashEncoding = document.getElementById('hashEncoding');
    elements.hashControls = document.getElementById('hashControls');
    elements.hashUseHmac = document.getElementById('hashUseHmac');
    elements.hashHmacSecret = document.getElementById('hashHmacSecret');
    elements.diffLeftInput = document.getElementById('diffLeftInput');
    elements.diffRightInput = document.getElementById('diffRightInput');
    elements.diffLeftLabel = document.getElementById('diffLeftLabel');
    elements.diffRightLabel = document.getElementById('diffRightLabel');
    elements.diffOutput = document.getElementById('diffOutput');
    elements.diffSummary = document.getElementById('diffSummary');
    elements.diffClear = document.getElementById('diffClear');
    elements.diffSwap = document.getElementById('diffSwap');
    elements.diffPrev = document.getElementById('diffPrev');
    elements.diffNext = document.getElementById('diffNext');
    elements.diffCopy = document.getElementById('diffCopy');
    elements.cryptoDirEncrypt = document.getElementById('cryptoDirEncrypt');
    elements.cryptoDirDecrypt = document.getElementById('cryptoDirDecrypt');
    elements.cryptoAlgorithm = document.getElementById('cryptoAlgorithm');
    elements.cryptoModeText = document.getElementById('cryptoModeText');
    elements.cryptoModeFile = document.getElementById('cryptoModeFile');
    elements.cryptoRun = document.getElementById('cryptoRun');
    elements.cryptoRunLabel = document.getElementById('cryptoRunLabel');
    elements.cryptoKey = document.getElementById('cryptoKey');
    elements.cryptoGenerateKey = document.getElementById('cryptoGenerateKey');
    elements.cryptoNonceWrap = document.getElementById('cryptoNonceWrap');
    elements.cryptoPassword = document.getElementById('cryptoPassword');
    elements.cryptoShowPassword = document.getElementById('cryptoShowPassword');
    elements.cryptoPublicKey = document.getElementById('cryptoPublicKey');
    elements.cryptoPrivateKey = document.getElementById('cryptoPrivateKey');
    elements.cryptoGeneratePair = document.getElementById('cryptoGeneratePair');
    elements.cryptoHint = document.getElementById('cryptoHint');
    elements.cryptoNonce = document.getElementById('cryptoNonce');
    elements.cryptoText = document.getElementById('cryptoText');
    elements.cryptoInputLabel = document.getElementById('cryptoInputLabel');
    elements.cryptoInputMeta = document.getElementById('cryptoInputMeta');
    elements.cryptoInput = document.getElementById('cryptoInput');
    elements.cryptoOutputLabel = document.getElementById('cryptoOutputLabel');
    elements.cryptoOutputMeta = document.getElementById('cryptoOutputMeta');
    elements.cryptoSaveText = document.getElementById('cryptoSaveText');
    elements.cryptoError = document.getElementById('cryptoError');
    elements.cryptoOutput = document.getElementById('cryptoOutput');
    elements.cryptoFiles = document.getElementById('cryptoFiles');
    elements.cryptoDrop = document.getElementById('cryptoDrop');
    elements.cryptoDropMeta = document.getElementById('cryptoDropMeta');
    elements.cryptoFile = document.getElementById('cryptoFile');
    elements.cryptoFileTable = document.getElementById('cryptoFileTable');
    elements.cryptoFileList = document.getElementById('cryptoFileList');
    elements.cryptoDownload = document.getElementById('cryptoDownload');
    for (const id of [
        'previewHtmlOptions',
        'previewWidth',
        'previewScripts',
        'previewNetwork',
        'previewSvgOptions',
        'previewFit',
        'previewBack',
        'previewInput',
        'previewInputMeta',
        'previewClear',
        'previewMeta',
        'previewError',
        'previewEmpty',
        'previewStage',
        'previewNote',
        'previewPngWidth',
        'previewSavePng',
        'previewCopyUri',
        'imageSvgWidthField',
        'imageSvgWidth',
        'regexPattern',
        'regexFlags',
        'regexMode',
        'regexReplaceField',
        'regexReplacement',
        'regexText',
        'regexTextMeta',
        'regexMarks',
        'regexSample',
        'regexClear',
        'regexTitle',
        'regexMeta',
        'regexActions',
        'regexError',
        'regexOutput',
        'regexMatches',
        'regexList',
        'regexMore',
        'regexHelp',
        'jsonPath',
        'jsonPathShow',
        'jsonPathInput',
        'jsonPathInputMeta',
        'jsonPathSample',
        'jsonPathClear',
        'jsonPathMeta',
        'jsonPathError',
        'jsonPathOutput',
        'jsonPathHelp',
        'colorPicker',
        'colorInput',
        'colorError',
        'colorNotations',
        'colorClipped',
        'colorBackPicker',
        'colorBack',
        'colorSwap',
        'colorSample',
        'colorRatio',
        'colorRules',
        'colorShades',
        'curlLanguage',
        'curlInput',
        'curlSample',
        'curlClear',
        'curlError',
        'curlEmpty',
        'curlOutput',
        'curlNotes',
    ]) {
        elements[id] = document.getElementById(id);
    }
    elements.certInput = document.getElementById('certInput');
    elements.certResults = document.getElementById('certResults');
    elements.certSummary = document.getElementById('certSummary');
    elements.certSample = document.getElementById('certSample');
}

// Links rather than buttons: the address is the route, so a tool also opens in a new tab.
function renderSidebar() {
    if (!elements.toolGroups) return;
    elements.toolGroups.replaceChildren(
        ...toolGroups.flatMap((group) => {
            const title = document.createElement('h2');
            title.className = 'group-title';
            title.textContent = group.name;
            const links = group.tools.map((tool) => {
                const link = document.createElement('a');
                link.className = 'nav-item';
                link.href = hashForTool(tool.id);
                link.dataset.toolId = tool.id;
                const icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
                icon.classList.add('ci');
                icon.setAttribute('aria-hidden', 'true');
                const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
                use.setAttribute('href', `#ci-${toolIcons[tool.id]}`);
                icon.append(use);
                link.append(icon, tool.label);
                return link;
            });
            return [title, ...links];
        })
    );
    updateToolButtons();
}

// Every word must appear in a tool's name or description; a heading stays while any of its tools do.
function filterTools(query) {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    let title = null;
    let titleKept = false;
    const closeGroup = () => {
        if (title) title.hidden = !titleKept;
    };
    for (const node of elements.toolGroups?.children || []) {
        if (node.classList.contains('group-title')) {
            closeGroup();
            title = node;
            titleKept = false;
            continue;
        }
        const meta = toolInfo[node.dataset.toolId];
        const names = [meta.label, meta.description];
        const text = [...names, ...names.map(source)].join(' ').toLowerCase();
        node.hidden = !words.every((word) => text.includes(word));
        titleKept ||= !node.hidden;
    }
    closeGroup();
}

function setNavOpen(open) {
    elements.app?.classList.toggle('nav-open', open);
    elements.navToggle?.setAttribute('aria-expanded', String(open));
}

// The run shortcut as this keyboard writes it.
function labelShortcuts() {
    document.querySelectorAll('kbd[data-keys="run"]').forEach((kbd) => {
        kbd.textContent = isMac ? '⌘↵' : 'Ctrl+↵';
    });
}

function isTyping(target) {
    return (
        target instanceof HTMLElement &&
        (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName))
    );
}

function handleGlobalKeys(event) {
    // ⌘/Ctrl+Enter runs the visible tool's one slow or repeatable action.
    if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
        const run = document.querySelector('.tool-body:not([hidden]) [data-run]');
        if (run && !run.disabled) {
            event.preventDefault();
            run.click();
        }
        return;
    }
    if (event.key === '/' && !embedded && !isTyping(event.target)) {
        event.preventDefault();
        setNavOpen(true);
        elements.toolSearch?.focus();
        return;
    }
    if (event.key === 'Escape') setNavOpen(false);
}

function handleSearchKeys(event) {
    if (event.key === 'Enter') {
        const first = elements.toolGroups?.querySelector('.nav-item:not([hidden])');
        if (first) {
            location.hash = first.getAttribute('href');
            elements.toolSearch.blur();
        }
    } else if (event.key === 'Escape') {
        elements.toolSearch.value = '';
        filterTools('');
        elements.toolSearch.blur();
    }
}

// Any button with data-copy-from copies that field; data-copy-text copies itself;
// data-copy-encoding copies that encoding of the whole input.
function handleCopyButtons(event) {
    const button = event.target.closest('[data-copy-from], [data-copy-text], [data-copy-encoding]');
    if (!button) return;
    const { copyEncoding } = button.dataset;
    if (copyEncoding) {
        const full = encode_content_as(copyEncoding, state.coder.encodedBytes);
        copyText(foldsCase(copyEncoding) ? full.toLowerCase() : full);
        return;
    }
    const source = button.dataset.copyFrom && document.getElementById(button.dataset.copyFrom);
    // innerText, not textContent: a diff is a div per line, and only layout adds the breaks.
    const value = source
        ? 'value' in source
            ? source.value
            : source.innerText
        : button.dataset.copyText;
    if (value) copyText(source?.tagName === 'INPUT' ? wrapPem(value) : value);
}

// A one-line field drops the line breaks of a PEM key, and other programs need them.
function wrapPem(text) {
    const [, label, body] =
        /^-----BEGIN ([A-Z ]+)-----([\w+/=\s]+)-----END \1-----\s*$/.exec(text) || [];
    if (!body) return text;
    const lines = body.replace(/\s+/g, '').match(/.{1,64}/g);
    return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`, ''].join('\n');
}

function initCoderControls() {
    elements.decodeVariant.innerHTML = `<option value="auto">${t('Auto')}</option>${allEncodingVariants
        .map(
            (variant) =>
                `<option value="${variant.key}">${variant.group} · ${variant.label}</option>`
        )
        .join('')}`;
}

function bindUI() {
    elements.navToggle?.addEventListener('click', () =>
        setNavOpen(!elements.app?.classList.contains('nav-open'))
    );
    // A click on the dimmed page beside the open list lands on .app itself.
    elements.app?.addEventListener('click', (event) => {
        if (event.target === elements.app) setNavOpen(false);
    });
    elements.toolSearch?.addEventListener('input', () => filterTools(elements.toolSearch.value));
    elements.toolSearch?.addEventListener('keydown', handleSearchKeys);
    document.addEventListener('keydown', handleGlobalKeys);
    document.addEventListener('click', handleCopyButtons);
    elements.swap?.addEventListener('click', () => {
        if (state.currentTool !== 'format') return;
        const from = elements.from?.value || '';
        const to = elements.to?.value || '';
        if (elements.from) elements.from.value = to;
        if (elements.to) elements.to.value = from;
        if (elements.input && elements.output) {
            const previous = elements.input.value;
            elements.input.value = elements.output.value;
            elements.output.value = previous;
        }
        ensureConverterMode();
        scheduleConvert(true);
    });
    elements.copy?.addEventListener('click', () => {
        if (elements.output?.value) copyText(elements.output.value);
    });
    elements.saveOutput?.addEventListener('click', () => {
        const value = elements.output?.value;
        if (!value) return;
        const ext = formatExtensions[elements.to?.value] || 'txt';
        saveFile(new Blob([value], { type: 'text/plain' }), `converted.${ext}`);
    });
    elements.clear?.addEventListener('click', () => {
        if (elements.input) elements.input.value = '';
        convert();
        elements.input?.focus();
    });
    elements.from?.addEventListener('change', () => {
        updateConverterLabels(elements.from?.value || '', elements.to?.value || '');
        ensureConverterMode();
        scheduleConvert(true);
    });
    elements.to?.addEventListener('change', () => {
        updateConverterLabels(elements.from?.value || '', elements.to?.value || '');
        ensureConverterMode();
        scheduleConvert(true);
    });
    elements.input?.addEventListener('input', () => scheduleConvert());
    bindFileDrop(elements.input, ([file]) => readFileIntoInput(file));
    elements.formatInput?.addEventListener('click', () =>
        handleFormatField(elements.input, elements.from?.value, false)
    );
    elements.minifyInput?.addEventListener('click', () =>
        handleFormatField(elements.input, elements.from?.value, true)
    );
    elements.formatOutput?.addEventListener('click', () =>
        handleFormatField(elements.output, elements.to?.value, false)
    );
    elements.minifyOutput?.addEventListener('click', () =>
        handleFormatField(elements.output, elements.to?.value, true)
    );
    elements.formatModeText?.addEventListener('click', () => setFormatMode('text'));
    elements.formatModeFiles?.addEventListener('click', () => setFormatMode('files'));
    elements.tabularFile?.addEventListener('change', (event) => {
        handleTabularFiles(Array.from(event.target.files || []));
        // Choosing the same file again still fires change.
        event.target.value = '';
    });
    bindFileDrop(elements.tabularDrop, handleTabularFiles);
    elements.tabularFrom?.addEventListener('change', (event) => {
        state.tabular.from = event.target.value;
        clearTabularResults();
    });
    elements.tabularTo?.addEventListener('change', (event) => {
        state.tabular.to = event.target.value;
        clearTabularResults();
    });
    elements.tabularConvert?.addEventListener('click', handleTabularConvert);
    elements.tabularDownload?.addEventListener('click', handleTabularDownload);
    elements.tabularFileList?.addEventListener('click', (event) => {
        const button = event.target.closest('[data-save-index]');
        const result = button && state.tabular.files[Number(button.dataset.saveIndex)]?.result;
        if (result) saveFile(result.blob, result.name);
    });
    elements.imageFile?.addEventListener('change', (event) => {
        handleImageFiles(Array.from(event.target.files || []));
        event.target.value = '';
    });
    bindFileDrop(elements.imageDrop, handleImageFiles);
    elements.imageTargetFormat?.addEventListener('change', (event) => {
        state.image.targetFormat = (event.target.value || 'webp').trim().toLowerCase();
        renderImageOptions(state.image.targetFormat);
        renderWatermarkControls();
    });
    elements.imageConvert?.addEventListener('click', handleImageConvert);
    elements.imageDownload?.addEventListener('click', handleImageDownload);
    elements.imageBatchList?.addEventListener('click', handleImageBatchListClick);
    elements.watermarkToggle?.addEventListener('change', handleWatermarkToggle);
    elements.watermarkText?.addEventListener('input', handleWatermarkChange);
    elements.watermarkOpacity?.addEventListener('input', handleWatermarkRangeChange);
    elements.watermarkRotation?.addEventListener('input', handleWatermarkRangeChange);
    elements.watermarkSpacing?.addEventListener('input', handleWatermarkRangeChange);
    elements.watermarkFontSize?.addEventListener('input', handleWatermarkRangeChange);
    elements.watermarkColor?.addEventListener('input', handleWatermarkChange);
    elements.watermarkDirection?.addEventListener('change', handleWatermarkChange);
    window.addEventListener('hashchange', () => syncToolFromHash(false));
    [
        elements.coderInput,
        elements.cryptoInput,
        elements.pairInput,
        elements.pairOutput,
        elements.qrCustomString,
    ].forEach((field) => field?.addEventListener('input', () => wrapUnlessHuge(field)));
    elements.coderInput?.addEventListener('input', scheduleCoder);
    elements.baseDirEncode?.addEventListener('click', () => setBaseDirection('encode'));
    elements.baseDirDecode?.addEventListener('click', () => setBaseDirection('decode'));
    elements.coderModeText?.addEventListener('click', () => setCoderInputMode('text'));
    elements.coderModeFile?.addEventListener('click', () => setCoderInputMode('file'));
    elements.coderFile?.addEventListener('change', (event) => {
        loadCoderFile(event.target.files?.[0]);
        // Choosing the same file again still fires change.
        event.target.value = '';
    });
    bindFileDrop(elements.coderDrop, ([file]) => loadCoderFile(file));
    // A file dropped on the text is meant as the input, whatever the switch says.
    bindFileDrop(elements.coderInput, ([file]) => {
        state.coder.inputMode = 'file';
        loadCoderFile(file);
    });
    elements.decodeVariant?.addEventListener('change', runCoder);
    elements.encodeLower?.addEventListener('change', runCoder);
    elements.hashEncoding?.addEventListener('change', () => {
        state.hashEncoding = elements.hashEncoding.value;
        renderHashControls();
        runCoder();
    });
    elements.hashUpper?.addEventListener('change', runCoder);
    elements.hashUseHmac?.addEventListener('change', () => {
        state.hashUseHmac = elements.hashUseHmac.checked;
        renderHashControls();
        runCoder();
        if (state.hashUseHmac) elements.hashHmacSecret.focus();
    });
    elements.hashHmacSecret?.addEventListener('input', scheduleCoder);
    elements.coderDownloadDecoded?.addEventListener('click', downloadDecodedFile);
    elements.pairInput?.addEventListener('input', () => handlePairInput('input'));
    elements.pairOutput?.addEventListener('input', () => handlePairInput('output'));
    elements.urlQueryTable?.addEventListener('input', handleUrlQueryTableInput);
    elements.urlQueryTable?.addEventListener('click', handleUrlQueryTableClick);
    elements.urlQueryAdd?.addEventListener('click', () => addUrlQueryRow());
    elements.jwtAlgorithm?.addEventListener('change', () => {
        renderJwtSecretNote();
        if (state.currentTool === 'coder-jwt') {
            runPairConversion('input');
        }
    });
    elements.jwtSecret?.addEventListener('input', () => {
        renderJwtSecretNote();
        if (state.currentTool !== 'coder-jwt') return;
        // A pasted token is re-checked against the secret; a payload is re-signed.
        const source = state.pairLastSource === 'output' ? 'output' : 'input';
        const field = source === 'output' ? elements.pairOutput : elements.pairInput;
        if (field?.value.trim()) runPairConversion(source);
    });
    elements.numberBinary?.addEventListener('input', () => handleNumberInput('binary'));
    elements.numberOctal?.addEventListener('input', () => handleNumberInput('octal'));
    elements.numberDecimal?.addEventListener('input', () => handleNumberInput('decimal'));
    elements.numberHex?.addEventListener('input', () => handleNumberInput('hex'));
    unitKeys.forEach((key) => {
        const id = `unit${capitalize(key)}`;
        elements[id]?.addEventListener('input', () => handleUnitInput(key));
    });
    elements.ipv4Input?.addEventListener('input', () => runIPv4Conversion());
    elements.uuidUpper?.addEventListener('change', renderUUIDs);
    elements.uuidRegenerate?.addEventListener('click', refreshUUIDs);
    elements.uaBrowser?.addEventListener('change', activateUserAgentTool);
    elements.uaOS?.addEventListener('change', activateUserAgentTool);
    // Out-of-range numbers are used clamped; the field shows the clamped value
    // once it's left (not while typing: 5 is on the way to 50), so it never
    // claims a length or digit count the output doesn't have.
    document.querySelectorAll('input[type="number"][min][max]').forEach((input) => {
        input.addEventListener('change', () => {
            if (input.value === '') return;
            const fallback = Number(input.defaultValue);
            const value = clampNumber(input.value, Number(input.min), Number(input.max), fallback);
            input.value = String(value);
        });
    });
    [
        elements.randomLength,
        elements.randomCount,
        elements.randomExclude,
        elements.randomMinDigits,
        elements.randomMinLower,
        elements.randomMinUpper,
        elements.randomMinSymbols,
        elements.randomDigitMin,
        elements.randomDigitMax,
    ].forEach((input) => input?.addEventListener('input', scheduleRandom));
    [
        elements.randomIncludeDigits,
        elements.randomIncludeLower,
        elements.randomIncludeUpper,
        elements.randomAllowZero,
    ].forEach((input) => input?.addEventListener('change', scheduleRandom));
    elements.randomIncludeSymbols?.addEventListener('change', () => {
        // Ticked with none picked it would add nothing: start again from all of them.
        if (elements.randomIncludeSymbols.checked && !state.random.symbols.size) {
            specialCharacters.forEach((symbol) => state.random.symbols.add(symbol));
            renderSymbolButtons();
        }
        scheduleRandom();
    });
    elements.randomSymbolToggles?.addEventListener('click', handleRandomSymbolToggle);
    elements.randomGenerate?.addEventListener('click', runRandomGenerator);
    elements.randomCopyAll?.addEventListener('click', () =>
        copyText(state.random.results.join('\n'), t('Copied every string'))
    );
    elements.asciiInput?.addEventListener('input', scheduleAscii);
    elements.asciiWidth?.addEventListener('input', scheduleAscii);
    elements.asciiFont?.addEventListener('change', runAsciiGenerator);
    elements.asciiAlignLeft?.addEventListener('click', () => setAsciiAlign('left'));
    elements.asciiAlignCenter?.addEventListener('click', () => setAsciiAlign('center'));
    elements.asciiAlignRight?.addEventListener('click', () => setAsciiAlign('right'));
    elements.asciiDownload?.addEventListener('click', handleAsciiDownload);
    elements.qrModeOtp?.addEventListener('click', () => setQrMode('otp'));
    elements.qrModeWifi?.addEventListener('click', () => setQrMode('wifi'));
    elements.qrModeCustom?.addEventListener('click', () => setQrMode('custom'));
    elements.qrFields?.addEventListener('input', scheduleQr);
    // Security None has no password to ask for.
    elements.qrWifiType?.addEventListener('change', renderQrMode);
    elements.qrCustomString?.addEventListener('input', scheduleQr);
    elements.qrEccLevel?.addEventListener('change', runQr);
    elements.qrFormat?.addEventListener('change', runQr);
    elements.qrDownload?.addEventListener('click', downloadQrImage);
    elements.qrDark?.addEventListener('input', () => {
        if (state.qr.cornersLinked) elements.qrCorners.value = elements.qrDark.value;
        scheduleQr();
    });
    elements.qrCorners?.addEventListener('input', () => {
        state.qr.cornersLinked = false;
        scheduleQr();
    });
    elements.qrLight?.addEventListener('input', scheduleQr);
    elements.qrLogoChoose?.addEventListener('click', () => elements.qrLogoFile.click());
    elements.qrLogoFile?.addEventListener('change', (event) => {
        const [file] = event.target.files || [];
        event.target.value = '';
        if (file) setQrLogo(file);
    });
    elements.qrLogoRemove?.addEventListener('click', () => {
        state.qr.logo = null;
        renderQrStyle();
        runQr();
        elements.qrLogoChoose.focus();
    });
    elements.qrLogoSize?.addEventListener('input', () => {
        elements.qrLogoSizeValue.textContent = `${elements.qrLogoSize.value}%`;
        scheduleQr();
    });
    elements.qrStyleReset?.addEventListener('click', resetQrStyle);
    elements.qrParseFile?.addEventListener('change', (event) => {
        addQrParseFiles(Array.from(event.target.files || []));
        event.target.value = '';
    });
    bindFileDrop(elements.qrParseDrop, addQrParseFiles);
    elements.sshType?.addEventListener('change', runSshGenerator);
    elements.sshGenerate?.addEventListener('click', runSshGenerator);
    elements.sshSavePublic?.addEventListener('click', () => saveSshKey('public'));
    elements.sshSavePrivate?.addEventListener('click', () => saveSshKey('private'));
    elements.fingerprintRefresh?.addEventListener('click', refreshFingerprint);
    elements.fingerprintCopyAll?.addEventListener('click', handleFingerprintCopyAll);
    elements.fingerprintSearch?.addEventListener('input', () =>
        renderFingerprintFacts(state.fingerprintFacts)
    );
    elements.totpSecret?.addEventListener('input', handleTotpSecretInput);
    [elements.totpAlgorithm, elements.totpPeriod, elements.totpDigits].forEach((input) =>
        input?.addEventListener('input', refreshTotp)
    );
    elements.dataSchema?.addEventListener('input', scheduleDataSchema);
    elements.dataRows?.addEventListener('input', scheduleData);
    elements.dataGenerate?.addEventListener('click', runDataGenerator);
    elements.dataSave?.addEventListener('click', saveDataOutput);
    elements.dataColumnEditor?.addEventListener('input', handleDataOverrideInput);
    elements.kdfAlgoBcrypt?.addEventListener('click', () => setKdfAlgorithm('bcrypt'));
    elements.kdfAlgoArgon?.addEventListener('click', () => setKdfAlgorithm('argon2'));
    elements.kdfGenerate?.addEventListener('click', runKdfHash);
    elements.kdfShowPassword?.addEventListener('click', () =>
        togglePassword(elements.kdfPassword, elements.kdfShowPassword)
    );
    elements.kdfPassword?.addEventListener('input', scheduleKdfVerify);
    elements.kdfVerifyHash?.addEventListener('input', scheduleKdfVerify);
    elements.cryptoDirEncrypt?.addEventListener('click', () => setCryptoDirection('encrypt'));
    elements.cryptoDirDecrypt?.addEventListener('click', () => setCryptoDirection('decrypt'));
    elements.cryptoModeText?.addEventListener('click', () => setCryptoInputMode('text'));
    elements.cryptoModeFile?.addEventListener('click', () => setCryptoInputMode('files'));
    elements.cryptoAlgorithm?.addEventListener('change', handleCryptoAlgorithmChange);
    elements.cryptoRun?.addEventListener('click', runCrypto);
    elements.cryptoGenerateKey?.addEventListener('click', seedCryptoKey);
    elements.cryptoKey?.addEventListener('input', handleCryptoKeyChange);
    elements.cryptoNonce?.addEventListener('input', handleCryptoKeyChange);
    elements.cryptoPrivateKey?.addEventListener('input', handleCryptoKeyChange);
    elements.cryptoShowPassword?.addEventListener('click', () =>
        togglePassword(elements.cryptoPassword, elements.cryptoShowPassword)
    );
    elements.cryptoGeneratePair?.addEventListener('click', seedCryptoPair);
    elements.cryptoInput?.addEventListener('input', handleCryptoInput);
    elements.cryptoSaveText?.addEventListener('click', saveCryptoText);
    elements.cryptoFile?.addEventListener('change', (event) => {
        addCryptoFiles(Array.from(event.target.files || []));
        event.target.value = '';
    });
    bindFileDrop(elements.cryptoDrop, addCryptoFiles);
    elements.cryptoFileList?.addEventListener('click', handleCryptoFileListClick);
    elements.cryptoDownload?.addEventListener('click', handleCryptoDownload);
    elements.timestampInput?.addEventListener('input', () => runTimestamp());
    elements.timestampFormat?.addEventListener('change', () => {
        const custom = elements.timestampFormat.value === 'custom';
        elements.timestampPattern.hidden = !custom;
        if (custom) elements.timestampPattern.focus();
        runTimestamp();
    });
    elements.timestampPattern?.addEventListener('input', () => runTimestamp());
    elements.timestampZone?.addEventListener('change', () => runTimestamp());
    elements.timestampNow?.addEventListener('click', () => {
        elements.timestampInput.value = 'now';
        elements.timestampFormat.value = 'auto';
        elements.timestampPattern.hidden = true;
        runTimestamp();
    });
    elements.timestampAddFormat?.addEventListener('click', addTimestampFormat);
    elements.timestampCustom?.addEventListener('input', handleTimestampFormatEdit);
    elements.timestampCustom?.addEventListener('click', handleTimestampFormatRemove);
    elements.cronInput?.addEventListener('input', () => runCron());
    ['keyup', 'click', 'focus', 'blur'].forEach((type) =>
        elements.cronInput?.addEventListener(type, highlightCronField)
    );
    elements.cronSeconds?.addEventListener('change', toggleCronSeconds);
    elements.cronZone?.addEventListener('change', renderCronRuns);
    elements.cronBuild?.addEventListener('click', handleCronBuildClick);
    elements.cronBuild?.addEventListener('input', handleCronBuildInput);
    elements.cronExamples?.addEventListener('click', (event) => {
        const row = event.target.closest('[data-cron]');
        if (!row) return;
        elements.cronInput.value = row.dataset.cron;
        runCron();
        elements.cronInput.focus();
    });

    // Diff tool event listeners
    // Diff is automatically generated on input via handleDiffInput
    elements.diffLeftInput?.addEventListener('input', handleDiffInput);
    elements.diffRightInput?.addEventListener('input', handleDiffInput);
    elements.diffClear?.addEventListener('click', handleDiffClear);
    elements.diffSwap?.addEventListener('click', handleDiffSwap);
    elements.diffPrev?.addEventListener('click', () => goToChange(-1));
    elements.diffNext?.addEventListener('click', () => goToChange(1));
    elements.diffCopy?.addEventListener('click', copyDiffPatch);
    elements.diffOutput?.addEventListener('click', expandDiffGap);

    elements.previewInput.addEventListener('input', () => {
        clearTimeout(state.preview.timer);
        state.preview.timer = setTimeout(renderPreview, 200);
    });
    bindFileDrop(elements.previewInput, async ([file]) => {
        elements.previewInput.value = await file.text();
        renderPreview();
    });
    elements.previewClear.addEventListener('click', () => {
        elements.previewInput.value = '';
        renderPreview();
        elements.previewInput.focus();
    });
    elements.previewScripts.addEventListener('change', renderPreview);
    elements.previewNetwork.addEventListener('change', renderPreview);
    bindChoice(elements.previewWidth, (data) => {
        state.preview.width = Number(data.width);
        sizePreviewFrame();
    });
    bindChoice(elements.previewFit, (data) => {
        state.preview.fit = data.fit === 'true';
        sizePreviewPicture();
    });
    bindChoice(elements.previewBack, (data) => {
        state.preview.back = data.back;
        elements.previewStage.dataset.back = data.back;
    });
    new ResizeObserver(sizePreviewFrame).observe(elements.previewStage);
    elements.previewSavePng.addEventListener('click', savePreviewPng);
    elements.previewCopyUri.addEventListener('click', () =>
        copyText(svgDataUri(state.preview.source))
    );
    bindRegex();
    bindJsonPath();
    bindColor();
    bindCurl();
    elements.certInput?.addEventListener('input', scheduleCertInspector);
    elements.certSample?.addEventListener('click', () => {
        elements.certInput.value = sampleCertificateChain.trim();
        runCertInspector();
    });
}

function ensureConverterMode() {
    if (state.currentTool !== 'format') return false;
    const from = elements.from?.value || '';
    const to = elements.to?.value || '';
    if (!supportedFormats.has(from) || !supportedFormats.has(to)) {
        setStatus(t('Unsupported format'), true);
        return false;
    }
    updateConverterLabels(from, to);
    state.formatKey = `${from}|${to}`;
    return true;
}

function updateConverterLabels(from, to) {
    if (elements.inputLabel) elements.inputLabel.textContent = from || t('Input');
    if (elements.outputLabel) elements.outputLabel.textContent = to || t('Output');
    if (elements.outputEmptyTitle) {
        elements.outputEmptyTitle.textContent = t('{format} appears here as you type', {
            format: to || t('The result'),
        });
    }
    if (elements.input) {
        elements.input.placeholder = samples[from] || elements.input.placeholder;
    }
}

// Text and Files are one tool: the same From/To idea, typed text or whole data files.
function setFormatMode(mode) {
    const files = mode === 'files';
    elements.formatModeText?.setAttribute('aria-pressed', String(!files));
    elements.formatModeFiles?.setAttribute('aria-pressed', String(files));
    for (const el of [elements.textFormats, elements.formatText]) if (el) el.hidden = files;
    for (const el of [elements.fileFormats, elements.fileActions, elements.formatFiles]) {
        if (el) el.hidden = !files;
    }
    if (elements.toolDesc && state.currentTool === 'format') {
        elements.toolDesc.textContent = files
            ? t('Parquet, Avro, Arrow IPC, CSV, TSV and JSON files, converted in the browser')
            : toolInfo.format.description;
    }
}

// Files dropped on a zone (or an editor) go where choosing them would; left alone,
// the browser would open the file in place of the page.
function bindFileDrop(target, onFiles) {
    if (!target) return;
    target.addEventListener('dragover', (event) => {
        if (!event.dataTransfer?.types.includes('Files')) return;
        event.preventDefault();
        target.classList.add('dragging');
    });
    target.addEventListener('dragleave', () => target.classList.remove('dragging'));
    target.addEventListener('drop', (event) => {
        target.classList.remove('dragging');
        const files = Array.from(event.dataTransfer?.files || []);
        if (!files.length) return;
        event.preventDefault();
        onFiles(files);
    });
}

async function readFileIntoInput(file) {
    if (!file || !elements.input) return;
    const format = formatByExtension[file.name.split('.').pop()?.toLowerCase()];
    if (format && elements.from && elements.from.value !== format) {
        elements.from.value = format;
        updateConverterLabels(format, elements.to?.value || '');
    }
    elements.input.value = await file.text();
    scheduleConvert(true);
}

function initTabularControls() {
    if (!elements.tabularFrom || !elements.tabularTo) return;
    const options = tabularFormats.map((fmt) => `<option value="${fmt}">${fmt}</option>`).join('');
    elements.tabularFrom.innerHTML = options;
    elements.tabularTo.innerHTML = options;
    elements.tabularFrom.value = state.tabular.from;
    elements.tabularTo.value = state.tabular.to;
}

function scheduleConvert(immediate = false) {
    if (state.currentTool !== 'format') return;
    if (!ensureConverterMode()) return;
    if (immediate) {
        convert();
        return;
    }
    clearTimeout(convertTimer);
    convertTimer = setTimeout(() => convert(), 250);
}

function lineCount(text) {
    const lines = text ? text.split('\n').length : 0;
    return lines ? formatCount(lines, 'line') : '';
}

function showConverterOutput(text) {
    if (elements.output) {
        elements.output.value = text;
        elements.output.hidden = !text;
    }
    if (elements.outputEmpty) elements.outputEmpty.hidden = Boolean(text);
    if (elements.outputMeta) elements.outputMeta.textContent = lineCount(text);
    if (elements.inputMeta) elements.inputMeta.textContent = lineCount(elements.input?.value || '');
}

function convert() {
    if (state.currentTool !== 'format') return;
    if (!state.wasmReady) {
        setStatus(t('Waiting for WebAssembly...'), true);
        return;
    }
    const from = elements.from?.value || '';
    const to = elements.to?.value || '';
    const text = elements.input?.value || '';
    if (!text.trim()) {
        showConverterOutput('');
        setStatus('');
        return;
    }
    try {
        showConverterOutput(transform_format(from, to, text) || '');
        setStatus('');
    } catch (err) {
        showConverterOutput('');
        setStatus(say(err), true);
    }
}

function guessTabularFormat(fileName) {
    if (!fileName) return null;
    const lower = fileName.toLowerCase();
    if (lower.endsWith('.parquet')) return 'Parquet';
    if (lower.endsWith('.avro')) return 'Avro';
    if (lower.endsWith('.arrow') || lower.endsWith('.ipc') || lower.endsWith('.feather')) {
        return 'Arrow IPC';
    }
    if (lower.endsWith('.tsv')) return 'TSV';
    if (lower.endsWith('.csv')) return 'CSV';
    if (lower.endsWith('.json') || lower.endsWith('.ndjson')) return 'JSON';
    return null;
}

function readFileAsBytes(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(new Uint8Array(reader.result || new ArrayBuffer(0)));
        reader.onerror = () => reject(reader.error || new Error(t('Failed to read file')));
        reader.readAsArrayBuffer(file);
    });
}

async function handleTabularFiles(files) {
    if (!files.length) return;
    try {
        const buffers = await Promise.all(files.map((file) => readFileAsBytes(file)));
        state.tabular.files = files.map((file, idx) => ({
            name: file.name,
            size: file.size,
            bytes: buffers[idx],
            result: null,
            error: '',
        }));
        const guess = guessTabularFormat(files[0]?.name || '');
        if (guess && elements.tabularFrom) {
            elements.tabularFrom.value = guess;
            state.tabular.from = guess;
        }
        setTabularStatus('');
    } catch (err) {
        console.error(err);
        state.tabular.files = [];
        setTabularStatus(t("Couldn't read the files: {reason}", { reason: say(err) }));
    }
    renderTabularFiles();
}

function setTabularStatus(message) {
    if (!elements.tabularStatus) return;
    elements.tabularStatus.textContent = message;
    elements.tabularStatus.hidden = !message;
}

function normalizeRowCount(value) {
    if (typeof value === 'bigint') {
        return Number(value);
    }
    const num = Number(value || 0);
    return Number.isFinite(num) ? num : 0;
}

function deriveOutputName(inputName, targetFormat) {
    // "Arrow IPC" is a display name; its files are .arrow.
    const ext = tabularExtensions[targetFormat] || (targetFormat || 'bin').toLowerCase();
    const base = inputName ? inputName.replace(/\.[^.]+$/, '') : 'converted';
    return `${base}.${ext}`;
}

function clearTabularResults() {
    state.tabular.files.forEach((file) => {
        file.result = null;
        file.error = '';
    });
    renderTabularFiles();
}

function renderTabularFiles() {
    const files = state.tabular.files || [];
    const converted = files.filter((file) => file.result).length;
    if (elements.tabularFiles) elements.tabularFiles.hidden = !files.length;
    elements.tabularDrop?.classList.toggle('compact', files.length > 0);
    if (elements.tabularConvert) {
        const { converting } = state.tabular;
        elements.tabularConvert.disabled = !files.length || converting;
        let label = t('Convert');
        if (converting) label = t('Converting…');
        else if (files.length > 1) label = t('Convert {count} files', { count: files.length });
        elements.tabularConvert.firstChild.textContent = `${label} `;
    }
    if (elements.tabularDownload) {
        // One file is saved from its row; Save all is for a batch.
        elements.tabularDownload.hidden = files.length < 2;
        elements.tabularDownload.disabled = !converted;
    }
    if (!elements.tabularFileList) return;
    elements.tabularFileList.innerHTML = files
        .map((file, index) => {
            const { result, error } = file;
            let outcome = `<td class="meta">${t('Ready')}</td>`;
            if (error) outcome = `<td class="error">${escapeHTML(error)}</td>`;
            else if (result) {
                outcome = `<td class="ok">${escapeHTML(result.name)} · ${formatByteSize(result.blob.size)}</td>`;
            }
            const save = result
                ? `<button class="icon-btn" type="button" title="${t('Save')}" data-save-index="${index}"><svg class="i"><use href="#i-save" /></svg></button>`
                : '';
            const rows = result ? result.rowCount.toLocaleString() : '';
            return `<tr><td>${escapeHTML(file.name)}</td><td>${rows}</td><td>${formatByteSize(file.size)}</td>${outcome}<td>${save}</td></tr>`;
        })
        .join('');
}

// Each file stands alone: one that fails says why in its row and the rest still convert.
async function handleTabularConvert() {
    if (!state.wasmReady) {
        setTabularStatus(t('WebAssembly is not ready yet'));
        return;
    }
    const from = elements.tabularFrom?.value || state.tabular.from;
    const to = elements.tabularTo?.value || state.tabular.to;
    const { files } = state.tabular;
    if (state.tabular.converting) return;
    state.tabular.converting = true;
    renderTabularFiles();
    for (const file of files) {
        await nextPaint();
        // Other files, or other formats, were chosen meanwhile.
        if (
            files !== state.tabular.files ||
            from !== elements.tabularFrom.value ||
            to !== elements.tabularTo.value
        ) {
            break;
        }
        try {
            const result = convert_tabular_format(from, to, file.bytes);
            file.result = {
                blob: new Blob([result.bytes], { type: result.mime_type }),
                name: deriveOutputName(file.name, to),
                rowCount: normalizeRowCount(result.row_count),
            };
            file.error = '';
            result.free();
        } catch (err) {
            file.result = null;
            file.error = say(err);
        }
        renderTabularFiles();
    }
    state.tabular.converting = false;
    setTabularStatus('');
    renderTabularFiles();
}

function handleTabularDownload() {
    state.tabular.files
        .filter((file) => file.result)
        .forEach(({ result }) => saveFile(result.blob, result.name));
}

function handleFormatField(target, formatName, minify) {
    if (!target || state.currentTool !== 'format') return;
    if (!formatName || !supportedFormats.has(formatName)) {
        setStatus(t('Unsupported format'), true);
        return;
    }
    if (!target.value.trim()) return;
    if (!state.wasmReady) {
        setStatus(t('Waiting for WebAssembly...'), true);
        return;
    }
    try {
        const updated = format_content_text(formatName, target.value, Boolean(minify));
        target.value = updated || '';
        showConverterOutput(elements.output?.value || '');
        setStatus('');
    } catch (err) {
        setStatus(say(err), true);
    }
}

function selectTool(toolId) {
    const meta = toolInfo[toolId];
    if (!meta) return;
    const previousTool = state.currentTool;
    state.currentTool = toolId;

    if (previousTool === 'converter-timestamp' && toolId !== 'converter-timestamp') {
        stopTimestampTicker();
    }
    if (isCronTool(previousTool) && !isCronTool(toolId)) stopCronTimer();

    elements.toolName && (elements.toolName.textContent = meta.label);
    elements.toolDesc && (elements.toolDesc.textContent = meta.description || '');
    const workspaceId = meta.workspace;
    showWorkspace(workspaceId);
    updateToolButtons();
    setNavOpen(false);
    if (previousTool && isTotpTool(previousTool) && !isTotpTool(toolId)) {
        stopTotpTimer();
    }
    if (!implementedTools.has(toolId)) {
        setStatus(t("This tool isn't wired up in this build."), true);
    } else {
        setStatus('Ready', false);
    }
    updateHashForTool(toolId);
    if (toolId === 'format') {
        setFormatMode(
            elements.formatModeFiles?.getAttribute('aria-pressed') === 'true' ? 'files' : 'text'
        );
        ensureConverterMode();
        scheduleConvert(true);
        return;
    }
    if (isImageTool(toolId)) {
        activateImageTool();
        return;
    }
    if (coderMainTools.has(toolId)) {
        activateCoderTool(toolId);
        return;
    }
    if (isPairTool(toolId)) {
        activatePairTool(toolId);
        return;
    }
    if (isKdfTool(toolId)) {
        activateKdfTool();
        return;
    }
    if (isNumberTool(toolId)) {
        activateNumberTool();
        return;
    }
    if (isUnitTool(toolId)) {
        activateUnitTool();
        return;
    }
    if (isTimestampTool(toolId)) {
        activateTimestampTool();
        return;
    }
    if (isIPv4Tool(toolId)) {
        activateIPv4Tool();
        return;
    }
    if (activateGeneratorTool(toolId)) return;
    if (isCryptoTool(toolId)) {
        activateCryptoTool();
    } else if (isCertTool(toolId)) {
        activateCertTool();
    } else if (toolId === 'preview') {
        elements.previewInput.focus();
    } else if (isDiffTool(toolId)) {
        activateDiffTool();
    }
}

function showWorkspace(workspaceId) {
    workspaceIds.forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.hidden = id !== workspaceId;
    });
}

function updateToolButtons() {
    elements.toolGroups?.querySelectorAll('.nav-item').forEach((link) => {
        if (link.dataset.toolId === state.currentTool) link.setAttribute('aria-current', 'page');
        else link.removeAttribute('aria-current');
    });
}

function setStatus(message, isError) {
    if (!elements.status) return;
    const text = message || '';
    elements.status.textContent = !isError && quietStatuses.has(text) ? '' : text;
    elements.status.classList.toggle('error', Boolean(isError));
}

// Base encodings and hashes share a workspace; the mode decides the bar and the result.
function activateCoderTool(toolId) {
    const mode = toolId === 'coder-hash' ? 'hash' : state.baseDirection;
    state.coderMode = mode;
    elements.baseDirection.hidden = mode === 'hash';
    elements.baseDirEncode.setAttribute('aria-pressed', String(mode === 'encode'));
    elements.baseDirDecode.setAttribute('aria-pressed', String(mode === 'decode'));
    elements.decodeVariantWrap.hidden = mode !== 'decode';
    elements.encodeLowerWrap.hidden = mode !== 'encode';
    elements.hashControls.hidden = mode !== 'hash';
    elements.coderResultHeading.textContent = coderPanes[mode].result;
    elements.coderInput.placeholder = coderPanes[mode].placeholder;
    elements.coderDropMeta.textContent = coderPanes[mode].file;
    renderHashControls();
    renderCoderSource();
    runCoder();
}

function setBaseDirection(direction) {
    if (state.baseDirection === direction) return;
    if (coderTimer) runCoder();
    state.baseDirection = direction;
    // What was decoded is what gets encoded, so a round trip is one click. The other way
    // the text stays: encoding gives a list, and pasting before picking Decode is common.
    if (direction === 'encode' && state.coder.decodedBytes) encodeWhatWasDecoded();
    activateCoderTool('coder-base');
}

// A text box turns CRLF into LF and shows no byte order mark, so only bytes it gives back
// unchanged go in as text; the rest stay a file.
function encodeWhatWasDecoded() {
    const { decodedBytes, inputMode } = state.coder;
    const shown = elements.coderOutput.value;
    const shownBytes = utf8ToBytes(shown);
    const same =
        shownBytes.length === decodedBytes.length &&
        shownBytes.every((byte, i) => byte === decodedBytes[i]);
    if (inputMode === 'text' && same) {
        setEditorText(elements.coderInput, shown);
        return;
    }
    state.coder.fileBytes = decodedBytes;
    state.coder.fileName = 'decoded.bin';
    state.coder.inputMode = 'file';
}

function scheduleCoder() {
    clearTimeout(coderTimer);
    coderTimer = setTimeout(runCoder, 150);
}

function setCoderInputMode(mode) {
    state.coder.inputMode = mode;
    renderCoderSource();
    runCoder();
}

function renderCoderSource() {
    const file = state.coder.inputMode === 'file';
    elements.coderModeText.setAttribute('aria-pressed', String(!file));
    elements.coderModeFile.setAttribute('aria-pressed', String(file));
    elements.coderInput.hidden = file;
    elements.coderFilePane.hidden = !file;
    elements.coderInputLabel.textContent = file ? t('File') : t('Text');
    elements.coderDrop.classList.toggle('compact', Boolean(state.coder.fileBytes));
    renderCoderInputMeta();
}

function renderCoderInputMeta() {
    const { inputMode, fileBytes, fileName } = state.coder;
    if (inputMode === 'file') {
        elements.coderInputMeta.textContent = fileBytes
            ? `${fileName} · ${formatBytes(fileBytes.length)}`
            : '';
        return;
    }
    const text = elements.coderInput.value;
    elements.coderInputMeta.textContent = text ? formatCount(utf8ToBytes(text).length, 'byte') : '';
}

async function loadCoderFile(file) {
    if (!file) return;
    state.coder.fileBytes = new Uint8Array(await file.arrayBuffer());
    state.coder.fileName = file.name;
    renderCoderSource();
    runCoder();
}

function renderHashControls() {
    elements.hashUpperWrap.hidden = state.hashEncoding !== 'base16';
    elements.hashSecretWrap.hidden = !state.hashUseHmac;
}

function runCoder() {
    clearTimeout(coderTimer);
    coderTimer = null;
    if (!coderMainTools.has(state.currentTool) || !state.wasmReady) return;
    const mode = state.coderMode;
    const fromFile = state.coder.inputMode === 'file';
    const bytes = fromFile ? state.coder.fileBytes : null;
    let text = elements.coderInput.value;
    if (mode === 'decode') {
        if (fromFile) text = bytes ? new TextDecoder().decode(bytes) : '';
        text = text.trim();
    }
    renderCoderInputMeta();
    state.coder.decodedBytes = null;
    elements.coderOutput.hidden = true;
    elements.coderResults.hidden = false;
    elements.coderResultActions.hidden = true;
    elements.coderResultMeta.textContent = '';
    // Empty text still has digests (MD5 d41d8cd9…), so Hash shows them; for
    // decoding, whitespace alone is nothing to read rather than an error.
    const empty = fromFile && mode !== 'decode' ? !bytes : mode !== 'hash' && !text;
    if (empty) {
        renderCoderEmpty();
        return;
    }
    try {
        if (mode === 'encode') {
            state.coder.encodedBytes = bytes || utf8ToBytes(text);
            renderEncodeResults(encode_content_preview(state.coder.encodedBytes, kvPreviewLimit));
        } else if (mode === 'decode') {
            renderDecodeResult(text);
        } else {
            renderHashResults(normalizeMapResult(hashDigests(text, bytes)));
        }
    } catch (err) {
        elements.coderResults.innerHTML = `<p class="notice">${escapeHTML(say(err))}</p>`;
    }
}

function hashDigests(text, bytes) {
    if (!state.hashUseHmac) return bytes ? hash_content_bytes(bytes) : hash_content(text);
    const key = elements.hashHmacSecret.value;
    return bytes ? hash_content_hmac_bytes(bytes, utf8ToBytes(key)) : hash_content_hmac(text, key);
}

function renderCoderEmpty() {
    const decode = state.coderMode === 'decode';
    const file = state.coder.inputMode === 'file';
    const what = [
        file ? t('Drop a file on the left') : coderPanes[state.coderMode].empty,
        file
            ? t('Its bytes are read here, never uploaded')
            : t('or switch to File for binary input'),
    ];
    if (decode) what[1] = t('Base16, Base32, Base64, Base85 or Base91 · read automatically');
    elements.coderResults.innerHTML = `<div class="empty"><strong>${what[0]}</strong><span>${what[1]}</span></div>`;
}

function renderCoderGroups(groups) {
    elements.coderResults.innerHTML = groups
        .filter((group) => group.rows.length)
        .map(
            (group) =>
                `<h2 class="group-title">${escapeHTML(group.title)}${group.caution ? `<span class="caution"><svg class="i" aria-hidden="true"><use href="#i-alert" /></svg>${escapeHTML(group.caution)}</span>` : ''}</h2><ul class="kv">${group.rows
                    .map(([label, value]) => renderKvRow(label, value))
                    .join('')}</ul>`
        )
        .join('');
}

// Base16 and Base32 read the same in either case; the rest are case-sensitive.
function foldsCase(key) {
    return elements.encodeLower.checked && /^(hex|base32)_/.test(key);
}

function renderEncodeResults(previews) {
    renderCoderGroups(
        encodingGroups.map((group) => ({
            title: group.label,
            rows: group.variants.map(({ key, label }) => {
                const { text, length } = previews[key];
                const value = foldsCase(key) ? text.toLowerCase() : text;
                return [
                    label,
                    length > text.length ? { text: value, length, encoding: key } : value,
                ];
            }),
        }))
    );
}

// Auto tries the strict alphabets first: hex is also valid Base64, and Base91 takes nearly anything.
const decodeAutoOrder = [
    'hex_upper',
    'base64_standard',
    'base64_url',
    'base64_raw_standard',
    'base64_raw_url',
    'base32_standard',
    'base32_standard_no_padding',
    'base32_hex',
    'base32_hex_no_padding',
    'base85_ascii85',
    'base91',
];
const permissiveAlphabets = new Set(['base85_ascii85', 'base91']);

function decodeAs(key, text) {
    return decode_content_bytes(key, key === 'hex_upper' ? text.toUpperCase() : text);
}

// Text a person would have encoded: valid UTF-8 without control characters other than whitespace.
function readableText(bytes) {
    const text = bytesToUtf8Strict(bytes);
    return text !== null && !/[^\P{Cc}\t\n\r]/u.test(text) ? text : null;
}

function decodeAuto(text) {
    let binary = null;
    for (const key of decodeAutoOrder) {
        let bytes;
        try {
            bytes = decodeAs(key, text);
        } catch {
            continue;
        }
        if (!bytes.length) continue;
        if (readableText(bytes) !== null) return { key, bytes };
        // Base85 and Base91 decode almost any text (`%%%` came out as one
        // byte), so a binary result from them is noise, not a guess.
        if (!permissiveAlphabets.has(key)) binary ??= { key, bytes };
    }
    if (binary) return binary;
    throw new Error(
        t(
            'Not Base16, Base32 or Base64, and not Base85 or Base91 of text: pick the encoding to decode binary'
        )
    );
}

function renderDecodeResult(text) {
    const choice = elements.decodeVariant.value;
    const { key, bytes } =
        choice === 'auto' ? decodeAuto(text) : { key: choice, bytes: decodeAs(choice, text) };
    const info = encodingVariantMap.get(key);
    const decoded = readableText(bytes);
    state.coder.decodedBytes = bytes;
    const encoding = `${info.group} · ${info.label} · ${formatCount(bytes.length, 'byte')}`;
    elements.coderResultMeta.textContent =
        choice === 'auto' ? t('read as {encoding}', { encoding }) : encoding;
    elements.coderResultActions.hidden = false;
    elements.coderResultActions.querySelector('[data-copy-from]').hidden = decoded === null;
    if (decoded === null) {
        elements.coderResults.innerHTML = `<div class="empty"><strong>${t('Binary data, {size}', { size: formatBytes(bytes.length) })}</strong><span>${t('Not text: save it as a file')}</span></div>`;
        return;
    }
    setEditorText(elements.coderOutput, decoded);
    elements.coderOutput.hidden = false;
    elements.coderResults.hidden = true;
}

function downloadDecodedFile() {
    const bytes = state.coder.decodedBytes;
    if (!bytes?.length) return;
    saveFile(new Blob([bytes], { type: 'application/octet-stream' }), 'decoded.bin');
}

function encodeDigest(hexValue) {
    const upper = state.hashEncoding === 'base16' && elements.hashUpper.checked;
    const hex = upper ? hexValue.toUpperCase() : hexValue.toLowerCase();
    if (state.hashEncoding === 'base16') return hex;
    const bytes = hexToUint8(hex);
    if (!bytes) return hex;
    const raw = state.hashEncoding.endsWith('_raw');
    const base64 = toBase64(bytes, raw);
    return state.hashEncoding.startsWith('base64_url')
        ? base64.replace(/\+/g, '-').replace(/\//g, '_')
        : base64;
}

function renderHashResults(map) {
    const fromFile = state.coder.inputMode === 'file';
    const meta = [];
    if (state.hashUseHmac) meta.push(t('HMAC with the key above'));
    if (!fromFile && !elements.coderInput.value) meta.push(t('of empty input'));
    elements.coderResultMeta.textContent = meta.join(' · ');
    renderCoderGroups(
        hashGroups.map((group) => ({
            title: group.label,
            caution: state.hashUseHmac ? '' : group.caution,
            rows: group.keys
                .filter((key) => typeof map?.[key] === 'string')
                .map((key) => [hashLabels[key] || key, encodeDigest(map[key])]),
        }))
    );
}

function hexToUint8(hex) {
    if (!hex || hex.length % 2 !== 0) return null;
    const arr = new Uint8Array(hex.length / 2);
    for (let i = 0; i < arr.length; i++) {
        const byte = Number.parseInt(hex.substr(i * 2, 2), 16);
        if (Number.isNaN(byte)) return null;
        arr[i] = byte;
    }
    return arr;
}

function toBase64(bytes, stripPadding) {
    let binary = '';
    bytes.forEach((b) => {
        binary += String.fromCharCode(b);
    });
    const encoded = btoa(binary);
    return stripPadding ? encoded.replace(/=+$/, '') : encoded;
}

function formatCount(count, noun) {
    return t(count === 1 ? `{count} ${noun}` : `{count} ${noun}s`, { count });
}

function isUUIDTool(toolId) {
    return uuidToolSet.has(toolId);
}

function isUserAgentTool(toolId) {
    return userAgentToolSet.has(toolId);
}

function isPairTool(toolId) {
    return pairTools.has(toolId);
}

function isKdfTool(toolId) {
    return kdfTools.has(toolId);
}

function isNumberTool(toolId) {
    return numberTools.has(toolId);
}

function isUnitTool(toolId) {
    return unitTools.has(toolId);
}

function isUrlTool(toolId) {
    return toolId === 'coder-url';
}

function isTimestampTool(toolId) {
    return timestampTools.has(toolId);
}

function isImageTool(toolId) {
    return imageTools.has(toolId);
}

function isIPv4Tool(toolId) {
    return ipv4Tools.has(toolId);
}

function isRandomTool(toolId) {
    return randomToolSet.has(toolId);
}

function isAsciiTool(toolId) {
    return asciiToolSet.has(toolId);
}

function isQrTool(toolId) {
    return qrToolSet.has(toolId);
}

function isTotpTool(toolId) {
    return totpToolSet.has(toolId);
}

function isCronTool(toolId) {
    return cronToolSet.has(toolId);
}

function isDataTool(toolId) {
    return dataToolSet.has(toolId);
}

function isSshTool(toolId) {
    return sshToolSet.has(toolId);
}

function isFingerprintTool(toolId) {
    return fingerprintTools.has(toolId);
}

function isCertTool(toolId) {
    return certTools.has(toolId);
}

function isCryptoTool(toolId) {
    return cryptoToolSet.has(toolId);
}

function isDiffTool(toolId) {
    return toolId === 'converter-diff';
}

function activatePairTool(toolId) {
    clearTimeout(pairTimer);
    pairCost = 0;
    state.currentPairTool = toolId;
    state.pairLastSource = 'input';
    elements.jwtAlgorithm?.querySelector('[data-foreign]')?.remove();
    const config = pairToolConfigs[toolId];
    if (!config) {
        setStatus(t("This tool isn't wired up in this build."), true);
        return;
    }
    if (elements.pairInputLabel) {
        elements.pairInputLabel.textContent = config.inputLabel || t('Encode');
    }
    if (elements.pairOutputLabel) {
        elements.pairOutputLabel.textContent = config.outputLabel || t('Decode');
    }
    if (elements.pairInputHint) {
        elements.pairInputHint.textContent = config.inputHint || '';
    }
    if (elements.pairOutputHint) {
        elements.pairOutputHint.textContent = config.outputHint || '';
    }
    // Tokens and encoded URLs are one long line: wrap them rather than scroll sideways.
    const wrap = config.type !== 'markdown';
    if (elements.pairInput) {
        elements.pairInput.placeholder = config.inputPlaceholder || '';
        elements.pairInput.value = '';
        elements.pairInput.classList.toggle('wrap', wrap);
    }
    if (elements.pairOutput) {
        elements.pairOutput.placeholder = config.outputPlaceholder || '';
        elements.pairOutput.value = '';
        elements.pairOutput.classList.toggle('wrap', wrap);
    }
    const showJWT = config.type === 'jwt';
    if (elements.jwtControls) elements.jwtControls.hidden = !showJWT;
    if (!showJWT) {
        if (elements.jwtSecret) {
            elements.jwtSecret.value = '';
        }
        updatePairMeta(null);
    } else if (elements.jwtAlgorithm && !elements.jwtAlgorithm.value) {
        elements.jwtAlgorithm.value = 'HS256';
    }
    const showQueryEditor = config.type === 'url';
    if (elements.urlQuerySection) elements.urlQuerySection.hidden = !showQueryEditor;
    if (showQueryEditor) {
        syncUrlParamsFromInput(elements.pairInput?.value || '', true);
    } else {
        resetUrlQueryState();
    }
    updatePairMeta(null);
    renderJwtSecretNote();
    setStatus('Ready', false);
}

const jwtSignable = new Set(['HS256', 'HS384', 'HS512']);

// The menu says what a decoded token uses even when this page can't sign it:
// RS256 used to blank the select, and editing the payload then re-signed the
// token as HS256 without a word.
function showJwtAlgorithm(algorithm) {
    const select = elements.jwtAlgorithm;
    if (!select) return;
    select.querySelector('[data-foreign]')?.remove();
    if (!jwtSignable.has(algorithm)) {
        const option = new Option(t("{algorithm} (can't sign here)", { algorithm }), algorithm);
        option.dataset.foreign = '';
        select.add(option);
    }
    select.value = algorithm;
    renderJwtSecretNote();
}

// RFC 7518 §3.2: a key at least as long as the hash. Anyone holding a token can try
// secrets against it on their own machine, so a short one does not stay secret.
const jwtSecretBytes = { HS256: 32, HS384: 48, HS512: 64 };

function renderJwtSecretNote() {
    const algorithm = elements.jwtAlgorithm.value;
    const need = jwtSecretBytes[algorithm];
    const size = utf8ToBytes(elements.jwtSecret.value).length;
    elements.jwtSecretNote.hidden = !size || !(size < need);
    elements.jwtSecretNote.lastElementChild.textContent = t(
        '{algorithm} asks for a secret of at least {need} bytes; this one has {size}. A short one can be guessed from any token it signed.',
        { algorithm, need, size }
    );
}

// Safari takes seconds to wrap megabytes without a space in them.
const hugeWord = 2_000_000;

function wrapUnlessHuge(field) {
    const text = field.value;
    const gap = /\s/g;
    let huge = false;
    for (let from = 0; !huge && from + hugeWord < text.length; from += hugeWord) {
        gap.lastIndex = from;
        const next = gap.exec(text);
        huge = !next || next.index - from >= hugeWord;
    }
    // An age or CMS file already has its line breaks.
    field.classList.toggle('one-line', huge || cryptoFormatOf(text) !== undefined);
}

function setEditorText(field, text) {
    field.value = text;
    wrapUnlessHuge(field);
}

function handlePairInput(source) {
    if (!isPairTool(state.currentTool) || state.pairSyncing) return;
    clearTimeout(pairTimer);
    if (pairCost > pairSlow) {
        pairTimer = setTimeout(() => measurePair(source), 150);
    } else measurePair(source);
}

// A short text converts as it is typed. One that takes longer than a few frames waits for
// a pause in the typing.
const pairSlow = 30;

function measurePair(source) {
    const started = performance.now();
    runPairConversion(source);
    pairCost = performance.now() - started;
}

function runPairConversion(source) {
    if (!isPairTool(state.currentTool)) return;
    const config = pairToolConfigs[state.currentTool];
    if (!config) {
        setStatus(t("This tool isn't wired up in this build."), true);
        return;
    }
    if (!state.wasmReady) {
        setStatus(t('Waiting for WebAssembly...'), true);
        return;
    }
    state.pairLastSource = source;
    const inputValue = elements.pairInput?.value || '';
    const outputValue = elements.pairOutput?.value || '';
    if (config.type === 'url') {
        if (source === 'input') {
            syncUrlParamsFromInput(inputValue, true);
            renderUrlEncodeOutput(inputValue);
            return;
        }
        if (!outputValue) {
            setPairField(elements.pairInput, '');
            resetUrlQueryState();
            setStatus('Cleared');
            return;
        }
        try {
            const decoded = url_decode(outputValue);
            setPairField(elements.pairInput, decoded);
            syncUrlParamsFromInput(decoded, true);
            setStatus('Done', false);
        } catch (err) {
            // The last good decode would read as the answer to this input.
            setPairField(elements.pairInput, '');
            resetUrlQueryState();
            setStatus(say(err), true);
        }
        return;
    }
    if (config.type === 'jwt') {
        const secret = elements.jwtSecret?.value || '';
        // On failure the other side is cleared: a token signed with an old
        // secret or payload reads as the answer to the current input.
        if (source === 'input') {
            if (!inputValue.trim()) {
                setPairField(elements.pairOutput, '');
                updatePairMeta(null);
                setStatus('Cleared');
                return;
            }
            if (!secret.trim()) {
                setPairField(elements.pairOutput, '');
                updatePairMeta(null);
                setStatus(t('Secret is required'), true);
                return;
            }
            const algorithm = elements.jwtAlgorithm?.value || 'HS256';
            if (!jwtSignable.has(algorithm)) {
                setPairField(elements.pairOutput, '');
                updatePairMeta(null);
                setStatus(
                    t(
                        "This page can't sign {algorithm}: pick HS256, HS384 or HS512 to sign the payload",
                        { algorithm }
                    ),
                    true
                );
                return;
            }
            try {
                const token = jwt_encode(inputValue, secret, algorithm);
                setPairField(elements.pairOutput, token);
                updatePairMeta(null);
                showJwtAlgorithm(algorithm);
                setStatus('Done', false);
            } catch (err) {
                setPairField(elements.pairOutput, '');
                setStatus(say(err), true);
            }
            return;
        }
        if (!outputValue.trim()) {
            setPairField(elements.pairInput, '');
            updatePairMeta(null);
            setStatus('Cleared');
            return;
        }
        try {
            const info = jwt_decode(outputValue, secret) || {};
            setPairField(elements.pairInput, info.payload || '');
            showJwtAlgorithm(info.algorithm || 'none');
            updatePairMeta(info);
            if (info.verified === false) {
                setStatus(t('The signature does not match this secret'), true);
            } else {
                setStatus('Done', false);
            }
        } catch (err) {
            setPairField(elements.pairInput, '');
            updatePairMeta(null);
            setStatus(say(err), true);
        }
        return;
    }
    if (config.type === 'markdown') {
        if (source === 'input') {
            if (!inputValue.trim()) {
                setPairField(elements.pairOutput, '');
                setStatus('Cleared');
                return;
            }
            try {
                const html = markdown_to_html_text(inputValue);
                setPairField(elements.pairOutput, html || '');
                setStatus('Done', false);
            } catch (err) {
                setStatus(say(err), true);
            }
            return;
        }
        if (!outputValue.trim()) {
            setPairField(elements.pairInput, '');
            setStatus('Cleared');
            return;
        }
        try {
            const markdown = html_to_markdown_text(outputValue);
            setPairField(elements.pairInput, markdown || '');
            setStatus('Done', false);
        } catch (err) {
            setStatus(say(err), true);
        }
        return;
    }
    setStatus(t("This tool isn't wired up in this build."), true);
}

// Query editor helpers keep the URL Encode textarea, table, and encoded output aligned.
function syncUrlParamsFromInput(rawInput, renderTable = false) {
    if (!isUrlTool(state.currentTool)) return;
    const parts = splitUrlParts(rawInput || '');
    state.urlBase = parts.base;
    state.urlHash = parts.hash;
    state.urlHadQuestionMark = parts.hadQuestionMark;
    state.urlQueryParams = parseQueryParams(parts.queryString);
    if (renderTable) {
        renderUrlQueryTable();
    }
}

function resetUrlQueryState() {
    state.urlQueryParams = [];
    state.urlBase = '';
    state.urlHash = '';
    state.urlHadQuestionMark = false;
    if (isUrlTool(state.currentTool)) {
        renderUrlQueryTable();
    }
}

function splitUrlParts(raw) {
    const text = raw || '';
    const hashIndex = text.indexOf('#');
    const beforeHash = hashIndex >= 0 ? text.slice(0, hashIndex) : text;
    const hash = hashIndex >= 0 ? text.slice(hashIndex + 1) : '';
    const qmIndex = beforeHash.indexOf('?');
    const base = qmIndex >= 0 ? beforeHash.slice(0, qmIndex) : beforeHash;
    const queryString = qmIndex >= 0 ? beforeHash.slice(qmIndex + 1) : '';
    return {
        base,
        queryString,
        hash,
        hadQuestionMark: qmIndex >= 0,
    };
}

function parseQueryParams(queryString) {
    if (!queryString) return [];
    return queryString
        .split('&')
        .filter((entry) => entry.length > 0)
        .map((entry) => {
            const [rawKey, ...rest] = entry.split('=');
            const rawValue = rest.length ? rest.join('=') : '';
            return {
                key: decodeQueryPiece(rawKey),
                value: decodeQueryPiece(rawValue),
            };
        });
}

function decodeQueryPiece(text) {
    if (!text) return '';
    const normalized = text.replace(/\+/g, ' ');
    try {
        return decodeURIComponent(normalized);
    } catch (_err) {
        return normalized;
    }
}

function serializeQueryParams(params) {
    if (!params?.length) return '';
    const filtered = params.filter((entry) => (entry?.key || entry?.value || '').length > 0);
    if (!filtered.length) return '';
    // Escapes only what would change how the query splits (`b` = `x&y=z` used to
    // become a third parameter); the rest stays readable, as typed.
    const escape = (text, reserved) => (text || '').replace(reserved, encodeURIComponent);
    return filtered
        .map(({ key, value }) => `${escape(key, /[%&=#+]/g)}=${escape(value, /[%&#+]/g)}`)
        .join('&');
}

function buildUrlFromState() {
    const query = serializeQueryParams(state.urlQueryParams);
    const hasParams = Boolean(query);
    const hasHash = Boolean(state.urlHash);
    let url = state.urlBase || '';
    if (hasParams || state.urlHadQuestionMark) {
        url += '?' + query;
    }
    if (hasHash) {
        url += '#' + state.urlHash;
    }
    return url;
}

function renderUrlEncodeOutput(rawInput) {
    state.pairLastSource = 'input';
    if (!state.wasmReady) {
        setStatus(t('Waiting for WebAssembly...'), true);
        return;
    }
    if (!rawInput) {
        setPairField(elements.pairOutput, '');
        setStatus('Cleared');
        return;
    }
    try {
        const encoded = url_encode(rawInput);
        setPairField(elements.pairOutput, encoded);
        setStatus('Done', false);
    } catch (err) {
        setStatus(say(err), true);
    }
}

function applyUrlQueryStateChange({ renderTable = false } = {}) {
    const rebuilt = buildUrlFromState();
    setPairField(elements.pairInput, rebuilt);
    renderUrlEncodeOutput(rebuilt);
    if (renderTable) {
        renderUrlQueryTable();
    }
}

function renderUrlQueryTable() {
    if (!elements.urlQueryTable) return;
    const params = state.urlQueryParams || [];
    if (elements.urlQueryEmpty) elements.urlQueryEmpty.hidden = params.length > 0;
    const icon = (name) => `<svg class="i"><use href="#i-${name}" /></svg>`;
    elements.urlQueryTable.innerHTML = params
        .map(
            (param, index) => `<div class="param" data-index="${index}">
    <input class="input mono" data-field="key" placeholder="${t('key')}" aria-label="${t('Name')}" value="${escapeAttr(param?.key || '')}" />
    <span class="meta">=</span>
    <input class="input mono" data-field="value" placeholder="${t('value')}" aria-label="${t('Value')}" value="${escapeAttr(param?.value || '')}" />
    <button class="icon-btn" type="button" data-action="up" title="${t('Move up')}"${index === 0 ? ' disabled' : ''}>${icon('up')}</button>
    <button class="icon-btn" type="button" data-action="down" title="${t('Move down')}"${index === params.length - 1 ? ' disabled' : ''}>${icon('down')}</button>
    <button class="icon-btn" type="button" data-action="delete" title="${t('Remove')}">${icon('clear')}</button>
</div>`
        )
        .join('');
}

function addUrlQueryRow() {
    if (!isUrlTool(state.currentTool)) return;
    const next = [...(state.urlQueryParams || []), { key: '', value: '' }];
    state.urlQueryParams = next;
    applyUrlQueryStateChange({ renderTable: true });
}

function handleUrlQueryTableInput(event) {
    if (!isUrlTool(state.currentTool)) return;
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) return;
    const row = target.closest('.param');
    const field = target.dataset.field;
    if (!row || !field) return;
    const index = Number(row.dataset.index);
    if (Number.isNaN(index) || !state.urlQueryParams[index]) return;
    const next = [...state.urlQueryParams];
    const updated = { ...next[index], [field]: target.value };
    next[index] = updated;
    state.urlQueryParams = next;
    applyUrlQueryStateChange();
}

function handleUrlQueryTableClick(event) {
    if (!isUrlTool(state.currentTool)) return;
    const button = event.target.closest('button[data-action]');
    if (!button) return;
    const row = button.closest('.param');
    if (!row) return;
    const index = Number(row.dataset.index);
    if (Number.isNaN(index)) return;
    const action = button.dataset.action;
    if (action === 'delete') {
        removeUrlQueryRow(index);
        return;
    }
    if (action === 'up') {
        moveUrlQueryRow(index, -1);
        return;
    }
    if (action === 'down') {
        moveUrlQueryRow(index, 1);
    }
}

function moveUrlQueryRow(index, delta) {
    const params = [...(state.urlQueryParams || [])];
    const targetIndex = index + delta;
    if (targetIndex < 0 || targetIndex >= params.length) return;
    const [item] = params.splice(index, 1);
    params.splice(targetIndex, 0, item);
    state.urlQueryParams = params;
    applyUrlQueryStateChange({ renderTable: true });
}

function removeUrlQueryRow(index) {
    const params = [...(state.urlQueryParams || [])];
    if (index < 0 || index >= params.length) return;
    params.splice(index, 1);
    state.urlQueryParams = params;
    applyUrlQueryStateChange({ renderTable: true });
}

function setPairField(target, value) {
    if (!target) return;
    state.pairSyncing = true;
    setEditorText(target, value || '');
    state.pairSyncing = false;
}

function updatePairMeta(info) {
    if (!elements.pairOutputMeta) return;
    if (!info || state.currentTool !== 'coder-jwt') {
        elements.pairOutputMeta.hidden = true;
        elements.pairOutputMeta.textContent = '';
        return;
    }
    const sections = [];
    if (info.header) {
        sections.push(`${t('Header:')}\n${info.header}`);
    }
    if (info.signature) {
        const hmac = /^HS(256|384|512)$/.test(info.algorithm || '');
        let check = t("not checked: {algorithm} needs the issuer's public key", {
            algorithm: info.algorithm || t('this algorithm'),
        });
        if (info.verified === true) check = t('valid for this secret');
        else if (info.verified === false) check = t('does NOT match this secret');
        else if (hmac) check = t('not checked: enter the secret to verify it');
        sections.push(`${t('Signature ({check}):', { check })}\n${info.signature}`);
    }
    elements.pairOutputMeta.textContent = sections.join('\n\n');
    elements.pairOutputMeta.hidden = sections.length === 0;
}

function activateNumberTool() {
    state.numberSyncing = true;
    [
        elements.numberBinary,
        elements.numberOctal,
        elements.numberDecimal,
        elements.numberHex,
    ].forEach((field) => {
        if (field) field.value = '';
    });
    state.numberSyncing = false;
    setStatus('Ready', false);
}

function handleNumberInput(base) {
    if (!isNumberTool(state.currentTool) || state.numberSyncing) return;
    runNumberConversion(base);
}

function runNumberConversion(base) {
    const fieldName = `number${capitalize(base)}`;
    const field = elements[fieldName];
    if (!field) return;
    if (!state.wasmReady) {
        setStatus(t('Waiting for WebAssembly...'), true);
        return;
    }
    const value = field.value;
    if (!value.trim()) {
        state.numberSyncing = true;
        [
            elements.numberBinary,
            elements.numberOctal,
            elements.numberDecimal,
            elements.numberHex,
        ].forEach((input) => {
            if (input) input.value = '';
        });
        state.numberSyncing = false;
        setStatus('Cleared');
        return;
    }
    try {
        const result = convert_number_base(base, value) || {};
        state.numberSyncing = true;
        if (typeof result.binary === 'string' && elements.numberBinary) {
            elements.numberBinary.value = result.binary;
        }
        if (typeof result.octal === 'string' && elements.numberOctal) {
            elements.numberOctal.value = result.octal;
        }
        if (typeof result.decimal === 'string' && elements.numberDecimal) {
            elements.numberDecimal.value = result.decimal;
        }
        if (typeof result.hex === 'string' && elements.numberHex) {
            elements.numberHex.value = result.hex;
        }
        state.numberSyncing = false;
        setStatus('Done', false);
    } catch (err) {
        // The other fields still showing the previous number would read as its conversion.
        state.numberSyncing = true;
        [elements.numberBinary, elements.numberOctal, elements.numberDecimal, elements.numberHex]
            .filter((input) => input && input !== field)
            .forEach((input) => {
                input.value = '';
            });
        state.numberSyncing = false;
        setStatus(say(err), true);
    }
}

function activateUnitTool() {
    clearUnitFields();
    setStatus('Ready', false);
}

function handleUnitInput(unitKey) {
    if (!isUnitTool(state.currentTool) || state.unitSyncing) return;
    runUnitConversion(unitKey);
}

function runUnitConversion(unitKey) {
    const fieldId = `unit${capitalize(unitKey)}`;
    const field = elements[fieldId];
    if (!field) return;
    if (!state.wasmReady) {
        setStatus(t('Waiting for WebAssembly...'), true);
        return;
    }
    const value = field.value;
    if (!value.trim()) {
        clearUnitFields();
        setStatus('Cleared');
        return;
    }
    try {
        const result = convert_units(unitKey, value);
        const normalized = normalizeMapResult(result);
        state.unitSyncing = true;
        unitKeys.forEach((key) => {
            const target = elements[`unit${capitalize(key)}`];
            if (target && typeof normalized[key] === 'string') {
                target.value = normalized[key];
            }
        });
        state.unitSyncing = false;
        setStatus('Done', false);
    } catch (err) {
        state.unitSyncing = false;
        clearUnitFields(field);
        setStatus(say(err), true);
    }
}

function clearUnitFields(keep = null) {
    state.unitSyncing = true;
    unitKeys.forEach((key) => {
        const target = elements[`unit${capitalize(key)}`];
        if (target && target !== keep) target.value = '';
    });
    state.unitSyncing = false;
}

function activateIPv4Tool() {
    if (elements.ipv4Input) elements.ipv4Input.value = '';
    renderIPv4Empty();
    setStatus('');
    elements.ipv4Input?.focus();
}

function renderIPv4Empty(message) {
    if (!elements.ipv4Results) return;
    elements.ipv4Results.innerHTML = message
        ? `<p class="notice">${escapeHTML(message)}</p>`
        : `<div class="empty"><strong>${t('Type an address, a block or a range')}</strong><span>192.168.0.1 · 10.0.0.0/8 · 10.0.0.1-10.0.0.9 · 2001:db8::/32</span></div>`;
}

function runIPv4Conversion() {
    if (!isIPv4Tool(state.currentTool)) return;
    if (!state.wasmReady) {
        setStatus(t('Waiting for WebAssembly...'), true);
        return;
    }
    const value = elements.ipv4Input?.value.trim() || '';
    if (!value) {
        renderIPv4Empty();
        return;
    }
    try {
        renderIPv4Results(ipv4_info(value) || {});
    } catch (err) {
        renderIPv4Empty(say(err));
    }
}

// What the input is, beside what it spans; every value copies on its own.
function renderIPv4Results(data) {
    if (!elements.ipv4Results) return;
    const rows = (pairs) =>
        pairs
            .filter(([, value]) => value)
            .map(([label, value]) => renderKvRow(label, value))
            .join('');
    const address = rows([
        [t('Version'), data.version],
        [t('Type'), data.type && say(data.type)],
        [t('ip|Standard'), data.standard && say(data.standard)],
        [t('Integer'), data.integer],
        [t('Expanded'), data.expanded],
        [t('Compressed'), data.compressed],
        [t('IPv6 mapped'), data.ipv6Mapped],
        [t('3-part'), data.threePart],
        [t('2-part'), data.twoPart],
        [t('Binary'), data.binary],
    ]);
    const range =
        data.rangeStart || data.rangeEnd
            ? `${data.rangeStart || '?'} – ${data.rangeEnd || '?'}`
            : '';
    const network = rows([
        ['CIDR', data.cidr],
        [t('Mask'), data.mask],
        [t('Mask (binary)'), data.maskBinary],
        [t('ip|Network'), data.network],
        [t('Broadcast'), data.broadcast],
        [t('ip|Range'), range],
        [t('Addresses'), data.total],
        [t('Host bits'), data.hostBits],
    ]);
    if (!address && !network) {
        renderIPv4Empty(t('Not an address, block or range this tool can read'));
        return;
    }
    const group = (title, body) =>
        body ? `<div><h2 class="group-title">${title}</h2><ul class="kv">${body}</ul></div>` : '';
    elements.ipv4Results.innerHTML = `<div class="groups">${group(t('Address'), address)}${group(t('Network'), network)}</div>`;
}

// A whole file's encoding runs to megabytes: the row shows its start, Copy takes all of it.
const kvPreviewLimit = 600;

function renderKvRow(label, value, note = '') {
    // An encoding of a long input comes as its start and its length, and is written out when copied.
    const { encoding, length } = value;
    const text = String(value.text ?? value);
    const rest = (length ?? text.length) - kvPreviewLimit;
    const shown =
        rest > 0
            ? `${escapeHTML(text.slice(0, kvPreviewLimit))}<span class="more">${t('… {count} more characters', { count: rest.toLocaleString(lang) })}</span>`
            : escapeHTML(text);
    const sub = note ? `<small>${escapeHTML(note)}</small>` : '';
    const copy = encoding
        ? `data-copy-encoding="${encoding}"`
        : `data-copy-text="${escapeAttr(text)}"`;
    return `<li><span class="k">${escapeHTML(label)}${sub}</span><span class="v">${shown}</span><button class="icon-btn" type="button" title="${escapeAttr(t('Copy {name}', { name: label }))}" ${copy}><svg class="i"><use href="#i-copy" /></svg></button></li>`;
}

function renderWatermarkControls() {
    if (!isImageTool(state.currentTool)) return;
    const mark = state.image.watermark;
    if (elements.watermarkToggle) elements.watermarkToggle.checked = Boolean(mark.enabled);
    if (elements.imageWatermarkControls) elements.imageWatermarkControls.hidden = !mark.enabled;
    if (!mark.enabled) return;
    if (elements.watermarkText) elements.watermarkText.value = mark.text || '';
    const syncRange = (input, output, value) => {
        if (input) input.value = String(value);
        if (output) output.textContent = String(value);
    };
    syncRange(elements.watermarkOpacity, elements.watermarkOpacityValue, mark.opacity);
    syncRange(elements.watermarkRotation, elements.watermarkRotationValue, mark.rotation);
    syncRange(elements.watermarkSpacing, elements.watermarkSpacingValue, mark.spacing);
    syncRange(elements.watermarkFontSize, elements.watermarkFontSizeValue, mark.fontSize);
    if (elements.watermarkColor) elements.watermarkColor.value = mark.color || '#ffffff';
    if (elements.watermarkDirection) elements.watermarkDirection.value = mark.direction || 'both';
}

function handleWatermarkToggle(event) {
    state.image.watermark.enabled = Boolean(event?.target?.checked);
    renderWatermarkControls();
}

function handleWatermarkChange() {
    const mark = state.image.watermark;
    if (!mark.enabled) return;
    mark.text = elements.watermarkText?.value ?? mark.text;
    mark.color = elements.watermarkColor?.value || mark.color;
    mark.direction = elements.watermarkDirection?.value || mark.direction;
}

function handleWatermarkRangeChange(event) {
    const target = event.target;
    const mark = state.image.watermark;
    if (!target || !mark.enabled) return;
    const raw = Number(target.value);
    const value = Number.isFinite(raw) ? raw : 0;
    const clamp = (min, max) => Math.min(max, Math.max(min, value));
    const ranges = {
        watermarkOpacity: ['opacity', 1, 100],
        watermarkRotation: ['rotation', -90, 90],
        watermarkSpacing: ['spacing', 10, 200],
        watermarkFontSize: ['fontSize', 8, 96],
    };
    const range = ranges[target.id];
    if (!range) return;
    const [key, min, max] = range;
    mark[key] = clamp(min, max);
    const output = elements[`${target.id}Value`];
    if (output) output.textContent = String(mark[key]);
}

function buildWatermarkPayload() {
    const mark = state.image.watermark;
    if (!mark.enabled) return null;
    const text = (elements.watermarkText?.value || '').trim();
    if (!text) throw new Error(t('Type the watermark text first'));
    return {
        mask: drawWatermarkMask(text, mark.fontSize || 32),
        opacity: (mark.opacity || 0) / 100,
        rotationDeg: mark.rotation || 0,
        spacing: mark.spacing || 32,
        color: elements.watermarkColor?.value || mark.color || '#ffffff',
        direction: elements.watermarkDirection?.value || mark.direction || 'both',
    };
}

// The page draws the text with the browser's own fonts, so any script it can
// show (CJK included) comes out at its real pixel size; wasm only tiles and
// blends the alpha mask.
function drawWatermarkMask(text, fontSize) {
    const font = `${fontSize}px system-ui, sans-serif`;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    ctx.font = font;
    const metrics = ctx.measureText(text);
    const left = Math.ceil(metrics.actualBoundingBoxLeft || 0);
    const ascent = Math.ceil(metrics.actualBoundingBoxAscent || fontSize);
    const width = Math.max(1, left + Math.ceil(metrics.actualBoundingBoxRight || metrics.width));
    const height = Math.max(1, ascent + Math.ceil(metrics.actualBoundingBoxDescent || 0));
    canvas.width = width;
    canvas.height = height;
    ctx.font = font;
    ctx.fillText(text, left, ascent);
    const { data } = ctx.getImageData(0, 0, width, height);
    const alpha = new Uint8Array(width * height);
    for (let i = 0; i < alpha.length; i += 1) alpha[i] = data[i * 4 + 3];
    return { width, height, alpha };
}

// The wasm build has no AVIF decoder (that needs native dav1d), while every
// browser this page supports decodes AVIF; it hands wasm PNG bytes instead.
async function decodeImageInBrowser(bytes, name) {
    let bitmap;
    try {
        bitmap = await createImageBitmap(new Blob([bytes], { type: 'image/avif' }), {
            premultiplyAlpha: 'none',
            colorSpaceConversion: 'none',
        });
    } catch {
        throw new Error(t("Couldn't decode {name}: this browser can't read it as AVIF", { name }));
    }
    const canvas = document.createElement('canvas');
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    canvas.getContext('2d').drawImage(bitmap, 0, 0);
    bitmap.close();
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    return new Uint8Array(await blob.arrayBuffer());
}

function hexToRgb(hex) {
    const value = Number.parseInt(String(hex).replace('#', ''), 16);
    return [(value >> 16) & 255, (value >> 8) & 255, value & 255];
}

// Gives the browser a frame to paint the busy state before wasm blocks the
// thread (a 1080p AVIF encode takes seconds).
function nextPaint() {
    return new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));
}

// Image converter: reads uploads, calls wasm for transcoding, and keeps preview/download in sync.
function activateImageTool() {
    renderImageFormatSelect();
    renderWatermarkControls();
    renderImageFiles();
}

async function handleImageFiles(files) {
    if (!files.length) return;
    try {
        const loaded = await Promise.all(
            files.map(async (file) => {
                const bytes = new Uint8Array(await file.arrayBuffer());
                return {
                    name: file.name,
                    size: file.size,
                    bytes,
                    detectedFormat: detectImageFormat(bytes, file.name),
                };
            })
        );
        resetImageState();
        state.image.files = loaded;
        const first = loaded[0];
        state.image.fileBytes = first.bytes;
        state.image.fileName = first.name;
        state.image.fileSize = first.size;
        state.image.detectedFormat = first.detectedFormat;
        renderImageError('');
        renderImageOptions(state.image.targetFormat || elements.imageTargetFormat?.value || 'webp');
    } catch (err) {
        console.error(err);
        renderImageError(t("Couldn't read the files: {reason}", { reason: say(err) }));
    }
    renderImageFiles();
}

function renderImageFormatSelect() {
    if (!elements.imageTargetFormat) return;
    if (!elements.imageTargetFormat.options.length) {
        elements.imageTargetFormat.innerHTML = imageFormats
            .map(
                (fmt) =>
                    `<option value="${fmt}">${imageFormatLabels[fmt] || fmt.toUpperCase()}</option>`
            )
            .join('');
    }
    const next = state.image.targetFormat || elements.imageTargetFormat.value || 'webp';
    elements.imageTargetFormat.value = next;
    renderImageOptions(next);
}

function renderImageFiles() {
    renderImageInputMeta();
    renderImageOriginalPreview();
    renderImageOutput();
    renderImageBatchList();
}

function renderImageInputMeta() {
    const files = state.image.files || [];
    const converted = (state.image.batchResults || []).filter((item) => item?.result).length;
    elements.imageDrop?.classList.toggle('compact', files.length > 0);
    elements.imageSvgWidthField.hidden = !files.some((file) => file.detectedFormat === 'svg');
    if (elements.imageConvert) {
        elements.imageConvert.disabled = !files.length;
        const label =
            files.length > 1 ? t('Convert {count} images', { count: files.length }) : t('Convert');
        elements.imageConvert.firstChild.textContent = `${label} `;
    }
    if (elements.imageDownload) {
        // One image is saved from its row; Save all is for a batch.
        elements.imageDownload.hidden = files.length < 2;
        elements.imageDownload.disabled = !converted;
    }
    if (!elements.imageInputMeta) return;
    if (!files.length) {
        elements.imageInputMeta.textContent = t(
            'JPG, PNG, WebP, AVIF or SVG · nothing leaves this page'
        );
        return;
    }
    const total = files.reduce((sum, file) => sum + (file.size || 0), 0);
    const size = formatByteSize(total);
    elements.imageInputMeta.textContent =
        files.length === 1
            ? t('{name} · {size} — drop another to replace it', { name: files[0].name, size })
            : t('{count} images · {size} — drop more to replace them', {
                  count: files.length,
                  size,
              });
}

// The first image stands for the batch: its original beside its result.
function renderImageOriginalPreview() {
    if (state.image.previewUrl) {
        URL.revokeObjectURL(state.image.previewUrl);
        state.image.previewUrl = '';
    }
    const hasFile = Boolean(state.image.fileBytes?.length);
    if (elements.imagePreviews) elements.imagePreviews.hidden = !hasFile;
    if (!hasFile || !elements.imageOriginalPreview) return;
    const { fileBytes, detectedFormat } = state.image;
    let source = fileBytes;
    try {
        if (detectedFormat === 'svg') source = sizeSvg(new TextDecoder().decode(fileBytes)).source;
    } catch {
        // Convert says what is wrong with it.
    }
    const blob = new Blob([source], {
        type: imageMimeFromFormat(detectedFormat) || 'application/octet-stream',
    });
    const url = URL.createObjectURL(blob);
    state.image.previewUrl = url;
    elements.imageOriginalPreview.innerHTML = `<img src="${escapeAttr(url)}" alt="${t('image|Original')}" />`;
    const img = elements.imageOriginalPreview.querySelector('img');
    const format = (state.image.detectedFormat || '').toUpperCase() || t('Unknown format');
    const describe = () => {
        if (!elements.imageOriginalMeta) return;
        const size = img.naturalWidth ? `${img.naturalWidth} × ${img.naturalHeight} · ` : '';
        elements.imageOriginalMeta.textContent = `${size}${format} · ${formatByteSize(state.image.fileSize)}`;
    };
    describe();
    img.addEventListener('load', describe, { once: true });
}

function renderImageOutput() {
    if (!elements.imageOutputPreview) return;
    const target = state.image.result;
    if (!target) {
        elements.imageOutputPreview.innerHTML = `<span class="meta">${t('Convert to see the result')}</span>`;
        if (elements.imageOutputMeta) elements.imageOutputMeta.textContent = '';
        return;
    }
    elements.imageOutputPreview.innerHTML = `<img src="${escapeAttr(target.url)}" alt="${t('Converted')}" />`;
    if (elements.imageOutputMeta) {
        const { width, height, format, blob } = target;
        elements.imageOutputMeta.textContent = `${width} × ${height} · ${format.toUpperCase()} · ${formatByteSize(blob.size)}`;
    }
}

function renderImageError(message) {
    if (!elements.imageError) return;
    elements.imageError.textContent = message || '';
    elements.imageError.hidden = !message;
}

// One row per file: each fails or succeeds alone and is saved from its own row.
function renderImageBatchList() {
    const files = state.image.files || [];
    if (elements.imageBatchTable) elements.imageBatchTable.hidden = !files.length;
    if (!elements.imageBatchList) return;
    const results = state.image.batchResults || [];
    elements.imageBatchList.innerHTML = files
        .map((file, idx) => {
            const item = results[idx];
            let outcome = `<td class="meta">${t('Ready')}</td>`;
            if (item?.error) outcome = `<td class="error">${escapeHTML(item.error)}</td>`;
            else if (item?.result) {
                const { downloadName, width, height, blob } = item.result;
                outcome = `<td class="ok">${escapeHTML(downloadName)} · ${width} × ${height} · ${formatByteSize(blob.size)}</td>`;
            }
            const save = item?.result
                ? `<button class="icon-btn" type="button" title="${t('Save')}" data-image-download="${idx}"><svg class="i"><use href="#i-save" /></svg></button>`
                : '';
            return `<tr><td>${escapeHTML(file.name)}</td><td>${formatByteSize(file.size)}</td>${outcome}<td>${save}</td></tr>`;
        })
        .join('');
}

function resetImageState() {
    if (state.image.previewUrl) {
        URL.revokeObjectURL(state.image.previewUrl);
    }
    state.image.previewUrl = '';
    state.image.files = [];
    state.image.fileBytes = null;
    state.image.fileName = '';
    state.image.fileSize = 0;
    state.image.detectedFormat = '';
    clearImageResults();
}

function imageOptionFormat(format) {
    const normalized = (format || elements.imageTargetFormat?.value || 'webp')
        .toString()
        .trim()
        .toLowerCase();
    const detectedSource =
        normalizeImageExt(state.image.detectedFormat) ||
        normalizeImageExt(state.image.files?.[0]?.detectedFormat || '');
    // An SVG is converted from the picture drawn of it.
    const own = detectedSource === 'svg' ? 'png' : detectedSource;
    return normalized === 'original' ? own || 'png' : normalized;
}

function renderImageOptions(format) {
    if (!elements.imageOptions) return;
    const effectiveFormat = imageOptionFormat(format);
    const specs = imageFormatOptions[effectiveFormat] || [];
    const opts = { ...(state.image.optionsByFormat[effectiveFormat] || {}) };
    specs.forEach((spec) => {
        if (opts[spec.key] === undefined && spec.defaultValue !== undefined) {
            opts[spec.key] = spec.defaultValue;
        }
    });
    state.image.optionsByFormat[effectiveFormat] = opts;
    elements.imageOptions.hidden = !specs.length;
    elements.imageOptions.innerHTML = specs
        .map((spec) => {
            const value = opts[spec.key] ?? spec.defaultValue ?? '';
            const label = escapeHTML(spec.label || spec.key);
            const title = spec.hint ? ` title="${escapeAttr(spec.hint)}"` : '';
            if (spec.type === 'checkbox') {
                return `<label class="check"${title}><input type="checkbox" data-image-opt="${spec.key}"${value ? ' checked' : ''} />${label}</label>`;
            }
            if (spec.type === 'color') {
                return `<label class="field"${title}><span class="label">${label}</span><input type="color" data-image-opt="${spec.key}" value="${escapeAttr(value)}" /></label>`;
            }
            return `<label class="range"${title}><span class="label">${label}</span><input type="range" data-image-opt="${spec.key}" min="${spec.min ?? ''}" max="${spec.max ?? ''}" value="${escapeAttr(value)}" /><output>${escapeHTML(String(value))}</output></label>`;
        })
        .join('');
    elements.imageOptions.querySelectorAll('[data-image-opt]').forEach((input) => {
        input.addEventListener('input', handleImageOptionChange);
    });
}

function handleImageOptionChange(event) {
    const key = event.target?.dataset?.imageOpt;
    if (!key) return;
    const effectiveFormat = imageOptionFormat(state.image.targetFormat);
    const current = { ...(state.image.optionsByFormat[effectiveFormat] || {}) };
    if (event.target.type === 'checkbox') {
        current[key] = Boolean(event.target.checked);
    } else {
        const num = Number(event.target.value);
        current[key] = Number.isFinite(num) ? num : event.target.value;
        const output = event.target.parentElement?.querySelector('output');
        if (output) output.textContent = event.target.value;
    }
    state.image.optionsByFormat[effectiveFormat] = current;
}

async function handleImageConvert() {
    if (!isImageTool(state.currentTool)) return;
    if (!state.wasmReady) {
        setStatus(t('Waiting for WebAssembly...'), true);
        return;
    }
    const files = state.image.files || [];
    if (!files.length || state.image.converting) return;
    const target = elements.imageTargetFormat.value;
    state.image.targetFormat = target;
    let watermark;
    try {
        watermark = buildWatermarkPayload();
    } catch (err) {
        renderImageError(say(err));
        return;
    }
    state.image.converting = true;
    elements.imageConvert.disabled = true;
    renderImageError('');
    clearImageResults();
    const optionsByFormat = structuredClone(state.image.optionsByFormat);
    for (const [idx, file] of files.entries()) {
        const label =
            files.length > 1
                ? t('Converting {current} of {count}…', { current: idx + 1, count: files.length })
                : t('Converting…');
        elements.imageConvert.firstChild.textContent = `${label} `;
        await nextPaint();
        const item = await convertImage(file, target, optionsByFormat, watermark);
        // New files were dropped meanwhile.
        if (files !== state.image.files) {
            if (item.result) URL.revokeObjectURL(item.result.url);
            break;
        }
        state.image.batchResults[idx] = item;
        if (idx === 0) {
            state.image.result = item.result;
            renderImageOutput();
        }
        renderImageBatchList();
    }
    state.image.converting = false;
    renderImageFiles();
}

async function convertImage(file, target, optionsByFormat, watermark) {
    let detected = detectImageFormat(file.bytes, file.name) || file.detectedFormat || 'png';
    let { bytes } = file;
    if (detected === 'svg') {
        try {
            const width = Number(elements.imageSvgWidth.value);
            const { blob } = await svgToPng(new TextDecoder().decode(bytes), width);
            bytes = new Uint8Array(await blob.arrayBuffer());
            detected = 'png';
        } catch (err) {
            return { error: say(err), result: null };
        }
    }
    // "original" means the source's format, which for a decoded AVIF is no longer `from`.
    const to = target === 'original' ? detected : target;
    const { background, ...rest } = optionsByFormat[to] || {};
    const options = background ? { ...rest, background: hexToRgb(background) } : rest;
    try {
        const avif = detected === 'avif';
        if (avif) bytes = await decodeImageInBrowser(bytes, file.name);
        const from = avif ? 'png' : detected;
        const image = convert_image_file(from, to, bytes, file.name, options, watermark);
        const { format, mime, width, height, downloadName } = image;
        const blob = new Blob([image.bytes], { type: mime });
        image.free();
        return {
            result: { format, width, height, downloadName, blob, url: URL.createObjectURL(blob) },
        };
    } catch (err) {
        return { error: say(err), result: null };
    }
}

function clearImageResults() {
    for (const item of state.image.batchResults) {
        if (item?.result) URL.revokeObjectURL(item.result.url);
    }
    state.image.result = null;
    state.image.batchResults = [];
}

function handleImageDownload() {
    state.image.batchResults
        .filter((item) => item?.result)
        .forEach(({ result }) => saveFile(result.blob, result.downloadName));
}

function handleImageBatchListClick(event) {
    const button = event.target.closest('[data-image-download]');
    if (!button) return;
    const res = (state.image.batchResults || [])[Number(button.dataset.imageDownload)]?.result;
    if (res) saveFile(res.blob, res.downloadName);
}

function detectImageFormat(bytes, filename = '') {
    const ext = normalizeImageExt(filename.split('.').pop() || '');
    const magic = detectImageMagic(bytes);
    return magic || ext;
}

function normalizeImageExt(ext) {
    const lower = (ext || '').toLowerCase();
    switch (lower) {
        case 'jpg':
        case 'jpeg':
            return 'jpg';
        case 'png':
            return 'png';
        case 'webp':
            return 'webp';
        case 'avif':
            return 'avif';
        case 'svg':
            return 'svg';
        default:
            return '';
    }
}

function detectImageMagic(bytes) {
    if (!(bytes && bytes.length)) return '';
    // PNG signature: 89 50 4E 47 0D 0A 1A 0A
    if (
        bytes[0] === 0x89 &&
        bytes[1] === 0x50 &&
        bytes[2] === 0x4e &&
        bytes[3] === 0x47 &&
        bytes[4] === 0x0d &&
        bytes[5] === 0x0a &&
        bytes[6] === 0x1a &&
        bytes[7] === 0x0a
    ) {
        return 'png';
    }
    // JPEG starts with FF D8.
    if (bytes[0] === 0xff && bytes[1] === 0xd8) {
        return 'jpg';
    }
    if (bytes.length > 12) {
        const riff = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
        const webp = String.fromCharCode(bytes[8], bytes[9], bytes[10], bytes[11]);
        if (riff === 'RIFF' && webp === 'WEBP') {
            return 'webp';
        }
        const box = String.fromCharCode(bytes[4], bytes[5], bytes[6], bytes[7]);
        const brand = String.fromCharCode(bytes[8], bytes[9], bytes[10], bytes[11]);
        if (box === 'ftyp') {
            if (['avif', 'avis', 'mif1', 'mvif'].includes(brand)) {
                return 'avif';
            }
        }
    }
    return '';
}

function imageMimeFromFormat(format) {
    switch ((format || '').toLowerCase()) {
        case 'png':
            return 'image/png';
        case 'jpg':
        case 'jpeg':
            return 'image/jpeg';
        case 'webp':
            return 'image/webp';
        case 'avif':
            return 'image/avif';
        case 'svg':
            return 'image/svg+xml';
        default:
            return '';
    }
}

function formatByteSize(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    let value = bytes;
    let idx = 0;
    while (value >= 1024 && idx < units.length - 1) {
        value /= 1024;
        idx += 1;
    }
    const rounded = value >= 10 || value % 1 === 0 ? value.toFixed(0) : value.toFixed(1);
    return `${rounded} ${units[idx]}`;
}

// Generators (and the fingerprint page) show a result as soon as they open, and again
// once wasm is ready if they opened before it was.
function activateGeneratorTool(toolId) {
    if (isUUIDTool(toolId)) activateUUIDTool();
    else if (isUserAgentTool(toolId)) activateUserAgentTool();
    else if (isRandomTool(toolId)) activateRandomTool();
    else if (isAsciiTool(toolId)) activateAsciiTool();
    else if (isQrTool(toolId)) activateQrTool();
    else if (isTotpTool(toolId)) activateTotpTool();
    else if (isCronTool(toolId)) activateCronTool();
    else if (isSshTool(toolId)) activateSshTool();
    else if (isDataTool(toolId)) activateDataTool();
    else if (isFingerprintTool(toolId)) activateFingerprintTool();
    else if (toolId === 'regex') activateRegexTool();
    else if (toolId === 'json-path') activateJsonPathTool();
    else if (toolId === 'converter-color') activateColorTool();
    else if (toolId === 'converter-curl') activateCurlTool();
    else return false;
    return true;
}

function activateUUIDTool() {
    if (Object.keys(state.uuids).length) renderUUIDs();
    else refreshUUIDs();
}

function refreshUUIDs() {
    if (!isUUIDTool(state.currentTool) || !state.wasmReady) return;
    state.uuids = normalizeMapResult(generate_uuids());
    renderUUIDs();
}

// Case is a display choice for the versions; a GUID is written uppercase, and a ULID's
// Crockford alphabet is uppercase by definition.
function renderUUIDs() {
    const upper = elements.uuidUpper.checked;
    elements.uuidList.innerHTML = uuidVersions
        .filter(([key]) => state.uuids[key])
        .map(([key, label]) => {
            const value = state.uuids[key];
            const versioned = key.startsWith('v');
            return renderKvRow(
                label,
                versioned && !upper ? value.toLowerCase() : value.toUpperCase()
            );
        })
        .join('');
}

// A fixed table, refreshed weekly by a workflow: the filters pick from it, nothing is random.
function activateUserAgentTool() {
    if (!state.wasmReady) return;
    const list = generate_user_agents(elements.uaBrowser.value, elements.uaOS.value);
    const agents = Array.isArray(list) ? list : [];
    // The table stores names lowercase; the menus already spell them properly.
    const spell = (select, value) =>
        select.querySelector(`option[value="${CSS.escape(value)}"]`)?.textContent || value;
    elements.uaCount.textContent = agents.length
        ? formatCount(agents.length, 'string')
        : t('None for this browser on this platform');
    elements.uaResults.innerHTML = agents
        .map((entry) =>
            renderKvRow(
                `${spell(elements.uaBrowser, entry.browserName)} ${entry.browserVersion}`,
                entry.userAgent,
                `${spell(elements.uaOS, entry.osName)} ${entry.osVersion}`.trim()
            )
        )
        .join('');
}

// Fingerprint workspace: collect passive browser/device signals (no external calls or permissions).
function activateFingerprintTool() {
    refreshFingerprint();
}

function refreshFingerprint() {
    if (!isFingerprintTool(state.currentTool)) return;
    state.fingerprintFacts = collectFingerprintFacts();
    renderFingerprintFacts(state.fingerprintFacts);
    runFingerprintAsyncEnrichments();
}

function groupFingerprintFacts(facts) {
    const groups = new Map();
    [...facts]
        .sort((a, b) => a.group.localeCompare(b.group))
        .forEach((fact) => {
            if (!groups.has(fact.group)) groups.set(fact.group, []);
            groups.get(fact.group).push(fact);
        });
    return groups;
}

// The filter matches a group's name too, so "webgl" keeps the whole WebGL group.
function renderFingerprintFacts(facts = []) {
    const query = elements.fingerprintSearch.value.trim().toLowerCase();
    const shown = query
        ? facts.filter((fact) =>
              [fact.group, fact.label, t(fact.group), t(fact.label), fact.value]
                  .join(' ')
                  .toLowerCase()
                  .includes(query)
          )
        : facts;
    elements.fingerprintCount.textContent = query
        ? t('{shown} of {all}', {
              shown: shown.length,
              all: formatCount(facts.length, 'signal'),
          })
        : formatCount(facts.length, 'signal');
    if (!shown.length) {
        elements.fingerprintGrid.innerHTML = `<div class="empty"><strong>${t('Nothing matches “{query}”', { query: escapeHTML(query) })}</strong></div>`;
        return;
    }
    elements.fingerprintGrid.innerHTML = [...groupFingerprintFacts(shown)]
        .map(
            ([group, list]) =>
                `<section><h2 class="group-title">${escapeHTML(t(group))} <span class="meta">${list.length}</span></h2><ul class="kv">${list.map((fact) => renderKvRow(t(fact.label), fact.value)).join('')}</ul></section>`
        )
        .join('');
}

function handleFingerprintCopyAll() {
    const text = [...groupFingerprintFacts(state.fingerprintFacts)]
        .map(
            ([group, list]) =>
                `${t(group)}\n${list.map((fact) => `  ${t(fact.label)}: ${fact.value}`).join('\n')}`
        )
        .join('\n\n');
    if (text) copyText(text, t('Copied every signal'));
}

function collectFingerprintFacts() {
    const facts = [];
    const add = (group, label, value) => {
        if (value === undefined || value === null || value === '') return;
        facts.push({ group, label, value: String(value) });
    };
    // Categories roughly mirror how the UI nests the list for readability.
    const nav = typeof navigator !== 'undefined' ? navigator : {};
    const uaData = nav.userAgentData;
    // Identity & Browser
    add('Identity', 'User-Agent', nav.userAgent || '');
    add(
        'Identity',
        'UA-CH Brands',
        uaData?.brands?.map((b) => `${b.brand} ${b.version}`).join(', ')
    );
    add('Identity', 'UA-CH Mobile', uaData?.mobile);
    add('Identity', 'UA-CH Platform', uaData?.platform || '');
    add('Identity', 'Platform', nav.platform || '');
    add('Identity', 'Vendor', nav.vendor || '');
    add('Identity', 'Product', nav.product || '');
    add('Identity', 'App Version', nav.appVersion || '');
    add('Identity', 'WebDriver', nav.webdriver === true ? t('Yes') : t('No'));
    add('Identity', 'On Line', nav.onLine === false ? t('No') : t('Yes'));
    add(
        'Identity',
        'Window Properties',
        typeof window !== 'undefined' ? Object.getOwnPropertyNames(window).length : ''
    );
    const stackProbe = (() => {
        try {
            throw new Error('fp-stack-probe');
        } catch (err) {
            const msg = typeof err?.stack === 'string' ? err.stack.split('\n')[1]?.trim() : '';
            return msg || err?.message || '';
        }
    })();
    add('Identity', 'Error Stack Sig', stackProbe);
    add('Identity', 'WebDriver', nav.webdriver === true ? t('Yes') : t('No'));
    add('Identity', 'On Line', nav.onLine === false ? t('No') : t('Yes'));

    // Locale / Time
    const langList = Array.isArray(nav.languages) ? nav.languages : [];
    add('Locale & Time', 'Primary Language', nav.language || '');
    add('Locale & Time', 'Languages', langList.join(', '));
    const tz = Intl?.DateTimeFormat?.().resolvedOptions?.().timeZone;
    if (tz) add('Locale & Time', 'Time Zone', tz);
    const offset = formatTimezoneOffset(new Date().getTimezoneOffset());
    add('Locale & Time', 'UTC Offset', offset);
    add('Locale & Time', 'Calendar', Intl?.DateTimeFormat?.().resolvedOptions?.().calendar || '');
    add(
        'Locale & Time',
        'Numbering System',
        Intl?.DateTimeFormat?.().resolvedOptions?.().numberingSystem || ''
    );
    add('Locale & Time', 'Calendar', Intl?.DateTimeFormat?.().resolvedOptions?.().calendar || '');
    add(
        'Locale & Time',
        'Numbering System',
        Intl?.DateTimeFormat?.().resolvedOptions?.().numberingSystem || ''
    );

    // Hardware
    if (typeof nav.hardwareConcurrency === 'number') {
        add('Hardware', 'Logical CPUs', nav.hardwareConcurrency);
    }
    if (typeof nav.deviceMemory === 'number') {
        add('Hardware', 'Device Memory', `${nav.deviceMemory} GB`);
    }
    add('Hardware', 'Max Touch Points', nav.maxTouchPoints ?? '');
    if (typeof window !== 'undefined') {
        add('Hardware', 'Device Pixel Ratio', window.devicePixelRatio || '');
    }
    add('Hardware', 'WebDriver', nav.webdriver === true ? t('Yes') : t('No'));

    // Screen
    const screenObj = typeof window !== 'undefined' ? window.screen : null;
    if (screenObj) {
        add('Screen', 'Size', `${screenObj.width} × ${screenObj.height}`);
        add('Screen', 'Available', `${screenObj.availWidth} × ${screenObj.availHeight}`);
        add('Screen', 'Color Depth', `${screenObj.colorDepth}-bit`);
        if (screenObj.orientation?.type) {
            add('Screen', 'Orientation', screenObj.orientation.type);
            if (typeof screenObj.orientation.angle === 'number') {
                add('Screen', 'Orientation Angle', `${screenObj.orientation.angle}°`);
            }
        }
        if (typeof screenObj.pixelDepth === 'number') {
            add('Screen', 'Pixel Depth', `${screenObj.pixelDepth}-bit`);
        }
    }
    if (typeof window !== 'undefined') {
        add('Screen', 'Inner Size', `${window.innerWidth} × ${window.innerHeight}`);
        add('Screen', 'Outer Size', `${window.outerWidth} × ${window.outerHeight}`);
        const scrollbar =
            window.innerWidth && document?.documentElement?.clientWidth
                ? window.innerWidth - document.documentElement.clientWidth
                : '';
        if (scrollbar !== '') add('Screen', 'Scrollbar Width', `${scrollbar}px`);
    }

    // Storage / Capabilities
    add('Capabilities', 'Cookies Enabled', nav.cookieEnabled ? t('Yes') : t('No'));
    add('Capabilities', 'LocalStorage', storageAvailable('localStorage') ? t('Yes') : t('No'));
    add('Capabilities', 'SessionStorage', storageAvailable('sessionStorage') ? t('Yes') : t('No'));
    add('Capabilities', 'IndexedDB', 'indexedDB' in window ? t('Yes') : t('No'));
    add('Capabilities', 'Service Worker', 'serviceWorker' in navigator ? t('Yes') : t('No'));
    add(
        'Capabilities',
        'Notifications',
        typeof Notification !== 'undefined' ? Notification.permission : t('Unavailable')
    );
    add(
        'Capabilities',
        'PDF Viewer Plugins',
        typeof nav.plugins?.length === 'number' ? nav.plugins.length : ''
    );
    add('Capabilities', 'Save-Data', nav.connection?.saveData ? t('Yes') : t('No'));
    add('Capabilities', 'Clipboard API', 'clipboard' in navigator ? t('Yes') : t('No'));
    add('Capabilities', 'Gamepad API', navigator.getGamepads ? t('Yes') : t('No'));
    add('Capabilities', 'MediaDevices', navigator.mediaDevices ? t('Yes') : t('No'));
    add('Capabilities', 'share()', typeof navigator.share === 'function' ? t('Yes') : t('No'));
    add(
        'Capabilities',
        'canShare()',
        typeof navigator.canShare === 'function' ? t('Yes') : t('No')
    );
    add(
        'Capabilities',
        'Protocol Handler',
        typeof navigator.registerProtocolHandler === 'function' ? t('Yes') : t('No')
    );
    add(
        'Capabilities',
        'Content Handler',
        typeof navigator.registerContentHandler === 'function' ? t('Yes') : t('No')
    );
    add(
        'Capabilities',
        'Storage Access API',
        typeof document?.hasStorageAccess === 'function' ? t('Yes') : t('No')
    );
    add('Capabilities', 'Cache API', typeof caches !== 'undefined' ? t('Yes') : t('No'));
    add(
        'Capabilities',
        'Secure Context',
        typeof window !== 'undefined' && window.isSecureContext ? t('Yes') : t('No')
    );

    // Network
    const connection = nav.connection || nav.mozConnection || nav.webkitConnection || null;
    if (connection) {
        add('Network', 'Effective Type', connection.effectiveType || '');
        if (typeof connection.downlink === 'number') {
            add('Network', 'Downlink', `${connection.downlink} Mb/s`);
        }
        if (typeof connection.rtt === 'number') {
            add('Network', 'RTT', `${connection.rtt} ms`);
        }
        if (typeof connection.downlinkMax === 'number') {
            add('Network', 'Downlink Max', `${connection.downlinkMax} Mb/s`);
        }
    }

    // Graphics
    const webgl = getWebGLInfo();
    add('Graphics', 'WebGL Vendor', webgl.vendor || '');
    add('Graphics', 'WebGL Renderer', webgl.renderer || '');
    add('Graphics', 'WebGL Version', webgl.version || '');
    if (webgl.extensions) {
        add(
            'Graphics',
            'WebGL Extensions',
            webgl.extensions.slice(0, 6).join(', ') + (webgl.extensions.length > 6 ? ' …' : '')
        );
    }
    if (webgl.limits) {
        add('Graphics', 'Max Texture Size', webgl.limits.maxTextureSize);
        add('Graphics', 'Max Vertex Attribs', webgl.limits.maxVertexAttribs);
    }
    const canvasHash = generateCanvasHash();
    if (canvasHash) add('Graphics', 'Canvas Fingerprint', canvasHash);
    const audioInfo = getAudioContextInfo();
    add('Graphics', 'AudioContext', audioInfo.context);
    add('Graphics', 'Audio Hash', audioInfo.hash);
    add(
        'Graphics',
        'PointerEvent Support',
        typeof window !== 'undefined' && 'PointerEvent' in window ? t('Yes') : t('No')
    );

    // Performance
    const perf = typeof performance !== 'undefined' ? performance : null;
    if (perf?.memory) {
        add('Performance', 'JS Heap Limit', formatBytes(perf.memory.jsHeapSizeLimit));
        add('Performance', 'JS Heap Used', formatBytes(perf.memory.usedJSHeapSize));
    }
    const resolution = measureTimeResolution();
    if (resolution) add('Performance', 'Timer Resolution', resolution);

    const media = detectMediaFeatures();
    Object.entries(media).forEach(([key, value]) => add('Media Queries', key, value));

    const feature = detectFeatureSupport();
    Object.entries(feature).forEach(([key, value]) => add('Feature Support', key, value));

    // Authentication / Security
    add(
        'Auth',
        'WebAuthn',
        typeof window !== 'undefined' && 'PublicKeyCredential' in window ? t('Yes') : t('No')
    );

    // XR placeholder; async probe will refine.
    add(
        'XR',
        'WebXR',
        typeof navigator !== 'undefined' && 'xr' in navigator ? t('Probing…') : t('No')
    );

    // WebGPU placeholder; async probe will refine.
    add(
        'Graphics',
        'WebGPU',
        typeof navigator !== 'undefined' && navigator.gpu ? t('Probing…') : t('No')
    );

    return dedupeFacts(facts);
}

function storageAvailable(type) {
    try {
        const storage = window[type];
        const test = '__transform_fp__';
        storage.setItem(test, '1');
        storage.removeItem(test);
        return true;
    } catch (_err) {
        return false;
    }
}

function formatTimezoneOffset(offsetMinutes) {
    if (!Number.isFinite(offsetMinutes)) return '';
    const total = Math.abs(offsetMinutes);
    const hours = String(Math.floor(total / 60)).padStart(2, '0');
    const minutes = String(total % 60).padStart(2, '0');
    const sign = offsetMinutes <= 0 ? '+' : '-';
    return `${sign}${hours}:${minutes}`;
}

function formatBytes(bytes) {
    if (!Number.isFinite(bytes)) return '';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value = bytes;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
        value /= 1024;
        unit += 1;
    }
    // Whole bytes have no fraction to show.
    return `${unit ? value.toFixed(1) : value} ${units[unit]}`;
}

function measureTimeResolution() {
    if (typeof performance === 'undefined' || typeof performance.now !== 'function') return '';
    let min = Infinity;
    let last = performance.now();
    for (let i = 0; i < 40; i++) {
        const now = performance.now();
        const delta = now - last;
        if (delta > 0 && delta < min) {
            min = delta;
        }
        last = now;
    }
    if (!Number.isFinite(min) || min === Infinity) return '';
    return t('{ms} ms (min delta)', { ms: min.toFixed(3) });
}

function detectMediaFeatures() {
    const query = (q) =>
        typeof window !== 'undefined' && window.matchMedia
            ? window.matchMedia(q).matches
            : 'Unknown';
    return {
        'prefers-color-scheme: dark': query('(prefers-color-scheme: dark)') ? t('Yes') : t('No'),
        'prefers-reduced-motion': query('(prefers-reduced-motion: reduce)') ? t('Reduce') : t('No'),
        'pointer: fine': query('(pointer: fine)') ? t('Yes') : t('No'),
        'hover: hover': query('(hover: hover)') ? t('Yes') : t('No'),
    };
}

function detectFeatureSupport() {
    if (typeof document === 'undefined') return {};
    const supports = (prop, value) =>
        typeof CSS !== 'undefined' && CSS.supports ? CSS.supports(prop, value) : false;
    return {
        'CSS Backdrop Filter': supports('backdrop-filter', 'blur(4px)') ? t('Yes') : t('No'),
        'CSS Subgrid': supports('display', 'subgrid') ? t('Yes') : t('No'),
        IntersectionObserver: 'IntersectionObserver' in window ? t('Yes') : t('No'),
        'Clipboard API': 'clipboard' in navigator ? t('Yes') : t('No'),
        'Gamepad API': 'getGamepads' in navigator ? t('Yes') : t('No'),
    };
}

function generateCanvasHash() {
    try {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        if (!ctx) return '';
        canvas.width = 240;
        canvas.height = 60;
        ctx.textBaseline = 'top';
        ctx.font = "16px 'Arial'";
        ctx.fillStyle = '#f60';
        ctx.fillRect(125, 1, 62, 20);
        ctx.fillStyle = '#069';
        ctx.fillText('transform-fp', 2, 10);
        ctx.strokeStyle = '#fff';
        ctx.strokeText('transform-fp', 2, 10);
        const data = canvas.toDataURL();
        return hashString(data).slice(0, 16);
    } catch (_err) {
        return '';
    }
}

function getWebGLInfo() {
    try {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
        if (!gl) return {};
        const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
        const vendor = debugInfo
            ? gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL)
            : gl.getParameter(gl.VENDOR);
        const renderer = debugInfo
            ? gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL)
            : gl.getParameter(gl.RENDERER);
        const version = gl.getParameter(gl.VERSION);
        const extensions = gl.getSupportedExtensions() || [];
        const limits = {
            maxTextureSize: gl.getParameter(gl.MAX_TEXTURE_SIZE),
            maxVertexAttribs: gl.getParameter(gl.MAX_VERTEX_ATTRIBS),
        };
        return {
            vendor,
            renderer,
            version,
            extensions,
            limits,
        };
    } catch (_err) {
        return {};
    }
}

function getAudioContextInfo() {
    try {
        const AudioCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (!AudioCtx) {
            return { context: t('Unavailable'), hash: '' };
        }
        const context = new AudioCtx(1, 512, 44100);
        const osc = context.createOscillator();
        const compressor = context.createDynamicsCompressor();
        osc.type = 'triangle';
        osc.frequency.value = 1000;
        compressor.threshold.value = -50;
        compressor.knee.value = 40;
        compressor.ratio.value = 12;
        compressor.attack.value = 0;
        compressor.release.value = 0.25;
        osc.connect(compressor);
        compressor.connect(context.destination);
        osc.start(0);
        const bufferPromise = context.startRendering();
        // OfflineAudioContext renders async; we expose a stable hash string when ready.
        bufferPromise.then((buffer) => {
            const channel = buffer.getChannelData(0) || new Float32Array(0);
            const hash = hashArray(channel);
            state.fingerprintFacts = state.fingerprintFacts.map((entry) =>
                entry.label === 'Audio Hash' ? { ...entry, value: hash } : entry
            );
            renderFingerprintFacts(state.fingerprintFacts);
        });
        return { context: 'OfflineAudioContext', hash: t('Rendering…') };
    } catch (_err) {
        return { context: t('Error'), hash: '' };
    }
}

function runFingerprintAsyncEnrichments() {
    probeUAHighEntropy();
    probeWebGPU();
    probeWebXR();
    probeWebAuthn();
}

async function probeUAHighEntropy() {
    try {
        const nav = typeof navigator !== 'undefined' ? navigator : {};
        if (!nav.userAgentData?.getHighEntropyValues) return;
        const fields = [
            'architecture',
            'model',
            'platformVersion',
            'uaFullVersion',
            'bitness',
            'wow64',
            'formFactor',
        ];
        const info = await nav.userAgentData.getHighEntropyValues(fields);
        fields.forEach((key) => {
            if (info[key]) {
                upsertFact('Identity', `UA-CH ${capitalize(key)}`, info[key]);
            }
        });
        renderFingerprintFacts(state.fingerprintFacts);
    } catch (_err) {
        // ignore; some browsers deny access
    }
}

async function probeWebGPU() {
    try {
        if (typeof navigator === 'undefined' || !navigator.gpu) return;
        upsertFact('Graphics', 'WebGPU', t('Supported (probing adapter)'));
        const adapter = await navigator.gpu.requestAdapter();
        if (!adapter) {
            upsertFact('Graphics', 'WebGPU', t('No adapter'));
            renderFingerprintFacts(state.fingerprintFacts);
            return;
        }
        upsertFact('Graphics', 'WebGPU Adapter', adapter.name || '');
        const features = adapter.features ? Array.from(adapter.features) : [];
        if (features.length) {
            upsertFact(
                'Graphics',
                'WebGPU Features',
                features.slice(0, 6).join(', ') + (features.length > 6 ? ' …' : '')
            );
        }
        const limits = adapter.limits || {};
        if (limits.maxTextureDimension2D) {
            upsertFact('Graphics', 'WebGPU MaxTexture2D', limits.maxTextureDimension2D);
        }
        renderFingerprintFacts(state.fingerprintFacts);
    } catch (_err) {
        // ignore
    }
}

async function probeWebXR() {
    try {
        if (typeof navigator === 'undefined' || !navigator.xr) return;
        upsertFact('XR', 'WebXR', t('Supported (probing)'));
        const modes = ['immersive-vr', 'immersive-ar', 'inline'];
        for (const mode of modes) {
            try {
                const supported = await navigator.xr.isSessionSupported(mode);
                upsertFact('XR', t('{mode} supported', { mode }), supported ? t('Yes') : t('No'));
            } catch (_err) {
                // continue
            }
        }
        renderFingerprintFacts(state.fingerprintFacts);
    } catch (_err) {
        // ignore
    }
}

async function probeWebAuthn() {
    try {
        if (typeof window === 'undefined' || !('PublicKeyCredential' in window)) return;
        if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== 'function')
            return;
        const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
        upsertFact('Auth', 'Platform Authenticator', available ? t('Yes') : t('No'));
        renderFingerprintFacts(state.fingerprintFacts);
    } catch (_err) {
        // ignore
    }
}

function upsertFact(group, label, value, targetFacts = state.fingerprintFacts) {
    if (value === undefined || value === null || value === '') return;
    const idx = targetFacts.findIndex((entry) => entry.group === group && entry.label === label);
    const payload = { group, label, value: String(value) };
    if (idx >= 0) {
        targetFacts[idx] = payload;
    } else {
        targetFacts.push(payload);
    }
}

function dedupeFacts(list = []) {
    const seen = new Set();
    return list.filter((entry) => {
        const key = `${entry.group}::${entry.label}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

function hashArray(arr) {
    let hash = 0;
    for (let i = 0; i < arr.length; i += 16) {
        hash = (hash << 5) - hash + Math.floor(arr[i] * 1e6);
        hash |= 0;
    }
    return `a${Math.abs(hash).toString(16)}`;
}

function hashString(input) {
    let hash = 0;
    if (!input) return '';
    for (let i = 0; i < input.length; i++) {
        hash = (hash << 5) - hash + input.charCodeAt(i);
        hash |= 0;
    }
    return `h${Math.abs(hash).toString(16)}`;
}

// Preview: HTML in a sandboxed frame, SVG as an image, so neither can reach this page.
function bindChoice(group, choose) {
    group.addEventListener('click', (event) => {
        const button = event.target.closest('button');
        if (!button) return;
        group
            .querySelectorAll('button')
            .forEach((other) => other.setAttribute('aria-pressed', String(other === button)));
        choose(button.dataset);
    });
}

// An SVG file: nothing before the root but a prolog and comments, nothing after it but comments.
function isSvgFile(text) {
    const bare = text
        .replace(/<!--[\s\S]*?-->/g, '')
        .replace(/^\s*<\?xml[\s\S]*?\?>/, '')
        .replace(/^\s*<!doctype\s+svg[^>]*>/i, '')
        .trim();
    const end = bare.toLowerCase().lastIndexOf('</svg>');
    return /^<svg[\s>/]/i.test(bare) && (end < 0 || end + '</svg>'.length === bare.length);
}

function renderPreview() {
    clearTimeout(state.preview.timer);
    const text = elements.previewInput.value;
    wrapUnlessHuge(elements.previewInput);
    const svg = isSvgFile(text);
    state.preview.kind = svg ? 'svg' : 'html';
    elements.previewHtmlOptions.hidden = svg;
    elements.previewSvgOptions.hidden = !svg;
    elements.previewInputMeta.textContent = text
        ? `${svg ? 'SVG' : 'HTML'} · ${formatBytes(utf8ToBytes(text).length)}`
        : '';
    elements.previewError.hidden = true;
    elements.previewNote.hidden = true;
    elements.previewMeta.textContent = '';
    elements.previewEmpty.hidden = Boolean(text.trim());
    elements.previewStage.hidden = !text.trim();
    elements.previewStage.dataset.kind = state.preview.kind;
    elements.previewStage.dataset.back = state.preview.back;
    if (!text.trim()) elements.previewStage.replaceChildren();
    else if (svg) drawPreviewPicture(text);
    else drawPreviewPage(text);
}

function showPreviewNote(text) {
    elements.previewNote.hidden = !text;
    elements.previewNote.lastElementChild.textContent = text;
}

// What the frame may load: nothing from the network unless asked, and never anything of this
// page's, whose address a relative link would otherwise resolve to.
function previewPolicy(scripts, network) {
    const web = network ? ' https: http:' : '';
    return [
        "default-src 'none'",
        `img-src data: blob:${web}`,
        `media-src data: blob:${web}`,
        `font-src data:${web}`,
        `style-src 'unsafe-inline'${web}`,
        scripts && `script-src 'unsafe-inline' 'unsafe-eval' data: blob:${web}`,
        scripts && network && 'connect-src https: http:',
    ]
        .filter(Boolean)
        .join('; ');
}

function drawPreviewPage(text) {
    const scripts = elements.previewScripts.checked;
    const network = elements.previewNetwork.checked;
    const head =
        `<meta http-equiv="Content-Security-Policy" content="${previewPolicy(scripts, network)}">` +
        (/<base\s/i.test(text) ? '' : '<base href="about:srcdoc">');
    const frame = document.createElement('iframe');
    frame.title = t('Preview');
    frame.setAttribute('sandbox', scripts ? 'allow-scripts allow-forms allow-modals' : '');
    frame.srcdoc = text.replace(/^(\s*<!doctype[^>]*>)?/i, (doctype) => doctype + head);
    // A second load is a link followed out of the text: back to it. A page with scripts may
    // send itself elsewhere every time, so it is left where it went.
    let loads = 0;
    frame.addEventListener('load', () => {
        loads += 1;
        if (loads > 1 && !scripts && frame.isConnected) {
            drawPreviewPage(text);
            showPreviewNote(t('Links lead nowhere here: this shows only the text on the left'));
        }
    });
    elements.previewStage.replaceChildren(frame);
    sizePreviewFrame();
    const wants = previewWants(text);
    const off = { scripts: wants.scripts && !scripts, network: wants.network && !network };
    if (off.scripts && off.network) {
        showPreviewNote(
            t('Its scripts and linked files are off: tick Scripts or Network to allow them')
        );
    } else if (off.scripts) showPreviewNote(t('Its scripts are off: tick Scripts to run them'));
    else if (off.network) {
        showPreviewNote(t('Its linked files are off: tick Network to load them'));
    }
}

// Whether the page has scripts, and whether it asks for files from the web.
function previewWants(text) {
    const page = new DOMParser().parseFromString(text, 'text/html');
    const remote = /^\s*(https?:)?\/\//i;
    const linked = [...page.querySelectorAll('[src], link[href], [poster], [data]')].some((el) =>
        ['src', 'href', 'poster', 'data'].some((name) => remote.test(el.getAttribute(name) ?? ''))
    );
    const styles = [...page.querySelectorAll('style')].map((el) => el.textContent);
    styles.push(...[...page.querySelectorAll('[style]')].map((el) => el.getAttribute('style')));
    return {
        scripts:
            Boolean(page.querySelector('script')) ||
            [...page.querySelectorAll('*')].some((el) =>
                el.getAttributeNames().some((name) => name.startsWith('on'))
            ),
        network:
            linked || styles.some((css) => /(url\(|@import)\s*["']?\s*(https?:)?\/\//i.test(css)),
    };
}

// A width wider than the pane is drawn whole and scaled down, not cut or scrolled.
function sizePreviewFrame() {
    const stage = elements.previewStage;
    const frame = stage.querySelector('iframe');
    if (!frame || !stage.clientWidth) return;
    const width = state.preview.width || stage.clientWidth;
    const scale = Math.min(1, stage.clientWidth / width);
    frame.style.width = `${width}px`;
    frame.style.height = `${stage.clientHeight / scale}px`;
    frame.style.transform = `scale(${scale})`;
    elements.previewMeta.textContent =
        scale < 1
            ? t('{width} px wide, shown at {percent}%', {
                  width,
                  percent: Math.round(scale * 100),
              })
            : t('{width} px wide', { width });
}

const svgNamespace = 'http://www.w3.org/2000/svg';

// The file as a picture: a root without xmlns gets one, which a page forgives and a file does not.
function readSvg(text) {
    const parse = (source) => new DOMParser().parseFromString(source, 'image/svg+xml');
    const added = ` xmlns="${svgNamespace}"`;
    let shown = text;
    let page = parse(shown);
    const bare = page.documentElement.localName === 'svg' && !page.documentElement.namespaceURI;
    if (bare) {
        shown = text.replace(/<svg/i, (tag) => tag + added);
        page = parse(shown);
    }
    const broken = page.querySelector('parsererror');
    const error = broken
        ? svgErrorText(broken.textContent, (line, column) => {
              const at = bare ? shown.indexOf(added) : -1;
              const before = shown.slice(0, Math.max(at, 0)).split('\n');
              const moved = at >= 0 && line === before.length && column > before.at(-1).length;
              return moved ? column - added.length : column;
          })
        : '';
    return { page, root: page.documentElement, shown, error, xmlns: bare ? added.trim() : '' };
}

function drawPreviewPicture(text) {
    const { page, root, shown, error, xmlns } = readSvg(text);
    state.preview.source = error ? '' : shown;
    elements.previewSavePng.disabled = Boolean(error);
    elements.previewCopyUri.disabled = Boolean(error);
    if (error) {
        // The last picture that could be drawn stays under the reason.
        elements.previewError.textContent = error;
        elements.previewError.hidden = false;
        elements.previewStage.hidden = !elements.previewStage.querySelector('img');
        return;
    }
    const url = URL.createObjectURL(new Blob([shown], { type: 'image/svg+xml' }));
    const img = new Image();
    img.alt = t('Preview');
    img.src = url;
    const release = () => URL.revokeObjectURL(url);
    img.addEventListener('load', release);
    img.addEventListener('error', release);
    elements.previewStage.replaceChildren(img);
    const last = state.preview.svg?.natural.width;
    state.preview.svg = readSvgSize(root);
    sizePreviewPicture();
    // A width typed in stays while the picture keeps its size.
    const { natural } = state.preview.svg;
    if (natural.width !== last) elements.previewPngWidth.value = Math.round(natural.width);
    const { width, height, viewBox } = state.preview.svg;
    elements.previewMeta.textContent = [
        width && height ? `${width} × ${height}` : t('no size of its own'),
        viewBox && `viewBox ${viewBox}`,
    ]
        .filter(Boolean)
        .join(' · ');
    if (xmlns) {
        showPreviewNote(
            t('Has no xmlns, which a page forgives and a file does not: add {xmlns}', { xmlns })
        );
    } else if (
        page.querySelector('script') ||
        /\b(href|src)\s*=\s*["']\s*https?:/i.test(shown.replace(/<a\b[^>]*>/gi, ''))
    ) {
        showPreviewNote(t('Drawn as an image, so its scripts and linked files stay off'));
    }
}

function readSvgSize(root) {
    const pixels = (name) => {
        const match = /^\s*(\d*\.?\d+)(px)?\s*$/.exec(root.getAttribute(name) ?? '');
        return match ? Number(match[1]) : null;
    };
    const viewBox =
        root
            .getAttribute('viewBox')
            ?.trim()
            .replace(/[\s,]+/g, ' ') ?? '';
    const box = viewBox.split(' ').map(Number);
    const [width, height] = [pixels('width'), pixels('height')];
    const ratio = box[2] && box[3] ? box[3] / box[2] : width && height ? height / width : 0.5;
    const drawn = width || (height ? height / ratio : box[2] || 300);
    const natural = { width: drawn, height: height || drawn * ratio };
    return { width, height, viewBox, box, natural };
}

// In ASCII and without quotes, so it fits between double ones in CSS and HTML alike.
function svgDataUri(text) {
    const encoded = text.trim().replace(/[^ -~]|[%#&<>"{}|\\^`]/gu, encodeURIComponent);
    return `data:image/svg+xml,${encoded}`;
}

/** The file drawn `width` pixels wide, or as large as it asks to be. */
function sizeSvg(text, wanted) {
    const { root, error } = readSvg(text);
    if (error) throw new Error(error);
    const { natural } = readSvgSize(root);
    const width = Math.max(1, Math.round(wanted || natural.width));
    const height = Math.max(1, Math.round((width * natural.height) / natural.width));
    if (!root.hasAttribute('viewBox')) {
        root.setAttribute('viewBox', `0 0 ${natural.width} ${natural.height}`);
    }
    for (const [side, pixels] of Object.entries({ width, height })) {
        root.style.removeProperty(side);
        root.setAttribute(side, pixels);
    }
    return { source: new XMLSerializer().serializeToString(root), width, height };
}

async function svgToPng(text, wanted) {
    const { source, width, height } = sizeSvg(text, wanted);
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const img = new Image();
    await new Promise((resolve, reject) => {
        img.onload = resolve;
        img.onerror = () => reject(new Error(t("This browser can't draw this SVG")));
        img.src = svgDataUri(source);
    });
    canvas.getContext('2d')?.drawImage(img, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    if (!blob) throw new Error(t("This browser can't draw a picture this large"));
    return { blob, width: canvas.width, height: canvas.height };
}

async function savePreviewPng() {
    elements.previewError.hidden = true;
    try {
        const width = Number(elements.previewPngWidth.value);
        const png = await svgToPng(state.preview.source, width);
        await saveFile(png.blob, `picture-${png.width}x${png.height}.png`);
    } catch (err) {
        elements.previewError.textContent = err.message;
        elements.previewError.hidden = false;
    }
}

// Actual size is what the file asks for; without a width it is the viewBox's.
function sizePreviewPicture() {
    const img = elements.previewStage.querySelector('img');
    if (!img) return;
    const { width, box } = state.preview.svg;
    elements.previewStage.dataset.fit = String(state.preview.fit);
    img.style.width = state.preview.fit ? '' : `${width ?? (box[2] || 300)}px`;
}

// Chrome and Safari: "error on line 3 at column 5: Opening and ending tag mismatch…".
function svgErrorText(text, columnOf) {
    const match = /line (\d+) at column (\d+): ([^\n]+)/.exec(text);
    if (!match) return text.trim().split('\n')[0];
    return t('Line {line}, column {column}: {reason}', {
        line: match[1],
        column: columnOf(Number(match[1]), Number(match[2])),
        reason: say(match[3].replace(/\s*Below is a rendering.*$/, '')),
    });
}

// Regex: the pattern runs in a worker, which can be stopped when it never ends.
const regexRowLimit = 500;
const regexMarkLimit = 10_000;
const regexMarkedText = 1_000_000;
const regexSeconds = 2;
const regexRestartWait = 500;
const regexSample = {
    pattern: String.raw`(?<year>\d{4})-(?<month>\d\d)-(?<day>\d\d)`,
    replacement: '$<day>/$<month>/$<year>',
    text: `2026-01-15 v1.0.0  first release
2026-03-02 v1.1.0  dark mode, faster search
2026-07-29 v2.0.0  new sync, see notes from 2026-07-01
unreleased         keyboard shortcuts`,
};

// Sent to the worker as text, so it can use nothing else of this file.
function regexWorker() {
    self.onmessage = ({ data }) => {
        const { pattern, flags, text, replacement, rowLimit, markLimit } = data;
        const every = flags.replace('g', '') + 'g';
        const plain = new RegExp(pattern, every);
        let regex = rowLimit ? new RegExp(pattern, `${every}d`) : plain;
        const rows = [];
        const marks = [];
        let count = 0;
        let line = 1;
        let lineStart = 0;
        let lineEnd = text.indexOf('\n');
        for (let match = regex.exec(text); match; match = regex.exec(text)) {
            const start = match.index;
            const end = start + match[0].length;
            count += 1;
            if (count <= markLimit) marks.push(start, end);
            if (count <= rowLimit) {
                while (lineEnd >= 0 && lineEnd < start) {
                    line += 1;
                    lineStart = lineEnd + 1;
                    lineEnd = text.indexOf('\n', lineStart);
                }
                const groups = match.indices.slice(1);
                rows.push({ start, end, line, column: start - lineStart + 1, groups });
            }
            if (!flags.includes('g')) break;
            if (start === end) {
                const wide = /[uv]/.test(flags) && text.codePointAt(end) > 0xffff;
                regex.lastIndex += wide ? 2 : 1;
            }
            // Where the groups are costs more than the match, and only the rows show it.
            if (count === rowLimit) {
                plain.lastIndex = regex.lastIndex;
                regex = plain;
            }
        }
        const result =
            replacement === null ? null : text.replace(new RegExp(pattern, flags), replacement);
        self.postMessage({ count, rows, marks, result });
    };
}

function bindRegex() {
    const { regex } = state;
    elements.regexPattern.addEventListener('input', (event) => {
        // `/…/gi` from a source file is taken apart; one being typed is left alone.
        const typed = /^(insertText|insertComposition|delete)/.test(event.inputType ?? '');
        const literal = !typed && regexLiteral(elements.regexPattern.value);
        if (literal) {
            elements.regexPattern.value = literal.pattern;
            setRegexFlags(literal.flags);
        }
        runRegex();
    });
    elements.regexFlags.addEventListener('click', (event) => {
        const flag = event.target.closest('button')?.dataset.flag;
        if (!flag) return;
        const flags = regexFlags();
        const on = !flags.includes(flag);
        // u and v are two readings of the same pattern.
        const other = { u: 'v', v: 'u' }[flag];
        setRegexFlags(on ? flags.replace(other, '') + flag : flags.replace(flag, ''));
        runRegex();
    });
    bindChoice(elements.regexMode, ({ mode }) => {
        regex.mode = mode;
        elements.regexReplaceField.hidden = mode !== 'replace';
        runRegex();
        if (mode === 'replace') elements.regexReplacement.focus();
    });
    elements.regexReplacement.addEventListener('input', runRegex);
    elements.regexText.addEventListener('input', () => {
        clearTimeout(regex.timer);
        regex.timer = setTimeout(runRegex, elements.regexText.value.length > 100_000 ? 200 : 0);
    });
    elements.regexText.addEventListener('scroll', () => {
        elements.regexMarks.scrollTop = elements.regexText.scrollTop;
        elements.regexMarks.scrollLeft = elements.regexText.scrollLeft;
    });
    bindFileDrop(elements.regexText, async ([file]) => {
        elements.regexText.value = await file.text();
        runRegex();
    });
    elements.regexSample.addEventListener('click', () => {
        elements.regexPattern.value = regexSample.pattern;
        elements.regexReplacement.value = regexSample.replacement;
        elements.regexText.value = regexSample.text;
        setRegexFlags('g');
        runRegex();
    });
    elements.regexClear.addEventListener('click', () => {
        elements.regexText.value = '';
        runRegex();
        elements.regexText.focus();
    });
    elements.regexList.addEventListener('click', (event) => {
        const place = event.target.closest('[data-start]');
        if (place) goToMatch(Number(place.dataset.start), Number(place.dataset.end));
    });
}

function activateRegexTool() {
    runRegex();
    elements.regexPattern.focus();
}

function regexFlags() {
    const pressed = elements.regexFlags.querySelectorAll('[aria-pressed="true"]');
    return [...pressed].map((button) => button.dataset.flag).join('');
}

function setRegexFlags(flags) {
    for (const button of elements.regexFlags.children) {
        button.setAttribute('aria-pressed', String(flags.includes(button.dataset.flag)));
    }
}

// `/…/gi` as it stands in source code; `/usr/bin/` is a path.
function regexLiteral(text) {
    const [, pattern, flags] = /^\s*\/(.+)\/([dgimsuvy]*)\s*$/s.exec(text) ?? [];
    return pattern && (flags || /[\\^$*+?()[\]{}|]/.test(pattern)) ? { pattern, flags } : null;
}

function stopRegex() {
    const { regex } = state;
    clearTimeout(regex.deadline);
    regex.deadline = null;
    regex.outdated = false;
    if (!regex.worker) return;
    regex.worker.onmessage = null;
    regex.worker.terminate();
    regex.worker = null;
}

function startRegexWorker() {
    const url = URL.createObjectURL(new Blob([`(${regexWorker})()`], { type: 'text/javascript' }));
    const worker = new Worker(url);
    worker.onmessage = ({ data }) => {
        const { regex } = state;
        clearTimeout(regex.deadline);
        regex.deadline = null;
        if (regex.outdated) runRegex();
        else showRegex(data);
    };
    worker.onerror = (event) => {
        stopRegex();
        showRegex({ error: t("Couldn't run it: {reason}", { reason: event.message ?? '' }) });
    };
    URL.revokeObjectURL(url);
    return worker;
}

function runRegex() {
    const { regex } = state;
    clearTimeout(regex.timer);
    // Still on an older question: its answer, or the end of the wait, starts this one.
    regex.outdated = Boolean(regex.deadline);
    if (regex.outdated) {
        regex.timer = setTimeout(() => {
            stopRegex();
            runRegex();
        }, regexRestartWait);
        return;
    }
    const pattern = elements.regexPattern.value;
    const flags = regexFlags();
    const text = elements.regexText.value;
    wrapUnlessHuge(elements.regexText);
    elements.regexTextMeta.textContent = text ? formatCount(text.length, 'character') : '';
    try {
        new RegExp(pattern, flags);
    } catch (err) {
        // Chrome: "Invalid regular expression: /(/g: Unterminated group".
        const reason = err.message.split(': ').at(-1);
        showRegex({ error: capitalize(say(reason)) });
        return;
    }
    if (!pattern || !text) {
        showRegex({});
        return;
    }
    elements.regexError.hidden = true;
    const replacing = regex.mode === 'replace';
    const escapes = { n: '\n', t: '\t', r: '\r', '\\': '\\' };
    const replacement = elements.regexReplacement.value.replace(
        /\\([ntr\\])/g,
        (_, name) => escapes[name]
    );
    regex.worker ??= startRegexWorker();
    regex.deadline = setTimeout(() => {
        const { outdated } = regex;
        stopRegex();
        if (outdated) {
            runRegex();
            return;
        }
        showRegex({
            error: t(
                'Stopped after {count} s: this pattern has too many ways to try on this text. A repeat inside a repeat, like (a+)+, does that.',
                { count: regexSeconds }
            ),
        });
    }, regexSeconds * 1000);
    regex.worker.postMessage({
        pattern,
        flags,
        text,
        replacement: replacing ? replacement : null,
        rowLimit: replacing ? 0 : regexRowLimit,
        markLimit: text.length > regexMarkedText ? 0 : regexMarkLimit,
    });
}

function showRegex({ error = '', count, rows = [], marks = [], result = null }) {
    const replacing = state.regex.mode === 'replace';
    markMatches(marks);
    elements.regexTitle.textContent = replacing ? t('Result') : t('Matches');
    elements.regexError.textContent = error;
    elements.regexError.hidden = !error;
    elements.regexMeta.textContent = count === undefined ? '' : matchCount(count);
    elements.regexOutput.value = result ?? '';
    elements.regexOutput.hidden = result === null;
    elements.regexActions.hidden = !result;
    elements.regexMatches.hidden = !rows.length;
    elements.regexHelp.hidden = result !== null || rows.length > 0;
    elements.regexMatches.scrollTop = 0;
    const marked = marks.length / 2;
    elements.regexMore.textContent = [
        rows.length < count &&
            t('Only the first {count} are listed', { count: rows.length.toLocaleString(lang) }),
        marked < count &&
            (marked
                ? t('only the first {count} are marked', { count: marked.toLocaleString(lang) })
                : t('none are marked in a text this long')),
    ]
        .filter(Boolean)
        .join(' · ');
    elements.regexMore.hidden = !elements.regexMore.textContent;
    const text = elements.regexText.value;
    const names = groupNames(elements.regexPattern.value, regexFlags().includes('v'));
    const value = ([start, end]) =>
        start === end ? `<span class="more">${t('empty')}</span>` : clipped(text.slice(start, end));
    const copy = (label, [start, end]) =>
        `<button class="icon-btn" type="button" title="${escapeAttr(t('Copy {name}', { name: label }))}" data-copy-text="${escapeAttr(text.slice(start, end))}"><svg class="i"><use href="#i-copy" /></svg></button>`;
    elements.regexList.innerHTML = rows
        .map(({ start, end, line, column, groups }) => {
            const place = `${line}:${column}`;
            const title = escapeAttr(t('Go to line {line}, column {column}', { line, column }));
            const own = `<li><button class="k" type="button" data-start="${start}" data-end="${end}" title="${title}">${place}</button><span class="v">${value([start, end])}</span>${copy(place, [start, end])}</li>`;
            const parts = groups.map((group, index) => {
                const name = names[index] ?? `$${index + 1}`;
                const shown = group
                    ? value(group)
                    : `<span class="more">${t('not part of this match')}</span>`;
                return `<li class="part"><span class="k">${escapeHTML(name)}</span><span class="v">${shown}</span>${group ? copy(name, group) : ''}</li>`;
            });
            return own + parts.join('');
        })
        .join('');
}

function matchCount(count) {
    if (!count) return t('No matches');
    return count === 1
        ? t('{count} match', { count })
        : t('{count} matches', { count: count.toLocaleString(lang) });
}

/** The start of a long value, as HTML, with how much more there is. */
function clipped(text) {
    const rest = text.length - kvPreviewLimit;
    if (rest <= 0) return escapeHTML(text);
    return `${escapeHTML(text.slice(0, kvPreviewLimit))}<span class="more">${t('… {count} more characters', { count: rest.toLocaleString(lang) })}</span>`;
}

/** The name of each group in the order they open, undefined for one that has none. */
function groupNames(pattern, nested) {
    const names = [];
    let classes = 0;
    for (const [token, name] of pattern.matchAll(/\\.|\(\?<([^=!>][^>]*)>|\((?!\?)|[[\]]/gs)) {
        if (token === '[') classes = nested ? classes + 1 : 1;
        else if (token === ']') classes = Math.max(0, classes - 1);
        else if (token[0] === '(' && !classes) names.push(name);
    }
    return names;
}

// A textarea has no ranges to paint, so they are painted on a copy of its text behind it.
function markMatches(marks) {
    if (!CSS.highlights) return;
    const layer = elements.regexMarks;
    if (marks.length) {
        replaceText(layer, `${elements.regexText.value}\n`);
        layer.classList.toggle('one-line', elements.regexText.classList.contains('one-line'));
        layer.scrollTop = elements.regexText.scrollTop;
        layer.scrollLeft = elements.regexText.scrollLeft;
    } else if (elements.regexText.value.length > regexMarkedText) layer.textContent = '';
    const odd = new Highlight();
    const even = new Highlight();
    const place = placesIn(layer);
    for (let i = 0; i < marks.length; i += 2) {
        const [startContainer, startOffset] = place(marks[i]);
        const [endContainer, endOffset] = place(marks[i + 1]);
        const range = new StaticRange({ startContainer, startOffset, endContainer, endOffset });
        (i % 4 ? even : odd).add(range);
    }
    CSS.highlights.set('match-odd', odd);
    CSS.highlights.set('match-even', even);
}

/** Finds the text node of a place in the layer's text, and where in it, for places in order. */
function placesIn(layer) {
    let node = layer.firstChild;
    let before = 0;
    return (at) => {
        while (at - before > node.length) {
            before += node.length;
            node = node.nextSibling;
        }
        return [node, at - before];
    };
}

/** Only what differs: a browser lays all of a new text out again, but not all of an edited one. */
function replaceText(layer, text) {
    const old = layer.textContent;
    const most = Math.min(old.length, text.length);
    let start = 0;
    while (start < most && old[start] === text[start]) start += 1;
    let tail = 0;
    while (tail < most - start && old.at(-1 - tail) === text.at(-1 - tail)) tail += 1;
    const removed = old.length - start - tail;
    const added = text.slice(start, text.length - tail);
    if (!removed && !added) return;
    const [node, at] = old ? placesIn(layer)(start) : [];
    if (node?.length >= at + removed && added.length < 500) node.replaceData(at, removed, added);
    else layer.replaceChildren(...text.match(/[^]{1,500}(?:\s|$)|[^]{1,500}/gu));
}

function goToMatch(start, end) {
    const field = elements.regexText;
    const layer = elements.regexMarks;
    const marked = layer.textContent.length > end;
    if (marked) {
        const place = placesIn(layer);
        const range = new Range();
        range.setStart(...place(start));
        range.setEnd(...place(end));
        const { top } = range.getBoundingClientRect();
        const box = field.getBoundingClientRect();
        if (top < box.top || top > box.bottom - 24) {
            field.scrollTop += top - box.top - box.height / 3;
        }
    }
    field.focus({ preventScroll: marked });
    field.setSelectionRange(start, end);
}

// JSON Path
const jsonPathSample = {
    path: '$.store.book[?@.price < 10].title',
    json: {
        store: {
            book: [
                { title: 'Sayings of the Century', author: 'Nigel Rees', price: 8.95 },
                { title: 'Sword of Honour', author: 'Evelyn Waugh', price: 12.99 },
                {
                    title: 'Moby Dick',
                    author: 'Herman Melville',
                    isbn: '0-553-21311-3',
                    price: 8.99,
                },
            ],
            bicycle: { colour: 'red', price: 399 },
        },
    },
};

function bindJsonPath() {
    const { jsonPath } = state;
    elements.jsonPath.addEventListener('input', () => {
        clearTimeout(jsonPath.timer);
        jsonPath.timer = setTimeout(runJsonPath, 100);
    });
    elements.jsonPathInput.addEventListener('input', () => {
        clearTimeout(jsonPath.timer);
        jsonPath.timer = setTimeout(runJsonPath, 200);
    });
    bindChoice(elements.jsonPathShow, ({ show }) => {
        jsonPath.paths = show === 'paths';
        runJsonPath();
    });
    bindFileDrop(elements.jsonPathInput, async ([file]) => {
        elements.jsonPathInput.value = await file.text();
        runJsonPath();
    });
    elements.jsonPathSample.addEventListener('click', () => {
        elements.jsonPath.value = jsonPathSample.path;
        elements.jsonPathInput.value = JSON.stringify(jsonPathSample.json, null, 2);
        runJsonPath();
        elements.jsonPath.focus();
    });
    elements.jsonPathClear.addEventListener('click', () => {
        elements.jsonPathInput.value = '';
        runJsonPath();
        elements.jsonPathInput.focus();
    });
}

function activateJsonPathTool() {
    runJsonPath();
    elements[elements.jsonPathInput.value ? 'jsonPath' : 'jsonPathInput'].focus();
}

function runJsonPath() {
    if (!state.wasmReady) return;
    clearTimeout(state.jsonPath.timer);
    const json = elements.jsonPathInput.value;
    const path = elements.jsonPath.value;
    elements.jsonPathInputMeta.textContent = json ? formatBytes(utf8ToBytes(json).length) : '';
    let picked = null;
    let error = '';
    if (json.trim() && path.trim()) {
        try {
            picked = query_json(json, path, state.jsonPath.paths);
        } catch (err) {
            // Only what is wrong with the document says a line.
            const reason = say(err);
            const inJson = / at line \d+ column \d+$/.test(String(err));
            error = inJson ? t('In the JSON: {reason}', { reason }) : reason;
        }
    }
    elements.jsonPathError.textContent = error;
    elements.jsonPathError.hidden = !error;
    elements.jsonPathOutput.value = picked?.text ?? '';
    elements.jsonPathOutput.hidden = !picked?.count;
    elements.jsonPathHelp.hidden = Boolean(picked?.count);
    elements.jsonPathMeta.textContent = !picked
        ? ''
        : picked.shown < picked.count
          ? t('the first {shown} of {count} matches', {
                shown: picked.shown.toLocaleString(lang),
                count: picked.count.toLocaleString(lang),
            })
          : matchCount(picked.count);
}

// Colour
const contrastRules = [
    [
        t('Text'),
        [
            ['AA', 4.5],
            ['AAA', 7],
        ],
    ],
    [
        t('Large text'),
        [
            ['AA', 3],
            ['AAA', 4.5],
        ],
        t('24 px, or 18.7 px bold'),
    ],
    [t('Icons and borders'), [['AA', 3]]],
];

function bindColor() {
    elements.colorInput.addEventListener('input', runColor);
    elements.colorBack.addEventListener('input', runColor);
    elements.colorPicker.addEventListener('input', () => {
        elements.colorInput.value = elements.colorPicker.value;
        runColor();
    });
    elements.colorBackPicker.addEventListener('input', () => {
        elements.colorBack.value = elements.colorBackPicker.value;
        runColor();
    });
    elements.colorSwap.addEventListener('click', () => {
        const { colorInput, colorBack } = elements;
        [colorInput.value, colorBack.value] = [colorBack.value, colorInput.value];
        runColor();
    });
}

function activateColorTool() {
    runColor();
    elements.colorInput.focus();
}

function runColor() {
    if (!state.wasmReady) return;
    clearTimeout(state.colorTimer);
    const read = (input) => {
        let reading = null;
        let error = '';
        try {
            reading = read_color(input.value);
        } catch (err) {
            error = say(err);
        }
        input.setAttribute('aria-invalid', String(Boolean(error && input.value.trim())));
        return { reading, error };
    };
    const { reading, error } = read(elements.colorInput);
    const back = read(elements.colorBack).reading;
    if (!reading) {
        // A colour half typed is not one yet: what the last one showed stays for that long.
        state.colorTimer = setTimeout(() => {
            elements.colorError.textContent = error;
            elements.colorError.hidden = !elements.colorInput.value.trim();
        }, 600);
        return;
    }
    elements.colorError.hidden = true;
    elements.colorPicker.value = reading.hex;
    elements.colorClipped.hidden = !reading.clipped;
    elements.colorNotations.innerHTML = reading.notations
        .map(([name, text]) => renderKvRow(name, text))
        .join('');
    renderShades(reading.shades);
    if (back) renderContrast(reading, back);
}

function renderContrast(reading, back) {
    const [[, text]] = reading.notations;
    const [[, behind]] = back.notations;
    const ratio = color_contrast(text, behind);
    elements.colorBackPicker.value = back.hex;
    elements.colorSample.style.color = text;
    elements.colorSample.style.background = behind;
    // Rounded down: 4.499 is not the 4.5 a rule asks for.
    elements.colorRatio.textContent = `${(Math.floor(ratio * 100) / 100).toFixed(2)} : 1`;
    elements.colorRules.innerHTML = contrastRules
        .map(([name, levels, note]) => {
            const answers = levels.map(([level, least]) => {
                const passes = ratio >= least;
                const words = passes
                    ? t('{level} passes', { level })
                    : t('{level} fails', { level });
                return `<span class="${passes ? 'ok' : 'bad'}" title="${least} : 1"><svg class="i" aria-hidden="true"><use href="#i-${passes ? 'check' : 'clear'}" /></svg>${words}</span>`;
            });
            const sub = note ? `<small>${note}</small>` : '';
            return `<li><span class="k">${name}${sub}</span><span class="v">${answers.join('')}</span></li>`;
        })
        .join('');
}

function renderShades(shades) {
    elements.colorShades.replaceChildren(
        ...shades.map(({ step, hex, own }) => {
            const button = document.createElement('button');
            button.type = 'button';
            button.dataset.copyText = hex;
            button.title = own ? t('The colour itself') : t('Copy {name}', { name: hex });
            button.classList.toggle('own', own);
            button.style.background = hex;
            button.style.color =
                color_contrast('#fff', hex) > color_contrast('#000', hex) ? '#fff' : '#000';
            const name = document.createElement('b');
            name.textContent = step;
            button.append(name, hex);
            return button;
        })
    );
}

// cURL to Code
const curlSample = `curl https://api.example.com/v1/users?notify=true \\
  -H 'Authorization: Bearer 3f9a1c' \\
  -H 'Content-Type: application/json' \\
  -d '{"name": "Ada", "roles": ["admin", "editor"]}'`;

function bindCurl() {
    elements.curlInput.addEventListener('input', () => {
        clearTimeout(state.curlTimer);
        state.curlTimer = setTimeout(runCurl, elements.curlInput.value.length > 100_000 ? 200 : 0);
    });
    elements.curlLanguage.addEventListener('change', runCurl);
    bindFileDrop(elements.curlInput, async ([file]) => {
        elements.curlInput.value = await file.text();
        runCurl();
    });
    elements.curlSample.addEventListener('click', () => {
        elements.curlInput.value = curlSample;
        runCurl();
    });
    elements.curlClear.addEventListener('click', () => {
        elements.curlInput.value = '';
        runCurl();
        elements.curlInput.focus();
    });
}

function activateCurlTool() {
    runCurl();
    elements.curlInput.focus();
}

function runCurl() {
    if (!state.wasmReady) return;
    clearTimeout(state.curlTimer);
    const command = elements.curlInput.value;
    wrapUnlessHuge(elements.curlInput);
    let converted = { code: '', notes: [] };
    let error = '';
    if (command.trim()) {
        try {
            converted = convert_curl(command, elements.curlLanguage.value);
        } catch (err) {
            error = say(err);
        }
    }
    elements.curlError.textContent = error;
    elements.curlError.hidden = !error;
    elements.curlEmpty.hidden = Boolean(converted.code);
    elements.curlOutput.hidden = !converted.code;
    elements.curlOutput.value = converted.code;
    elements.curlNotes.hidden = !converted.notes.length;
    elements.curlNotes.innerHTML = converted.notes
        .map(
            (note) =>
                `<p class="bar-note"><svg class="i" aria-hidden="true"><use href="#i-alert" /></svg><span>${escapeHTML(say(note))}</span></p>`
        )
        .join('');
}

// SSL Inspector: parse PEM certificates as they are pasted, one block of fields per certificate.
function activateCertTool() {
    runCertInspector();
}

function scheduleCertInspector() {
    clearTimeout(state.certTimer);
    state.certTimer = setTimeout(runCertInspector, 200);
}

function runCertInspector() {
    if (!isCertTool(state.currentTool) || !state.wasmReady) return;
    const text = elements.certInput.value.trim();
    elements.certSummary.textContent = '';
    if (!text) {
        elements.certResults.innerHTML = `<div class="empty"><strong>${t('Paste a certificate or a whole chain')}</strong><span>${t('PEM, as many blocks as you like · or try the sample chain')}</span></div>`;
        return;
    }
    try {
        const list = inspect_certificates(text);
        elements.certSummary.textContent = formatCount(list.length, 'certificate');
        elements.certResults.innerHTML = list.map((entry) => renderCertBlock(entry, list)).join('');
    } catch (err) {
        elements.certResults.innerHTML = `<p class="notice">${escapeHTML(say(err))}</p>`;
    }
}

function renderCertBlock(entry, list) {
    const role = describeCertRole(entry, list);
    const validity = formatValiditySummary(entry);
    const fingerprints = entry.fingerprints || {};
    const basic = entry.basicConstraints;
    const rows = [
        [t('Subject'), entry.subject],
        [t('Issuer'), entry.issuer],
        [t('Valid from'), entry.notBefore],
        [t('Valid until'), entry.notAfter],
        [t('Alt names'), (entry.subjectAltNames || []).join(', ')],
        [t('Key usage'), (entry.keyUsage || []).join(', ')],
        [t('Extended usage'), (entry.extendedKeyUsage || []).join(', ')],
        [
            t('Constraints'),
            basic &&
                [
                    basic.ca ? 'CA' : t('End entity'),
                    basic.pathLen != null && t('path length {length}', { length: basic.pathLen }),
                ]
                    .filter(Boolean)
                    .join(' · '),
        ],
        [
            t('Public key'),
            `${entry.publicKeyAlgorithm || ''} · ${t('{count} bits', { count: entry.publicKeyBits || 0 })}`,
        ],
        [t('Signature'), entry.signatureAlgorithm],
        [t('Serial'), entry.serialHex],
        [t('Subject key ID'), entry.subjectKeyId],
        [t('Authority key ID'), entry.authorityKeyId],
        ['SHA-256', fingerprints.sha256],
        ['SHA-1', fingerprints.sha1],
        ['SPKI SHA-256', fingerprints.spkiSha256],
    ]
        .filter(([, value]) => value)
        .map(([label, value]) => renderKvRow(label, value))
        .join('');
    const name = entry.subjectCommonName || entry.subject || t('Unnamed certificate');
    return `<div class="cert-head"><h3>${escapeHTML(name)}</h3><span class="meta">${escapeHTML(role)} · #${entry.position || 0}</span><span class="chip${validity.expired ? ' danger' : ''}">${escapeHTML(validity.label)}</span></div><ul class="kv">${rows}</ul>`;
}

function describeCertRole(entry, list) {
    const isIssuer = list?.some?.((item) => item.issuerPosition === entry.position);
    if (entry.isSelfSigned) return t('Root');
    if (!isIssuer) return t('Leaf');
    return t('Intermediate');
}

function formatValiditySummary(entry) {
    if (entry.isExpired) return { label: t('Expired'), expired: true };
    if (typeof entry.daysValidFromNow === 'number') {
        return {
            label: t('Expires in {days}', { days: formatCount(entry.daysValidFromNow, 'day') }),
            expired: false,
        };
    }
    return { label: t('Valid'), expired: false };
}

// Random: the bar picks the characters; the sheet holds the rules only some picks need.
function activateRandomTool() {
    renderRandomOptions();
    if (state.random.results.length) renderRandomResults();
    else runRandomGenerator();
}

function renderSymbolButtons() {
    elements.randomSymbolToggles.innerHTML = specialCharacters
        .map(
            (symbol) =>
                `<button type="button" data-symbol="${escapeAttr(symbol)}" aria-pressed="${state.random.symbols.has(symbol)}">${escapeHTML(symbol)}</button>`
        )
        .join('');
}

function randomSets() {
    return {
        digits: elements.randomIncludeDigits.checked,
        lower: elements.randomIncludeLower.checked,
        upper: elements.randomIncludeUpper.checked,
        symbols: elements.randomIncludeSymbols.checked && state.random.symbols.size > 0,
    };
}

// Minimums only mean something with two kinds or more; leading zeros and a range only for
// strings of digits.
function renderRandomOptions() {
    const sets = randomSets();
    const kinds = Object.values(sets).filter(Boolean).length;
    const digitsOnly = sets.digits && kinds === 1;
    elements.randomSymbolsGroup.hidden = !elements.randomIncludeSymbols.checked;
    elements.randomMinimums.hidden = kinds < 2;
    elements.randomMinDigitsRow.hidden = !sets.digits;
    elements.randomMinLowerRow.hidden = !sets.lower;
    elements.randomMinUpperRow.hidden = !sets.upper;
    elements.randomMinSymbolsRow.hidden = !sets.symbols;
    elements.randomDigitOptions.hidden = !digitsOnly;
    elements.randomDigitRangeRow.hidden = !digitsOnly || elements.randomAllowZero.checked;
}

function scheduleRandom() {
    renderRandomOptions();
    clearTimeout(state.random.timer);
    state.random.timer = setTimeout(runRandomGenerator, 150);
}

function handleRandomSymbolToggle(event) {
    const button = event.target.closest('button[data-symbol]');
    if (!button) return;
    const symbol = button.dataset.symbol;
    const on = !state.random.symbols.has(symbol);
    if (on) state.random.symbols.add(symbol);
    else state.random.symbols.delete(symbol);
    button.setAttribute('aria-pressed', String(on));
    scheduleRandom();
}

function runRandomGenerator() {
    if (!isRandomTool(state.currentTool) || !state.wasmReady) return;
    const length = readNumber(elements.randomLength, 1, 2048);
    const count = readNumber(elements.randomCount, 1, 256);
    const sets = randomSets();
    const kinds = Object.values(sets).filter(Boolean).length;
    const digitsOnly = sets.digits && kinds === 1;
    const atLeast = (input, on) => (kinds > 1 && on ? readNumber(input, 0, length) : 0);
    const low = elements.randomDigitMin.value.trim();
    const high = elements.randomDigitMax.value.trim();
    const ranged = digitsOnly && !elements.randomAllowZero.checked && (low || high);
    try {
        if (!kinds) throw new Error(t('Pick at least one kind of character'));
        if (ranged && !(low && high)) throw new Error(t('Give both ends of the range'));
        const list = ranged
            ? random_numeric_range_sequences(count, low, high, length)
            : random_number_sequences(
                  length,
                  count,
                  !digitsOnly || elements.randomAllowZero.checked,
                  sets.digits ? digitCharacters : '',
                  sets.lower,
                  sets.upper,
                  sets.symbols ? [...state.random.symbols].join('') : '',
                  sanitizeRandomExclude(elements.randomExclude.value),
                  atLeast(elements.randomMinDigits, sets.digits),
                  atLeast(elements.randomMinLower, sets.lower),
                  atLeast(elements.randomMinUpper, sets.upper),
                  atLeast(elements.randomMinSymbols, sets.symbols)
              );
        state.random.results = Array.from(list || [], String);
        state.random.meta = ranged
            ? t('numbers from {low} to {high}', { low, high })
            : t('{characters} each', { characters: formatCount(length, 'character') });
        elements.randomError.hidden = true;
    } catch (err) {
        state.random.results = [];
        elements.randomError.textContent = say(err);
        elements.randomError.hidden = false;
    }
    renderRandomResults();
}

function renderRandomResults() {
    const list = state.random.results;
    elements.randomMeta.textContent = list.length
        ? `${formatCount(list.length, 'string')} · ${state.random.meta}`
        : '';
    elements.randomCopyAll.hidden = !list.length;
    elements.randomResults.innerHTML = list
        .map(
            (value) =>
                `<li><span class="v">${escapeHTML(value)}</span><button class="icon-btn" type="button" title="${t('Copy')}" data-copy-text="${escapeAttr(value)}"><svg class="i"><use href="#i-copy" /></svg></button></li>`
        )
        .join('');
}

// ASCII Art: drawing takes no time, so the art follows every keystroke and option.
function activateAsciiTool() {
    if (!state.wasmReady) return;
    if (!elements.asciiFont.options.length) {
        const fonts = list_ascii_fonts();
        elements.asciiFont.innerHTML = (Array.isArray(fonts) ? fonts : ['standard'])
            .map((name) => `<option>${escapeHTML(name)}</option>`)
            .join('');
        elements.asciiFont.value = 'standard';
    }
    runAsciiGenerator();
}

function setAsciiAlign(align) {
    state.ascii.align = align;
    [
        [elements.asciiAlignLeft, 'left'],
        [elements.asciiAlignCenter, 'center'],
        [elements.asciiAlignRight, 'right'],
    ].forEach(([button, value]) => button.setAttribute('aria-pressed', String(value === align)));
    runAsciiGenerator();
}

function scheduleAscii() {
    clearTimeout(state.ascii.timer);
    state.ascii.timer = setTimeout(runAsciiGenerator, 120);
}

function runAsciiGenerator() {
    if (!isAsciiTool(state.currentTool) || !state.wasmReady || !elements.asciiFont.value) return;
    clearTimeout(state.ascii.timer);
    const text = elements.asciiInput.value;
    let art = '';
    try {
        art = text.trim()
            ? generate_ascii_art(
                  text,
                  elements.asciiFont.value,
                  readNumber(elements.asciiWidth, 10, 120),
                  state.ascii.align
              )
            : '';
        elements.asciiError.hidden = true;
    } catch (err) {
        elements.asciiError.textContent = say(err);
        elements.asciiError.hidden = false;
    }
    elements.asciiOutput.textContent = art;
    const lines = art ? art.split('\n') : [];
    elements.asciiMeta.textContent = lines.length
        ? `${formatCount(lines.length, 'line')} · ${formatCount(Math.max(...lines.map((line) => line.length)), 'column')}`
        : '';
}

function handleAsciiDownload() {
    const art = elements.asciiOutput.textContent;
    if (art) saveFile(new Blob([art], { type: 'text/plain;charset=utf-8' }), 'ascii-art.txt');
}

// QR Code and QR Parse share a tool set; each opens its own workspace.
function activateQrTool() {
    if (state.currentTool === 'generator-qr-parse') {
        renderQrParseResults();
        return;
    }
    renderQrMode();
    runQr();
}

function setQrMode(mode) {
    state.qr.mode = mode;
    renderQrMode();
    runQr();
}

function renderQrMode() {
    const { mode } = state.qr;
    [
        [elements.qrModeOtp, 'otp'],
        [elements.qrModeWifi, 'wifi'],
        [elements.qrModeCustom, 'custom'],
    ].forEach(([button, value]) => button.setAttribute('aria-pressed', String(value === mode)));
    elements.qrContentLabel.textContent = qrContentLabels[mode];
    elements.qrFields.hidden = mode === 'custom';
    elements.qrFields.querySelectorAll('[data-mode]').forEach((list) => {
        list.hidden = list.dataset.mode !== mode;
    });
    elements.qrCustomString.hidden = mode !== 'custom';
    elements.qrWifiPassRow.hidden = elements.qrWifiType.value === 'nopass';
}

function scheduleQr() {
    clearTimeout(state.qr.timer);
    state.qr.timer = setTimeout(runQr, 150);
}

// The one field each kind of code can't do without.
function qrMissing() {
    const { mode } = state.qr;
    if (mode === 'otp' && !elements.qrOtpSecret.value.trim())
        return t('Enter the secret to encode');
    if (mode === 'wifi' && !elements.qrWifiSsid.value.trim()) return t('Enter the network name');
    if (mode === 'custom' && !elements.qrCustomString.value) return t('Type the text to encode');
    return '';
}

function buildQrPayload() {
    return {
        otpAccount: elements.qrOtpAccount.value,
        otpSecret: elements.qrOtpSecret.value,
        otpIssuer: elements.qrOtpIssuer.value,
        otpAlgorithm: elements.qrOtpAlgorithm.value,
        otpPeriod: readNumber(elements.qrOtpPeriod, 1, 300),
        otpDigits: readNumber(elements.qrOtpDigits, 4, 10),
        wifiType: elements.qrWifiType.value,
        wifiSsid: elements.qrWifiSsid.value,
        wifiPass: elements.qrWifiPass.value,
        customString: elements.qrCustomString.value,
        // Every kind honours the level: an authenticator code is scanned off screens too.
        qrEcc: elements.qrEccLevel.value,
        qrDark: elements.qrDark.value,
        qrCorners: elements.qrCorners.value,
        qrLight: elements.qrLight.value,
        qrLogo: state.qr.logo?.bytes,
        qrLogoSize: Number(elements.qrLogoSize.value) / 100,
    };
}

const qrDefaultStyle = { dark: '#000000', corners: '#000000', light: '#ffffff' };

function qrStyled() {
    return (
        Boolean(state.qr.logo) ||
        elements.qrDark.value !== qrDefaultStyle.dark ||
        elements.qrCorners.value !== qrDefaultStyle.corners ||
        elements.qrLight.value !== qrDefaultStyle.light
    );
}

function renderQrStyle() {
    const logo = state.qr.logo;
    elements.qrLogoChoose.textContent = logo ? t('Change image') : t('Choose image');
    elements.qrLogoChoose.title = logo ? logo.name : '';
    elements.qrLogoRemove.hidden = !logo;
    elements.qrLogoSizeRow.hidden = !logo;
    elements.qrStyleReset.hidden = !qrStyled();
}

function resetQrStyle() {
    elements.qrDark.value = qrDefaultStyle.dark;
    elements.qrCorners.value = qrDefaultStyle.corners;
    elements.qrLight.value = qrDefaultStyle.light;
    state.qr.cornersLinked = true;
    state.qr.logo = null;
    renderQrStyle();
    runQr();
    elements.qrLogoChoose.focus();
}

async function rasterizeLogo(file) {
    const url = URL.createObjectURL(file);
    try {
        const img = new Image();
        img.src = url;
        await img.decode();
        const w = img.naturalWidth || 512;
        const h = img.naturalHeight || 512;
        const scale = Math.min(1, 512 / Math.max(w, h));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(w * scale));
        canvas.height = Math.max(1, Math.round(h * scale));
        canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
        const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
        return new Uint8Array(await blob.arrayBuffer());
    } finally {
        URL.revokeObjectURL(url);
    }
}

async function setQrLogo(file) {
    try {
        state.qr.logo = { name: file.name, bytes: await rasterizeLogo(file) };
    } catch {
        elements.qrError.textContent = t(
            "Couldn't read {name} as an image. Choose a PNG, JPG, WebP or SVG.",
            { name: file.name }
        );
        elements.qrError.hidden = false;
        return;
    }
    elements.qrEccLevel.value = 'H';
    renderQrStyle();
    runQr();
}

function renderQrVerdict(result) {
    const verdict = elements.qrVerdict;
    verdict.hidden = !qrStyled();
    if (verdict.hidden) return;
    let tone = 'ok';
    let text = t('Reads back as the encoded text');
    if (!result.readsBack) {
        tone = 'bad';
        if (state.qr.logo && elements.qrEccLevel.value !== 'H') {
            text = t("Doesn't read back. Set error correction to H, or make the logo smaller.");
        } else if (state.qr.logo) {
            text = t("Doesn't read back. Make the logo smaller, or the colours further apart.");
        } else {
            text = t("Doesn't read back. Pick colours further apart.");
        }
    } else if (result.contrast < 3) {
        tone = 'warn';
        text = t(
            'Reads back here, but the colours are close ({ratio}:1), so phone cameras may miss it',
            { ratio: result.contrast.toFixed(1) }
        );
    } else if (result.lightOnDark) {
        tone = 'warn';
        text = t('Reads back here, but some scanner apps skip light-on-dark codes');
    }
    verdict.dataset.tone = tone;
    const icon = tone === 'ok' ? 'i-check' : 'i-alert';
    verdict.innerHTML = `<svg class="i" aria-hidden="true"><use href="#${icon}" /></svg><span>${escapeHTML(text)}</span>`;
}

function runQr() {
    if (state.currentTool !== 'generator-qr' || !state.wasmReady) return;
    clearTimeout(state.qr.timer);
    state.qr.result = null;
    elements.qrError.hidden = true;
    elements.qrDownload.disabled = true;
    elements.qrPayload.hidden = true;
    elements.qrVerdict.hidden = true;
    elements.qrMeta.textContent = '';
    renderQrStyle();
    const missing = qrMissing();
    if (missing) {
        elements.qrPreview.innerHTML = `<div class="empty"><strong>${escapeHTML(missing)}</strong><span>${t('The code appears as you type')}</span></div>`;
        return;
    }
    try {
        const result = normalizeQrResult(
            generate_qr_code(state.qr.mode, elements.qrFormat.value, buildQrPayload())
        );
        state.qr.result = result;
        elements.qrPreview.innerHTML = `<img src="${escapeAttr(result.dataUrl)}" alt="${t('QR code')}" width="${result.width}" height="${result.height}" />`;
        elements.qrMeta.textContent = `${result.format.toUpperCase()} · ${result.width} × ${result.height} · ${t('level {level}', { level: elements.qrEccLevel.value })}`;
        renderQrVerdict(result);
        elements.qrPayload.innerHTML = renderKvRow(t('Encodes'), result.payload);
        elements.qrPayload.hidden = false;
        elements.qrDownload.disabled = false;
    } catch (err) {
        elements.qrPreview.innerHTML = '';
        elements.qrError.textContent = say(err);
        elements.qrError.hidden = false;
    }
}

function downloadQrImage() {
    const result = state.qr.result;
    if (result) saveFile(result.dataUrl, result.downloadName);
}

function addQrParseFiles(files) {
    Promise.all(
        files.map(async (file) => {
            const fileName = file.name || 'image';
            const bytes = new Uint8Array(await file.arrayBuffer());
            if (detectImageMagic(bytes) !== 'avif') return { fileName, bytes };
            // Same as the image converter: wasm can't decode AVIF, the browser can.
            try {
                return { fileName, bytes: await decodeImageInBrowser(bytes, fileName) };
            } catch (err) {
                return { fileName, bytes, decodeError: err.message };
            }
        })
    ).then((loaded) => {
        state.qrParse.files = loaded;
        runQrParse();
    });
}

async function runQrParse() {
    if (state.currentTool !== 'generator-qr-parse' || !state.wasmReady) return;
    const files = state.qrParse.files;
    if (!files.length) return;
    const run = ++state.qrParse.run;
    const slow = files.some((file) => file.bytes.length > 1_000_000);
    state.qrParse.results = files.map(({ fileName }) => ({ fileName, reading: true }));
    elements.qrParseResults.setAttribute('aria-busy', 'true');
    if (slow) renderQrParseResults();
    for (const [idx, file] of files.entries()) {
        if (slow) await nextPaint();
        if (run !== state.qrParse.run) return;
        state.qrParse.results[idx] = readQrFile(file);
        if (slow) renderQrParseResults();
    }
    elements.qrParseResults.removeAttribute('aria-busy');
    renderQrParseResults();
}

function readQrFile({ fileName, bytes, decodeError }) {
    if (decodeError) return { fileName, results: [], error: decodeError };
    if (!bytes.length) return { fileName, results: [], error: t('image is empty') };
    try {
        const results = parse_qr_codes(bytes);
        return { fileName, results: Array.isArray(results) ? results : [] };
    } catch (err) {
        return { fileName, results: [], error: say(err) };
    }
}

// One group per image: its codes as rows, or why there are none.
function renderQrParseResults() {
    const results = state.qrParse.results;
    elements.qrParseDrop.classList.toggle('compact', results.length > 0);
    elements.qrParseResults.innerHTML = results
        .map((entry) => {
            if (entry.reading) {
                return `<h2 class="group-title">${escapeHTML(entry.fileName)} <span class="meta">${t('Reading…')}</span></h2>`;
            }
            const codes = Array.isArray(entry.results) ? entry.results : [];
            const found = entry.error ? '' : formatCount(codes.length, 'QR code');
            const head = `<h2 class="group-title">${escapeHTML(entry.fileName)} <span class="meta">${codes.length || entry.error ? found : t('no QR code found')}</span></h2>`;
            if (entry.error) return `${head}<p class="notice">${escapeHTML(entry.error)}</p>`;
            const rows = codes
                .map((code, index) =>
                    renderKvRow(
                        [
                            `#${index + 1}`,
                            code.version && `v${code.version}`,
                            code.eccLevel && t('level {level}', { level: code.eccLevel }),
                        ]
                            .filter(Boolean)
                            .join(' · '),
                        code.payload
                    )
                )
                .join('');
            return `${head}<ul class="kv">${rows}</ul>`;
        })
        .join('');
}

function normalizeQrResult(result) {
    const base = normalizeMapResult(result);
    const source = Object.keys(base).length ? base : result || {};
    const format = (source.format || source.Format || '').toString();
    return {
        kind: source.kind || source.Kind || '',
        payload: source.payload || source.Payload || '',
        format: format || 'png',
        mime: source.mime || source.Mime || '',
        width: Number(source.width ?? 250) || 250,
        height: Number(source.height ?? 250) || 250,
        dataUrl: source.dataUrl || source.data_url || '',
        dataBase64: source.dataBase64 || source.data_base64 || '',
        downloadName: source.downloadName || source.download_name || `qr-code.${format || 'png'}`,
        readsBack: String(source.readsBack) === 'true',
        contrast: Number(source.contrast) || 0,
        lightOnDark: String(source.lightOnDark) === 'true',
    };
}

// The names ssh-keygen gives, so the files can go straight into ~/.ssh.
const sshKeyTypes = {
    'mldsa87-p384': {
        file: 'id_mldsa87_p384',
        note: t(
            'Needs OpenSSH 10.7 or later on your computer and the server. GitHub and GitLab do not accept it yet (December 2026).'
        ),
    },
    'mldsa44-ed25519': {
        file: 'id_mldsa44_ed25519',
        note: t(
            'Needs OpenSSH 10.6 or later on your computer and the server. GitLab accepts it, GitHub does not yet (December 2026).'
        ),
    },
    'ecdsa-p521': { file: 'id_ecdsa' },
    'ecdsa-p384': { file: 'id_ecdsa' },
};

function activateSshTool() {
    if (!state.ssh.key) runSshGenerator();
}

function runSshGenerator() {
    if (!isSshTool(state.currentTool) || !state.wasmReady) return;
    const type = elements.sshType.value;
    const { note } = sshKeyTypes[type];
    elements.sshNote.textContent = note || '';
    elements.sshNote.hidden = !note;
    try {
        const key = normalizeMapResult(generate_ssh_key(type, elements.sshComment.value.trim()));
        state.ssh.key = { ...key, type };
        elements.sshPublic.value = key.publicKey;
        elements.sshPrivate.value = key.privateKey;
        elements.sshFingerprint.textContent = key.fingerprint;
        setStatus('');
    } catch (err) {
        setStatus(say(err), true);
    }
}

function saveSshKey(part) {
    const key = state.ssh.key;
    if (!key) return;
    const base = sshKeyTypes[key.type].file;
    const text = part === 'public' ? key.publicKey : key.privateKey;
    // Chrome appends .txt to an extensionless text/plain download (id_ecdsa.txt).
    saveFile(
        new Blob([`${text}\n`], { type: 'application/octet-stream' }),
        part === 'public' ? `${base}.pub` : base
    );
}

function initTimestampControls() {
    if (!elements.timestampZone) return;
    fillZoneSelect(elements.timestampZone);
    elements.timestampZone.title = t('Zone for input that names none, and for the Local column');
}

// Local first (the empty value), then UTC, then every zone the browser knows.
function fillZoneSelect(select) {
    if (!select) return;
    const local = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    const zones =
        typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : [];
    select.innerHTML = [
        `<option value="">${escapeHTML(t('Local · {zone}', { zone: local }))}</option>`,
        '<option value="UTC">UTC</option>',
        ...zones
            .filter((zone) => zone !== 'UTC')
            .map((zone) => `<option>${escapeHTML(zone)}</option>`),
    ].join('');
}

function renderTimestampFormats() {
    if (!elements.timestampFormat) return;
    const selected = elements.timestampFormat.value || 'auto';
    const groups = new Map();
    (timestamp_formats() || []).forEach(({ id, group, label }) => {
        if (!groups.has(group)) groups.set(group, []);
        groups
            .get(group)
            .push(`<option value="${escapeAttr(id)}">${escapeHTML(say(label))}</option>`);
    });
    elements.timestampFormat.innerHTML = [
        `<option value="auto">${t('Auto')}</option>`,
        ...Array.from(
            groups,
            ([group, options]) =>
                `<optgroup label="${escapeAttr(say(group))}">${options.join('')}</optgroup>`
        ),
        `<option value="custom">${t('Custom…')}</option>`,
    ].join('');
    elements.timestampFormat.value = selected;
}

function timestampZone() {
    return zoneOf(elements.timestampZone);
}

function zoneOf(select) {
    return select?.value || Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
}

// Seconds east of UTC that `zone` keeps at the instant `ms`.
function zoneOffsetAt(zone, ms) {
    const parts = new Intl.DateTimeFormat('en-US', {
        timeZone: zone,
        hourCycle: 'h23',
        year: 'numeric',
        month: 'numeric',
        day: 'numeric',
        hour: 'numeric',
        minute: 'numeric',
        second: 'numeric',
        era: 'short',
    }).formatToParts(new Date(ms));
    const part = (type) => Number(parts.find((p) => p.type === type)?.value || 0);
    const year =
        parts.find((p) => p.type === 'era')?.value === 'BC' ? 1 - part('year') : part('year');
    const wall = new Date(0);
    wall.setUTCFullYear(year, part('month') - 1, part('day'));
    wall.setUTCHours(part('hour'), part('minute'), part('second'), 0);
    return Math.round((wall.getTime() - Math.floor(ms / 1000) * 1000) / 1000);
}

// The instant whose local time in `zone` is `wall` (ms, counted as if it were UTC).
// Around a daylight-saving change the zone keeps one of the offsets it has a day
// either side; a repeated hour fits both and, as in Temporal, the earlier instant
// (the larger offset) wins. `shift` is the offset the wall time was converted with;
// `later` is the repeated hour's second instant, for cron jobs that run in both.
function placeWallTime(zone, wall) {
    if (zone === 'UTC') return { ms: wall, offset: 0, shift: 0, skipped: false, later: null };
    const day = 86_400_000;
    const offsets = [zoneOffsetAt(zone, wall - day), zoneOffsetAt(zone, wall + day)];
    const fits = offsets.filter((guess) => zoneOffsetAt(zone, wall - guess * 1000) === guess);
    if (fits.length) {
        const offset = Math.max(...fits);
        const least = Math.min(...fits);
        const later = least === offset ? null : wall - least * 1000;
        return { ms: wall - offset * 1000, offset, shift: offset, skipped: false, later };
    }
    // A skipped hour (02:30 when clocks jump 02:00 → 03:00) has no instant; like
    // Temporal, read it with the offset from before the jump, which lands as far past
    // the jump as it was into it.
    const shift = Math.min(...offsets);
    const ms = wall - shift * 1000;
    return { ms, offset: zoneOffsetAt(zone, ms), shift, skipped: true, later: null };
}

// The first instant in (lo, hi] that keeps hi's offset: where the clocks jumped.
function zoneJump(zone, lo, hi) {
    const after = zoneOffsetAt(zone, hi);
    while (hi - lo > 1000) {
        const mid = lo + Math.floor((hi - lo) / 2000) * 1000;
        if (zoneOffsetAt(zone, mid) === after) hi = mid;
        else lo = mid;
    }
    return hi;
}

function formatOffset(seconds) {
    const sign = seconds < 0 ? '−' : '+';
    const abs = Math.abs(seconds);
    const hh = String(Math.floor(abs / 3600)).padStart(2, '0');
    const mm = String(Math.floor((abs % 3600) / 60)).padStart(2, '0');
    return `UTC${sign}${hh}:${mm}`;
}

function loadTimestampPatterns() {
    try {
        const saved = JSON.parse(localStorage.getItem(timestampFormatsKey) || 'null');
        if (Array.isArray(saved)) return saved.map(String);
    } catch {
        // A blocked or corrupt store falls back to the examples.
    }
    return [...timestampDefaultFormats];
}

function saveTimestampPatterns(patterns) {
    try {
        localStorage.setItem(timestampFormatsKey, JSON.stringify(patterns));
    } catch {
        // Storage off (private window, some webviews): the formats last until reload.
    }
}

// Updates rows in place when their number is unchanged, so the ticking clock
// doesn't take focus from a copy button or a pattern being typed.
function renderTimestampRows(list, rows) {
    if (!list) return;
    const copy = (label, value) =>
        `<button class="icon-btn" type="button" title="${escapeAttr(t('Copy {name}', { name: label }))}" data-copy-text="${escapeAttr(value)}"${value ? '' : ' disabled'}><svg class="i"><use href="#i-copy" /></svg></button>`;
    if (list.children.length !== rows.length) {
        list.innerHTML = rows
            .map(
                ([label, value]) =>
                    `<li><span class="k">${escapeHTML(label)}</span><span class="v"></span>${copy(label, value)}</li>`
            )
            .join('');
    }
    rows.forEach(([, value], index) => {
        const li = list.children[index];
        const v = li.querySelector('.v');
        v.textContent = value;
        v.title = value;
        const button = li.querySelector('[data-copy-text]');
        button.dataset.copyText = value;
        button.disabled = !value;
    });
}

function renderTimestampCustom(patterns, results) {
    const list = elements.timestampCustom;
    if (!list) return;
    if (list.children.length !== patterns.length) {
        list.innerHTML = patterns
            .map(
                (pattern, index) => `<li data-index="${index}">
    <input class="input mono" aria-label="${t('Pattern')}" placeholder="%Y-%m-%d" spellcheck="false" value="${escapeAttr(pattern)}" />
    <span class="v"></span>
    <span class="row-actions">
        <button class="icon-btn" type="button" title="${t('Copy')}" data-copy-text=""><svg class="i"><use href="#i-copy" /></svg></button>
        <button class="icon-btn" type="button" title="${t('Remove')}" data-remove><svg class="i"><use href="#i-clear" /></svg></button>
    </span>
</li>`
            )
            .join('');
    }
    patterns.forEach((_, index) => {
        const li = list.children[index];
        const result = results[index] || {};
        const value = result.value ?? '';
        const v = li.querySelector('.v');
        v.textContent = result.error ? say(result.error) : value;
        v.title = v.textContent;
        v.classList.toggle('error', Boolean(result.error));
        const button = li.querySelector('[data-copy-text]');
        button.dataset.copyText = value;
        button.disabled = !value;
    });
}

function relativeWords(ms) {
    const diff = (ms - Date.now()) / 1000;
    const abs = Math.abs(diff);
    const units = [
        ['year', 31_556_952],
        ['month', 2_629_746],
        ['week', 604_800],
        ['day', 86_400],
        ['hour', 3_600],
        ['minute', 60],
    ];
    const [unit, size] = units.find(([, size]) => abs >= size) || ['second', 1];
    return new Intl.RelativeTimeFormat(lang, { numeric: 'auto' }).format(
        Math.round(diff / size),
        unit
    );
}

function runTimestamp() {
    if (!isTimestampTool(state.currentTool) || !state.wasmReady) return;
    const typed = elements.timestampInput?.value.trim() || '';
    // An empty input shows the current time, ticking, until something is typed.
    const input = typed || 'now';
    const format = typed ? elements.timestampFormat?.value || 'auto' : 'auto';
    const pattern = elements.timestampPattern?.value || '';
    const zone = timestampZone();
    const patterns = loadTimestampPatterns();
    let reading;
    try {
        reading = read_timestamp(input, format, pattern);
    } catch (err) {
        stopTimestampTicker();
        showTimestampError(say(err));
        return;
    }
    try {
        let ms = Number(reading.seconds) * 1000;
        let offset = 0;
        // What the wall time was converted with; only a skipped hour shows another offset.
        let shift = 0;
        let skipped = false;
        if (zone !== 'UTC') {
            if (reading.zoned) offset = zoneOffsetAt(zone, ms);
            else ({ ms, offset, shift, skipped } = placeWallTime(zone, ms));
        }
        const seconds = reading.zoned
            ? reading.seconds
            : (BigInt(reading.seconds) - BigInt(shift)).toString();
        const written = format_timestamp(seconds, reading.nanos, offset, patterns);
        showTimestamp(reading, written, { ms, offset, zone, typed, patterns, skipped });
    } catch (err) {
        // Intl's dates end at ±275,760 years; wasm reads further than that.
        stopTimestampTicker();
        showTimestampError(
            t('Out of the range this page can place in a zone: {reason}', { reason: say(err) })
        );
        return;
    }
    if (reading.relative) {
        state.timestampTimer ??= setInterval(runTimestamp, 1000);
    } else {
        stopTimestampTicker();
    }
}

function showTimestamp(reading, written, { ms, offset, zone, typed, patterns, skipped }) {
    const zoneName = zone === 'UTC' ? 'UTC' : zone;
    if (elements.timestampKind) {
        elements.timestampKind.hidden = false;
        elements.timestampKind.textContent = say(reading.label);
        elements.timestampKind.classList.toggle('live', reading.relative);
    }
    if (elements.timestampWords) {
        elements.timestampWords.classList.remove('error');
        elements.timestampWords.textContent = new Intl.DateTimeFormat(lang, {
            dateStyle: 'full',
            timeStyle: 'long',
            timeZone: zone,
        }).format(new Date(ms));
    }
    if (elements.timestampHelp) {
        let help = '';
        if (!typed) help = `${t('Showing the current time.')} ${timestampHelp}`;
        else if (skipped)
            help = t(
                "That time doesn't exist in {zone}: clocks skipped it for daylight saving, so it is read as the same time past the jump.",
                { zone: zoneName }
            );
        else if (!reading.zoned)
            help = t(
                'The input names no zone, so it is read as {zone} time: pick another zone to change that.',
                { zone: zoneName }
            );
        elements.timestampHelp.textContent = help;
        elements.timestampHelp.hidden = !help;
    }
    if (elements.timestampZoneLabel) {
        elements.timestampZoneLabel.textContent = `${zoneName} · ${formatOffset(offset)}`;
    }
    const sheet = elements.timestampUnix?.closest('.sheet');
    if (sheet) sheet.hidden = false;
    renderTimestampRows(
        elements.timestampUnix,
        timestampUnixRows.map(([label, key]) => [label, written.unix[key]])
    );
    renderTimestampRows(elements.timestampRelative, [
        [t('From now'), relativeWords(ms)],
        [t('time|Day'), say(written.day)],
    ]);
    renderTimestampRows(elements.timestampUtc, [
        ...timestampTextRows.map(([label, key]) => [label, written.utc[key]]),
        [t('HTTP date'), written.http],
    ]);
    renderTimestampRows(
        elements.timestampLocal,
        timestampTextRows.map(([label, key]) => [label, written.local[key]])
    );
    renderTimestampCustom(patterns, written.custom || []);
}

function showTimestampError(message) {
    if (elements.timestampKind) elements.timestampKind.hidden = true;
    if (elements.timestampWords) {
        elements.timestampWords.textContent = message;
        elements.timestampWords.classList.add('error');
    }
    if (elements.timestampHelp) {
        elements.timestampHelp.textContent = timestampHelp;
        elements.timestampHelp.hidden = false;
    }
    // Rows of blank values would read as an answer: hide them until there is one.
    const sheet = elements.timestampUnix?.closest('.sheet');
    if (sheet) sheet.hidden = true;
}

function stopTimestampTicker() {
    clearInterval(state.timestampTimer);
    state.timestampTimer = null;
}

function addTimestampFormat() {
    const patterns = loadTimestampPatterns();
    patterns.push('');
    saveTimestampPatterns(patterns);
    runTimestamp();
    elements.timestampCustom?.lastElementChild?.querySelector('input')?.focus();
}

function handleTimestampFormatEdit(event) {
    const li = event.target.closest('li[data-index]');
    if (!li || event.target.tagName !== 'INPUT') return;
    const patterns = loadTimestampPatterns();
    patterns[Number(li.dataset.index)] = event.target.value;
    saveTimestampPatterns(patterns);
    runTimestamp();
}

function handleTimestampFormatRemove(event) {
    const button = event.target.closest('[data-remove]');
    if (!button) return;
    const li = button.closest('li[data-index]');
    const patterns = loadTimestampPatterns();
    patterns.splice(Number(li.dataset.index), 1);
    saveTimestampPatterns(patterns);
    // Indexes shift: draw the list again rather than patch it.
    elements.timestampCustom.innerHTML = '';
    runTimestamp();
}

function activateTimestampTool() {
    runTimestamp();
    elements.timestampInput?.focus();
}

// Cron: wasm reads the expression and finds its runs as wall-clock times; the page
// places them in the chosen zone through Intl, as Timestamp does.
const cronRunCount = 10;
const cronExamples = [
    '*/5 * * * *',
    '0 * * * *',
    '0 */6 * * *',
    '0 0 * * *',
    '30 8 * * 1-5',
    '0 18 * * 5',
    '0 0 * * 0',
    '0 0 1 * *',
    '0 0 L * *',
    '0 9 * * 1#1',
    '0 0 1 */3 *',
    '@yearly',
    '@reboot',
];
const cronModes = [
    ['every', t('Every')],
    ['step', t('Every n')],
    ['values', t('At')],
    ['range', t('Between')],
];
const cronNames = {
    Second: t('Second'),
    Minute: t('Minute'),
    Hour: t('Hour'),
    Day: t('Day'),
    Month: t('Month'),
    Weekday: t('Weekday'),
};
// What a row says beside "Every" and around the number of "Every n".
const cronEvery = {
    Second: [t('every second'), (step) => t('every {step} seconds', { step })],
    Minute: [t('every minute'), (step) => t('every {step} minutes', { step })],
    Hour: [t('every hour'), (step) => t('every {step} hours', { step })],
    Day: [t('every day'), (step) => t('every {step} days', { step })],
    Month: [t('every month'), (step) => t('every {step} months', { step })],
    Weekday: [t('every day'), (step) => t('every {step} days', { step })],
};
// What a field switched to "Every n" or "Between" starts at when its current value
// gives nothing better: the steps people pick most, office hours, Monday to Friday.
const cronStepSeeds = { Second: 10, Minute: 15, Hour: 2, Day: 2, Month: 3, Weekday: 2 };
const cronRangeSeeds = { Hour: [9, 17], Weekday: [1, 5] };
const cronMonthNames = 'JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC'.split(' ');
const cronWeekdayNames = 'SUN MON TUE WED THU FRI SAT'.split(' ');
const cronWeekdayShort = [t('Sun'), t('Mon'), t('Tue'), t('Wed'), t('Thu'), t('Fri'), t('Sat')];

function activateCronTool() {
    if (!state.wasmReady) return;
    renderCronExamples();
    runCron();
    stopCronTimer();
    // The list counts from now: keep its first row from slipping into the past.
    state.cron.timer = setInterval(renderCronRuns, 30_000);
    elements.cronInput?.focus();
}

function stopCronTimer() {
    clearInterval(state.cron.timer);
    state.cron.timer = null;
}

// `fromBuild`: the builder wrote the expression, so its rows already say what it is
// and are left alone (redrawing them would take focus from the control in use).
function runCron(fromBuild = false) {
    if (!isCronTool(state.currentTool) || !state.wasmReady) return;
    let reading;
    try {
        reading = read_cron(elements.cronInput.value, lang);
    } catch (err) {
        state.cron.reading = null;
        elements.cronAlias.hidden = true;
        elements.cronWords.textContent = say(err);
        elements.cronWords.classList.add('error');
        elements.cronFields.replaceChildren();
        // Runs and builder rows of some earlier expression would read as this one's.
        elements.cronSchedule.hidden = true;
        return;
    }
    state.cron.reading = reading;
    elements.cronSchedule.hidden = false;
    elements.cronAlias.hidden = !reading.alias;
    elements.cronAlias.textContent = reading.alias || '';
    elements.cronWords.textContent = reading.error ? say(reading.error) : reading.words;
    elements.cronWords.classList.toggle('error', Boolean(reading.error));
    elements.cronSeconds.checked = reading.fields.length === 6;
    elements.cronSeconds.disabled = !reading.fields.length;
    elements.cronFields.innerHTML = reading.fields
        .map(
            (field, index) =>
                `<li data-index="${index}"${field.error ? ' class="error"' : ''} title="${escapeAttr(t('{field}: {values}', { field: cronNames[field.name], values: field.allowed }))}"><code>${escapeHTML(field.text)}</code><span class="name">${cronNames[field.name]}</span><span class="words">${escapeHTML(field.error ? say(field.error) : field.words)}</span></li>`
        )
        .join('');
    if (!fromBuild) renderCronBuild(reading);
    renderCronRuns();
    highlightCronField();
}

function cronNone(message) {
    return `<li class="none"><span class="v">${escapeHTML(message)}</span></li>`;
}

function renderCronRuns() {
    const reading = state.cron.reading;
    const list = elements.cronRuns;
    if (!list || !reading) return;
    const zone = zoneOf(elements.cronZone);
    const now = Date.now();
    const nowOffset = zoneOffsetAt(zone, now);
    elements.cronZoneLabel.textContent = `${zone} · ${formatOffset(nowOffset)}`;
    if (reading.error) {
        list.innerHTML = cronNone(t('Fix the expression to see when it runs.'));
        return;
    }
    if (!reading.fields.length) {
        list.innerHTML = cronNone(t('Only when cron starts, not on a schedule.'));
        return;
    }
    let runs;
    try {
        runs = cronInstants(reading, zone, Math.floor(now / 1000) + nowOffset);
    } catch (err) {
        list.innerHTML = cronNone(say(err));
        return;
    }
    if (!runs.length) {
        list.innerHTML = cronNone(t('Never: no date has every field.'));
        return;
    }
    const seconds = reading.fields.length === 6;
    const two = (n) => String(n).padStart(2, '0');
    const clockOf = (at) =>
        `${two(at.getUTCHours())}:${two(at.getUTCMinutes())}${seconds ? `:${two(at.getUTCSeconds())}` : ''}`;
    list.innerHTML = runs
        .map(({ wall, ms, offset, kind }) => {
            // The time on the clock when it runs, which a skipped wall time is not.
            const at = new Date(ms + offset * 1000);
            const date = at.toISOString().slice(0, 10);
            const shown = `${cronWeekdayShort[at.getUTCDay()]} ${date} ${clockOf(at)}`;
            const abs = Math.abs(offset);
            const zoneText = offset
                ? `${offset < 0 ? '-' : '+'}${two(Math.floor(abs / 3600))}:${two(Math.floor((abs % 3600) / 60))}`
                : 'Z';
            const note =
                kind === 'jumped'
                    ? t('due {time}, which the clocks skip: cron runs it right after the jump', {
                          time: clockOf(new Date(wall * 1000)),
                      })
                    : kind === 'again'
                      ? t('again: the clocks go back and repeat this hour')
                      : '';
            return `<li><span class="k">${escapeHTML(relativeWords(ms))}</span><span class="v">${escapeHTML(shown)}${note ? `<span class="more">${escapeHTML(note)}</span>` : ''}</span><button class="icon-btn" type="button" title="${t('Copy as ISO 8601')}" data-copy-text="${escapeAttr(at.toISOString().slice(0, 19) + zoneText)}"><svg class="i"><use href="#i-copy" /></svg></button></li>`;
        })
        .join('');
}

// The next runs as instants, the way cronie and Vixie cron treat daylight saving: in a
// repeated hour, jobs whose minute or hour starts with * run in both passes and the
// others once; in a skipped hour the * jobs don't run, the others run as the clocks
// jump. Dropped runs mean asking wasm for more wall times until the list is settled.
function cronInstants(reading, zone, fromWall) {
    const runs = [];
    let after = fromWall;
    for (let round = 0; round < 40; round += 1) {
        const walls = Array.from(cron_runs(reading.expression, after, 200));
        let last = -Infinity;
        for (const wall of walls) {
            const placed = placeWallTime(zone, wall * 1000);
            if (placed.skipped) {
                if (reading.wildcard) continue;
                const ms = zoneJump(zone, wall * 1000 - placed.offset * 1000, placed.ms);
                runs.push({ wall, ms, offset: placed.offset, kind: 'jumped' });
                last = ms;
                continue;
            }
            runs.push({ wall, ms: placed.ms, offset: placed.offset, kind: '' });
            last = placed.ms;
            if (placed.later !== null && reading.wildcard) {
                const offset = (wall * 1000 - placed.later) / 1000;
                runs.push({ wall, ms: placed.later, offset, kind: 'again' });
            }
        }
        runs.sort((a, b) => a.ms - b.ms);
        // Later wall times never land before the last one: once the tenth run is no later,
        // nothing still to come can push into the list.
        if (
            walls.length < 200 ||
            (runs.length >= cronRunCount && runs[cronRunCount - 1].ms <= last)
        )
            break;
        after = walls.at(-1);
    }
    return runs.slice(0, cronRunCount);
}

function renderCronExamples() {
    if (!elements.cronExamples || elements.cronExamples.childElementCount) return;
    elements.cronExamples.innerHTML = cronExamples
        .map((expression) => {
            const { words } = read_cron(expression, lang);
            return `<li data-cron="${escapeAttr(expression)}"><span class="k">${escapeHTML(expression)}</span><span class="v">${escapeHTML(words)}</span><button class="icon-btn" type="button" title="${t('Use this schedule')}"><svg class="i"><use href="#i-arrow" /></svg></button></li>`;
        })
        .join('');
}

// The field the caret is in, lit in the legend and in the builder.
function highlightCronField() {
    const input = elements.cronInput;
    let index = -1;
    if (document.activeElement === input && !state.cron.reading?.alias) {
        const before = input.value.slice(0, input.selectionStart ?? input.value.length).trimStart();
        index = before ? before.split(/\s+/).length - 1 : 0;
    }
    [elements.cronFields, elements.cronBuild].forEach((list) =>
        [...(list?.children || [])].forEach((li) =>
            li.classList.toggle('on', Number(li.dataset.index) === index)
        )
    );
}

function toggleCronSeconds() {
    const parts = (state.cron.reading?.expression || elements.cronInput.value.trim()).split(/\s+/);
    if (elements.cronSeconds.checked && parts.length === 5) parts.unshift('0');
    else if (!elements.cronSeconds.checked && parts.length === 6) parts.shift();
    elements.cronInput.value = parts.join(' ');
    runCron();
}

function renderCronBuild(reading) {
    elements.cronBuild.innerHTML = reading.fields.length
        ? reading.fields.map((field, index) => cronBuildRow(field, index)).join('')
        : cronNone(t('@reboot has no fields: pick a common schedule below, or type one.'));
}

function cronFormMode(field) {
    return (
        { every: 'every', step: 'step', range: 'range', values: 'values' }[field.form.kind] ||
        'other'
    );
}

// Where a row starts when it is switched to another mode, from what the field matches now.
function cronSeed(field) {
    const { min, max, form, name } = field;
    const values = field.values.length ? field.values : [];
    const full = values.length === max - min + 1;
    const step =
        form.kind === 'step' || (form.kind === 'range' && form.step > 1) ? form.step : null;
    if (form.kind === 'range') return { step, from: form.from, to: form.to, values };
    if (!values.length || full) {
        const [from, to] = cronRangeSeeds[name] || [min, max];
        return { step, from, to, values: [name === 'Weekday' ? 1 : min] };
    }
    return { step, from: values[0], to: values.length > 1 ? values.at(-1) : max, values };
}

function cronValueLabel(name, value) {
    if (name === 'Month') return cronMonthNames[value - 1];
    if (name === 'Weekday') return cronWeekdayNames[value];
    return String(value);
}

function cronBuildRow(field, index, mode = cronFormMode(field)) {
    const seed = cronSeed(field);
    const { min, max, name } = field;
    const [everyOne, everyStep] = cronEvery[name];
    const all = Array.from({ length: max - min + 1 }, (_, i) => min + i);
    const options = (selected) =>
        all
            .map(
                (v) =>
                    `<option value="${v}"${v === selected ? ' selected' : ''}>${cronValueLabel(name, v)}</option>`
            )
            .join('');
    const number = (value) =>
        `<input class="input mono num" type="number" data-part="step" min="1" max="${max - min + 1}" value="${value}" aria-label="${t('Step')}" />`;
    let detail;
    if (mode === 'every') {
        detail = `<span class="meta">${everyOne}</span>`;
    } else if (mode === 'step') {
        detail = `<span class="cron-detail">${everyStep(number(seed.step ?? cronStepSeeds[name]))}</span>`;
    } else if (mode === 'range') {
        const sentence = t('{from} through {to} step {step}', {
            from: `<select data-part="from" aria-label="${t('cron|From')}">${options(seed.from)}</select>`,
            to: `<select data-part="to" aria-label="${t('cron|Through')}">${options(seed.to)}</select>`,
            step: number(seed.step ?? 1),
        });
        detail = `<span class="cron-detail">${sentence}</span>`;
    } else if (mode === 'values') {
        detail = `<div class="toggles cron-values">${all
            .map(
                (v) =>
                    `<button type="button" data-value="${v}" aria-pressed="${seed.values.includes(v)}">${cronValueLabel(name, v)}</button>`
            )
            .join('')}</div>`;
    } else {
        detail = field.error
            ? `<span class="meta error">${escapeHTML(say(field.error))}</span>`
            : `<span class="meta">${t('{field} is written by hand: edit it above, or pick a mode', { field: escapeHTML(field.text) })}</span>`;
    }
    const seg = cronModes
        .map(
            ([value, label]) =>
                `<button type="button" data-mode="${value}" aria-pressed="${value === mode}">${label}</button>`
        )
        .join('');
    return `<li data-index="${index}" data-mode="${mode}" data-text="${escapeAttr(field.text)}"><span class="k">${cronNames[name]}<small>${escapeHTML(field.allowed)}</small></span><div class="cron-edit"><div class="seg" role="group" aria-label="${cronNames[name]}">${seg}</div>${detail}</div></li>`;
}

// 1,2,3,4,5,10 → "1-5,10": runs of three or more become a range.
function compressCronValues(values) {
    const sorted = [...new Set(values)].sort((a, b) => a - b);
    const parts = [];
    for (let i = 0; i < sorted.length;) {
        let j = i;
        while (j + 1 < sorted.length && sorted[j + 1] === sorted[j] + 1) j += 1;
        if (j - i >= 2) parts.push(`${sorted[i]}-${sorted[j]}`);
        else for (let k = i; k <= j; k += 1) parts.push(String(sorted[k]));
        i = j + 1;
    }
    return parts.join(',');
}

function cronRowText(li) {
    const field = state.cron.reading?.fields[Number(li.dataset.index)];
    const span = field ? field.max - field.min + 1 : 60;
    const part = (name) => li.querySelector(`[data-part="${name}"]`);
    const step = () => Math.min(Math.max(1, Math.trunc(Number(part('step')?.value)) || 1), span);
    switch (li.dataset.mode) {
        case 'every':
            return '*';
        case 'step':
            return step() > 1 ? `*/${step()}` : '*';
        case 'range': {
            const from = Number(part('from').value);
            const to = Number(part('to').value);
            if (from === to) return String(from);
            return step() > 1 ? `${from}-${to}/${step()}` : `${from}-${to}`;
        }
        case 'values':
            return compressCronValues(
                [...li.querySelectorAll('[data-value][aria-pressed="true"]')].map((b) =>
                    Number(b.dataset.value)
                )
            );
        default:
            return li.dataset.text;
    }
}

function writeCronFromBuild() {
    elements.cronInput.value = [...elements.cronBuild.querySelectorAll('li[data-index]')]
        .map(cronRowText)
        .join(' ');
    runCron(true);
}

function handleCronBuildClick(event) {
    const li = event.target.closest('li[data-index]');
    if (!li) return;
    // The row carries data-mode too: only the segment's buttons switch it.
    const modeButton = event.target.closest('button[data-mode]');
    if (modeButton) {
        const mode = modeButton.dataset.mode;
        const field = state.cron.reading?.fields[Number(li.dataset.index)];
        if (mode === li.dataset.mode || !field) return;
        li.insertAdjacentHTML('afterend', cronBuildRow(field, Number(li.dataset.index), mode));
        const row = li.nextElementSibling;
        li.remove();
        writeCronFromBuild();
        row.querySelector(`[data-mode="${mode}"]`)?.focus();
        return;
    }
    const toggle = event.target.closest('[data-value]');
    if (toggle) {
        const on = toggle.getAttribute('aria-pressed') === 'true';
        // The last value can't go: a field with none would match nothing.
        if (on && li.querySelectorAll('[data-value][aria-pressed="true"]').length === 1) return;
        toggle.setAttribute('aria-pressed', String(!on));
        writeCronFromBuild();
    }
}

// Selects fire input too. A range that would run backwards drags its other end along.
function handleCronBuildInput(event) {
    const li = event.target.closest('li[data-index]');
    if (!li) return;
    const from = li.querySelector('[data-part="from"]');
    const to = li.querySelector('[data-part="to"]');
    if (from && to && Number(from.value) > Number(to.value)) {
        if (event.target === from) to.value = from.value;
        else from.value = to.value;
    }
    writeCronFromBuild();
}

// TOTP: the code ticks while the tool is open; the bar under it is the time left.
function activateTotpTool() {
    refreshTotp();
    stopTotpTimer();
    state.totpTimer = setInterval(refreshTotp, 1000);
}

// A whole otpauth:// link is what an issuer hands out: take its settings along with the secret.
function handleTotpSecretInput() {
    const text = elements.totpSecret.value.trim();
    if (/^otpauth:\/\//i.test(text)) {
        try {
            const params = new URL(text).searchParams;
            const algorithm = (params.get('algorithm') || 'SHA1').toUpperCase();
            if ([...elements.totpAlgorithm.options].some((o) => o.value === algorithm)) {
                elements.totpAlgorithm.value = algorithm;
            }
            elements.totpPeriod.value = params.get('period') || '30';
            elements.totpDigits.value = params.get('digits') || '6';
            elements.totpSecret.value = params.get('secret') || '';
        } catch {
            // Left as typed: the error under the field says what is wrong with it.
        }
    }
    refreshTotp();
}

// Two halves, the way authenticator apps show it (123 456, 1234 5678); Copy takes the digits alone.
function groupOtpDigits(code) {
    const half = Math.ceil(code.length / 2);
    return code.length > 4 ? `${code.slice(0, half)} ${code.slice(half)}` : code;
}

function refreshTotp() {
    if (!isTotpTool(state.currentTool) || !state.wasmReady) return;
    const secret = elements.totpSecret.value.trim();
    if (!secret) {
        elements.totpError.hidden = true;
        elements.totpResult.hidden = true;
        return;
    }
    try {
        const result = totp_token(
            secret,
            elements.totpAlgorithm.value,
            readNumber(elements.totpPeriod, 1, 300),
            readNumber(elements.totpDigits, 4, 10)
        );
        elements.totpCode.textContent = groupOtpDigits(result.code);
        elements.totpCode.dataset.copyText = result.code;
        elements.totpBar.style.transform = `scaleX(${result.remaining / result.period})`;
        elements.totpRemaining.textContent = t('next code in {seconds} s', {
            seconds: result.remaining,
        });
        elements.totpError.hidden = true;
        elements.totpResult.hidden = false;
    } catch (err) {
        elements.totpError.textContent = say(err);
        elements.totpError.hidden = false;
        elements.totpResult.hidden = true;
    }
}

function stopTotpTimer() {
    if (state.totpTimer) {
        clearInterval(state.totpTimer);
        state.totpTimer = null;
    }
}

// SQL Inserts: rows follow the schema, the row count and the column settings; New draws again.
function activateDataTool() {
    parseDataSchema();
}

function scheduleDataSchema() {
    clearTimeout(state.dataSchemaTimer);
    state.dataSchemaTimer = setTimeout(parseDataSchema, 300);
}

function scheduleData() {
    clearTimeout(state.dataTimer);
    state.dataTimer = setTimeout(runDataGenerator, 150);
}

function parseDataSchema() {
    if (!isDataTool(state.currentTool) || !state.wasmReady) return;
    clearTimeout(state.dataSchemaTimer);
    const schema = elements.dataSchema.value.trim();
    state.dataTables = [];
    state.dataError = '';
    if (schema) {
        try {
            const tables = inspect_schema(schema);
            state.dataTables = Array.isArray(tables) ? tables : [];
        } catch (err) {
            state.dataError = say(err);
        }
    }
    pruneDataOverrides();
    renderDataColumnEditor();
    runDataGenerator();
}

function runDataGenerator() {
    if (!isDataTool(state.currentTool) || !state.wasmReady) return;
    clearTimeout(state.dataTimer);
    const schema = elements.dataSchema.value.trim();
    const rows = readNumber(elements.dataRows, 1, 100);
    let output = '';
    let error = state.dataError;
    if (schema && !error) {
        try {
            output = generate_insert_statements(schema, rows, buildDataOverrides()) || '';
        } catch (err) {
            error = say(err);
        }
    }
    const json = output.trimStart().startsWith('[');
    elements.dataOutput.value = output;
    elements.dataOutputLabel.textContent = json ? 'JSON' : t('INSERT statements');
    const count = formatCount(rows, 'row');
    const meta = state.dataTables.length > 1 ? t('{rows} per table', { rows: count }) : count;
    elements.dataOutputMeta.textContent = output ? meta : '';
    elements.dataError.textContent = error;
    elements.dataError.hidden = !error;
}

function saveDataOutput() {
    const text = elements.dataOutput.value;
    if (!text) return;
    const json = text.trimStart().startsWith('[');
    saveFile(
        new Blob([text], { type: json ? 'application/json' : 'application/sql' }),
        json ? 'rows.json' : 'rows.sql'
    );
}

// One line per column, under its table: whether it is filled, and for numbers the range or
// the only values to draw from.
function renderDataColumnEditor() {
    const tables = state.dataTables;
    elements.dataColumnEditor.hidden = !tables.length;
    elements.dataColumnEditor.innerHTML = tables
        .map(
            (table) =>
                `<div class="params-head"><h2 class="group-title">${escapeHTML(table.name)} <span class="meta">${formatCount(table.columns.length, 'column')}</span></h2></div>${table.columns.map((column) => renderDataColumn(table.name, column)).join('')}`
        )
        .join('');
}

// What the generator puts in a column it has no range for.
function describeDataColumn(column) {
    const values = column.enum_values || [];
    if (column.kind === 'enum' && values.length)
        return t('one of {values}', { values: values.join(', ') });
    if (column.kind === 'set' && values.length)
        return t('some of {values}', { values: values.join(', ') });
    if (column.kind === 'datetime') return t('sample dates and times');
    if (column.kind === 'binary') return t('sample bytes');
    return t('lorem ipsum');
}

function renderDataColumn(tableName, column) {
    const overrides = state.dataOverrides[tableName]?.[column.name] || {};
    const include = overrides.exclude !== true;
    const off = include ? '' : ' disabled';
    const field = (name) =>
        `data-table="${escapeAttr(tableName)}" data-column="${escapeAttr(column.name)}" data-field="${name}"`;
    const type = [
        column.data_type,
        column.default_value && t('default {value}', { value: column.default_value }),
    ]
        .filter(Boolean)
        .join(' · ');
    const numeric = ['integer', 'decimal', 'float', 'boolean'].includes(column.kind);
    const detail = numeric
        ? `<input class="input mono" type="number" ${field('min')} value="${escapeAttr(overrides.min ?? '')}" placeholder="${escapeAttr(column.min_value || t('min'))}" aria-label="${t('Smallest value')}"${off} /><input class="input mono" type="number" ${field('max')} value="${escapeAttr(overrides.max ?? '')}" placeholder="${escapeAttr(column.max_value || t('max'))}" aria-label="${t('Largest value')}"${off} /><input class="input mono" ${field('allowed')} value="${escapeAttr(overrides.allowed ?? '')}" placeholder="${t('or only: 1, 5, 10')}" aria-label="${t('Only these values')}"${off} />`
        : `<span class="meta detail">${escapeHTML(describeDataColumn(column))}</span>`;
    return `<div class="column${include ? '' : ' off'}"><label class="check"><input type="checkbox" ${field('include')}${include ? ' checked' : ''} /><span class="name">${escapeHTML(column.name)}</span></label><span class="meta">${escapeHTML(type)}</span>${detail}</div>`;
}

function handleDataOverrideInput(event) {
    const input = event.target.closest('[data-field]');
    if (!input) return;
    const { table, column, field } = input.dataset;
    state.dataOverrides[table] ||= {};
    state.dataOverrides[table][column] ||= {};
    const entry = state.dataOverrides[table][column];
    if (field === 'include') {
        if (input.checked) delete entry.exclude;
        else entry.exclude = true;
        const row = input.closest('.column');
        row.classList.toggle('off', !input.checked);
        row.querySelectorAll('input:not([data-field="include"])').forEach((el) => {
            el.disabled = !input.checked;
        });
    } else if (input.value.trim()) {
        entry[field] = input.value;
    } else {
        delete entry[field];
    }
    cleanupDataOverrideEntry(table, column);
    scheduleData();
}

function activateDiffTool() {
    scheduleDiff(true);
}

function handleDiffInput() {
    if (!isDiffTool(state.currentTool)) return;
    scheduleDiff(false);
}

function scheduleDiff(immediate = false) {
    if (!isDiffTool(state.currentTool)) return;
    clearTimeout(state.diffTimer);
    const delay = immediate ? 0 : 300;
    state.diffTimer = setTimeout(generateDiff, delay);
}

function generateDiff() {
    if (!state.wasmReady || !isDiffTool(state.currentTool)) return;
    const leftText = elements.diffLeftInput?.value || '';
    const rightText = elements.diffRightInput?.value || '';
    const show = (html, summary) => {
        if (elements.diffOutput) elements.diffOutput.innerHTML = html;
        if (elements.diffSummary) elements.diffSummary.textContent = summary;
        state.diff.summary = summary;
        const changes = [...(elements.diffOutput?.querySelectorAll('.diff-block') ?? [])];
        state.diff = { ...state.diff, changes, current: -1 };
        updateDiffNav();
    };
    if (!leftText && !rightText) {
        show('', t('Paste text on both sides'));
        return;
    }
    try {
        const { blocks, stats } = generate_text_diff(leftText, rightText);
        if (!blocks.length) {
            show(`<div class="empty">${t('The two texts are identical')}</div>`, t('Identical'));
            return;
        }
        state.diff.left = diffLines(leftText);
        const count = formatCount(blocks.length, 'change');
        show(renderDiff(blocks), `${count} · +${stats.additions} −${stats.deletions}`);
        setStatus('');
    } catch (error) {
        console.error('Diff generation failed:', error);
        setStatus(t("Couldn't compare: {reason}", { reason: say(error) }), true);
    }
}

// Cut as wasm_core's str::lines() cuts: the blocks index into these lines, and
// the unchanged ones between blocks are drawn from them.
function diffLines(text) {
    const lines = text.split(/\r?\n/);
    if (lines.at(-1) === '') lines.pop();
    return lines;
}

// Unchanged lines kept around each change; the rest fold into a row that opens them.
const DIFF_CONTEXT = 3;

function diffCode(kind, segments) {
    const text = segments
        .map(({ text, changed }) =>
            changed ? `<mark>${escapeHTML(text)}</mark>` : escapeHTML(text)
        )
        .join('');
    return `<span class="code ${kind}">${text}</span>`;
}

function diffRow(oldNumber, oldCode, newNumber, newCode) {
    return `<div class="diff-row"><span class="ln">${oldNumber}</span>${oldCode}<span class="ln">${newNumber}</span>${newCode}</div>`;
}

// Lines that are the same on both sides, from oldStart and newStart on.
function unchangedRows(oldStart, newStart, count) {
    return diffRows(count, (i) => {
        const code = `<span class="code">${escapeHTML(state.diff.left[oldStart + i] ?? '')}</span>`;
        return diffRow(oldStart + i + 1, code, newStart + i + 1, code);
    });
}

const diffChunk = 100;

// A long run in pieces the browser lays out only when they come near the view.
function diffRows(count, row) {
    const rows = Array.from({ length: count }, (_, i) => row(i));
    if (count <= diffChunk) return rows.join('');
    let html = '';
    for (let i = 0; i < count; i += diffChunk) {
        html += `<div class="diff-chunk">${rows.slice(i, i + diffChunk).join('')}</div>`;
    }
    return html;
}

// A run of unchanged lines: the context next to each change, and a row standing
// for the rest. The text's first and last runs have a change on one side only.
function unchangedRun(oldStart, newStart, count, first, last) {
    const before = first ? 0 : DIFF_CONTEXT;
    const after = last ? 0 : DIFF_CONTEXT;
    // A fold that would hide a line or two costs more to read than the lines.
    if (count <= before + after + 2) return unchangedRows(oldStart, newStart, count);
    const hidden = count - before - after;
    return (
        unchangedRows(oldStart, newStart, before) +
        `<button type="button" class="diff-gap" data-old="${oldStart + before}" data-new="${newStart + before}" data-count="${hidden}">` +
        `${t('{count} unchanged lines', { count: hidden.toLocaleString(lang) })}</button>` +
        unchangedRows(oldStart + count - after, newStart + count - after, after)
    );
}

// Side by side: the old and new lines of a block paired in order, the longer
// side's extra lines against an empty cell.
function renderDiff(blocks) {
    let html = '';
    let oldAt = 0;
    let newAt = 0;
    blocks.forEach((block, index) => {
        html += unchangedRun(oldAt, newAt, block.old_start - oldAt, index === 0, false);
        const rows = diffRows(Math.max(block.old.length, block.new.length), (i) => {
            const oldLine = block.old[i];
            const newLine = block.new[i];
            return diffRow(
                oldLine ? block.old_start + i + 1 : '',
                oldLine ? diffCode('del', oldLine) : '<span class="code none"></span>',
                newLine ? block.new_start + i + 1 : '',
                newLine ? diffCode('add', newLine) : '<span class="code none"></span>'
            );
        });
        html += `<div class="diff-block">${rows}</div>`;
        oldAt = block.old_start + block.old.length;
        newAt = block.new_start + block.new.length;
    });
    html += unchangedRun(oldAt, newAt, state.diff.left.length - oldAt, false, true);
    return html;
}

function expandDiffGap(event) {
    const gap = event.target.closest('.diff-gap');
    if (!gap) return;
    const { old, new: start, count } = gap.dataset;
    gap.outerHTML = unchangedRows(Number(old), Number(start), Number(count));
}

function updateDiffNav() {
    const { changes, current } = state.diff;
    if (elements.diffPrev) elements.diffPrev.disabled = current <= 0;
    if (elements.diffNext) elements.diffNext.disabled = current >= changes.length - 1;
}

// One change after another, centred, with a bar beside the one arrived at.
function goToChange(step) {
    const { changes, current } = state.diff;
    const next = Math.min(Math.max(current + step, 0), changes.length - 1);
    if (next < 0) return;
    changes[current]?.classList.remove('current');
    changes[next].classList.add('current');
    changes[next].scrollIntoView({ block: 'center' });
    state.diff.current = next;
    elements.diffSummary.textContent = t('{current} of {summary}', {
        current: next + 1,
        summary: state.diff.summary,
    });
    updateDiffNav();
}

function copyDiffPatch() {
    if (!state.wasmReady) return;
    const patch = generate_unified_text_diff(
        elements.diffLeftInput?.value || '',
        elements.diffRightInput?.value || '',
        'original.txt',
        'modified.txt'
    );
    if (patch) copyText(patch, t('Copied patch'));
}

function handleDiffSwap() {
    if (!isDiffTool(state.currentTool)) return;
    const leftValue = elements.diffLeftInput?.value || '';
    const rightValue = elements.diffRightInput?.value || '';
    if (elements.diffLeftInput) elements.diffLeftInput.value = rightValue;
    if (elements.diffRightInput) elements.diffRightInput.value = leftValue;
    const leftLabel = elements.diffLeftLabel?.textContent || t('diff|Original');
    const rightLabel = elements.diffRightLabel?.textContent || t('Modified');
    if (elements.diffLeftLabel) elements.diffLeftLabel.textContent = rightLabel;
    if (elements.diffRightLabel) elements.diffRightLabel.textContent = leftLabel;
    scheduleDiff(true);
}

function handleDiffClear() {
    if (!isDiffTool(state.currentTool)) return;
    if (elements.diffLeftInput) elements.diffLeftInput.value = '';
    if (elements.diffRightInput) elements.diffRightInput.value = '';
    scheduleDiff(true);
}

function pruneDataOverrides() {
    if (!state.dataTables?.length) {
        state.dataOverrides = {};
        return;
    }
    const valid = {};
    state.dataTables.forEach((table) => {
        valid[table.name] = new Set(table.columns.map((col) => col.name));
    });
    Object.keys(state.dataOverrides).forEach((tableName) => {
        if (!valid[tableName]) {
            delete state.dataOverrides[tableName];
            return;
        }
        Object.keys(state.dataOverrides[tableName]).forEach((columnName) => {
            if (!valid[tableName].has(columnName)) {
                delete state.dataOverrides[tableName][columnName];
            }
        });
        if (!Object.keys(state.dataOverrides[tableName]).length) {
            delete state.dataOverrides[tableName];
        }
    });
}

function cleanupDataOverrideEntry(table, column) {
    if (!state.dataOverrides[table]) return;
    if (
        column &&
        state.dataOverrides[table][column] &&
        !Object.keys(state.dataOverrides[table][column]).length
    ) {
        delete state.dataOverrides[table][column];
    }
    if (!Object.keys(state.dataOverrides[table]).length) {
        delete state.dataOverrides[table];
    }
}

function buildDataOverrides() {
    const overrides = {};
    Object.entries(state.dataOverrides || {}).forEach(([tableName, columns]) => {
        const tableOverrides = {};
        Object.entries(columns).forEach(([columnName, config]) => {
            const entry = {};
            if (config.exclude === true) {
                entry.exclude = true;
            }
            const min = parseFloat(config.min);
            if (Number.isFinite(min)) entry.min = min;
            const max = parseFloat(config.max);
            if (Number.isFinite(max)) entry.max = max;
            const allowed = parseAllowedNumbers(config.allowed);
            if (allowed.length) entry.allowed = allowed;
            if (Object.keys(entry).length) {
                tableOverrides[columnName] = entry;
            }
        });
        if (Object.keys(tableOverrides).length) {
            overrides[tableName] = tableOverrides;
        }
    });
    return overrides;
}

function parseAllowedNumbers(value) {
    if (!value) return [];
    return value
        .split(',')
        .map((part) => parseFloat(part.trim()))
        .filter((num) => Number.isFinite(num));
}

function activateKdfTool() {
    renderKdfAlgorithm();
    elements.kdfPassword.focus();
}

function setKdfAlgorithm(algo) {
    state.kdf.active = algo;
    // A hash made with the other algorithm no longer describes the options in view.
    elements.kdfOutput.textContent = '';
    elements.kdfOutputMeta.textContent = '';
    renderKdfAlgorithm();
}

function renderKdfAlgorithm() {
    const argon = state.kdf.active === 'argon2';
    elements.kdfAlgoBcrypt.setAttribute('aria-pressed', String(!argon));
    elements.kdfAlgoArgon.setAttribute('aria-pressed', String(argon));
    elements.bcryptOptions.hidden = argon;
    elements.argonOptions.hidden = !argon;
    elements.kdfOutputLabel.textContent = argon ? t('PHC string') : 'Bcrypt';
    elements.kdfSalt.placeholder = argon
        ? t('Base64 · new for every hash')
        : t('22 characters of bcrypt Base64 · new for every hash');
}

function runKdfHash() {
    if (!state.wasmReady) return;
    elements.kdfOutput.classList.remove('error');
    elements.kdfOutputMeta.textContent = t('Hashing…');
    elements.kdfGenerate.disabled = true;
    // Let "Hashing…" paint: the hash holds the page for as long as its cost says.
    requestAnimationFrame(() =>
        setTimeout(() => {
            const started = performance.now();
            try {
                elements.kdfOutput.textContent = hashPassword(elements.kdfPassword.value);
                const ms = Math.round(performance.now() - started);
                // The time is the point of the cost options: a login waits this long.
                const notes = [t('took {ms} ms in this browser', { ms })];
                // bcrypt ignores everything past 72 bytes, so two such passwords
                // sharing a prefix get the same hash.
                const size = utf8ToBytes(elements.kdfPassword.value).length;
                if (state.kdf.active !== 'argon2' && size > 72) {
                    notes.push(t('bcrypt used only the first 72 of {size} bytes', { size }));
                }
                elements.kdfOutputMeta.textContent = notes.join(' · ');
            } catch (err) {
                elements.kdfOutput.textContent = say(err);
                elements.kdfOutput.classList.add('error');
                elements.kdfOutputMeta.textContent = '';
            } finally {
                elements.kdfGenerate.disabled = false;
            }
        })
    );
}

function hashPassword(password) {
    const salt = elements.kdfSalt.value.trim() || undefined;
    if (state.kdf.active !== 'argon2') {
        return bcrypt_hash(password, clampField(elements.bcryptCost, 4, 31), salt);
    }
    return argon2_hash(
        password,
        salt,
        clampField(elements.argonTime, 1, 12),
        clampField(elements.argonMem, 4, 1024) * 1024,
        clampField(elements.argonParallelism, 1, 8),
        clampField(elements.argonHashLen, 16, 64),
        elements.argonType.value
    );
}

// Out-of-range numbers are pulled back into range where the user can see it.
function readNumber(input, min, max) {
    return clampNumber(input.value, min, max, Number(input.defaultValue));
}

function clampField(input, min, max) {
    const value = clampNumber(input.value, min, max, Number(input.defaultValue));
    input.value = String(value);
    return value;
}

function scheduleKdfVerify() {
    clearTimeout(state.kdf.verifyTimer);
    state.kdf.verifyTimer = setTimeout(runKdfVerify, 300);
}

function runKdfVerify() {
    const hash = elements.kdfVerifyHash.value.trim();
    const verdict = elements.kdfVerdict;
    verdict.hidden = !hash;
    if (!hash || !state.wasmReady) return;
    const password = elements.kdfPassword.value;
    let text;
    let kind;
    try {
        // A stored hash names its own algorithm, whichever one the switch above shows.
        let matches;
        if (/^\$2[abxy]?\$/.test(hash)) matches = bcrypt_verify(password, hash);
        else if (hash.startsWith('$argon2')) matches = argon2_verify(password, hash);
        else throw new Error(t('Not a bcrypt ($2b$…) or Argon2 ($argon2id$…) hash'));
        text = matches ? t('Matches the password') : t('Does not match the password');
        kind = matches ? 'ok' : 'bad';
    } catch (err) {
        text = say(err);
        kind = 'bad';
    }
    verdict.textContent = text;
    verdict.className = `verdict ${kind}`;
}

function togglePassword(field, button) {
    const show = field.type === 'password';
    field.type = show ? 'text' : 'password';
    button.setAttribute('aria-pressed', String(show));
    button.title = show ? t('Hide password') : t('Show password');
}

// Crypto tool: one direction at a time, text or files, with a shared key, a password or a key pair.
function activateCryptoTool() {
    renderCryptoMode();
}

function setCryptoDirection(direction) {
    if (state.crypto.direction === direction) return;
    state.crypto.direction = direction;
    // The result becomes the next input, so a round trip is one click.
    if (state.crypto.inputMode === 'text' && elements.cryptoOutput.value) {
        setEditorText(elements.cryptoInput, elements.cryptoOutput.value);
    }
    clearCryptoResult();
    renderCryptoMode();
}

function setCryptoInputMode(mode) {
    state.crypto.inputMode = mode;
    renderCryptoMode();
}

function handleCryptoAlgorithmChange() {
    const suite = cryptoSuites[elements.cryptoAlgorithm.value];
    const { madeKey } = state.crypto;
    if (
        state.crypto.direction === 'encrypt' &&
        madeKey === elements.cryptoKey.value &&
        suite.kind === 'shared' &&
        atob(madeKey).length !== suite.keyLen
    ) {
        elements.cryptoKey.value = '';
    }
    clearCryptoResult();
    renderCryptoMode();
}

// A key pair works with one algorithm only, so each algorithm gets its own back. Before the
// first one is shown the fields hold what the browser kept over a reload.
function showCryptoPair(algo) {
    const { pairAlgorithm, pairs } = state.crypto;
    if (algo === pairAlgorithm) return;
    state.crypto.pairAlgorithm = algo;
    if (!pairAlgorithm) return;
    const fields = [elements.cryptoPublicKey, elements.cryptoPrivateKey];
    pairs[pairAlgorithm] = fields.map((field) => field.value);
    fields.forEach((field, i) => {
        field.value = pairs[algo]?.[i] || '';
    });
}

function cryptoFormatOf(text) {
    return /^\s*-----BEGIN (AGE|CMS)\b/.exec(text)?.[1].toLowerCase();
}

function clearCryptoResult() {
    state.crypto.textResult = null;
    state.crypto.results = [];
    showCryptoResult('', '');
}

const cryptoFileHints = {
    shared: {
        encrypt: t('Each file gets its own nonce, stored at its start · nothing leaves this page'),
        decrypt: t('Files this page encrypted, with the key above · nothing leaves this page'),
    },
    password: {
        encrypt: t('Each becomes an .age file for the password above · nothing leaves this page'),
        decrypt: t('.age files locked with the password above · nothing leaves this page'),
    },
    pair: {
        encrypt: t('Each is locked with the public key above · nothing leaves this page'),
        decrypt: t('Files locked with its public key · nothing leaves this page'),
    },
};

function renderCryptoMode() {
    const decrypt = state.crypto.direction === 'decrypt';
    const files = state.crypto.inputMode === 'files';
    const { kind, hint, format, publicKey, privateKey } =
        cryptoSuites[elements.cryptoAlgorithm.value];
    if (kind === 'pair') showCryptoPair(elements.cryptoAlgorithm.value);
    elements.cryptoDirEncrypt.setAttribute('aria-pressed', String(!decrypt));
    elements.cryptoDirDecrypt.setAttribute('aria-pressed', String(decrypt));
    elements.cryptoModeText.setAttribute('aria-pressed', String(!files));
    elements.cryptoModeFile.setAttribute('aria-pressed', String(files));
    elements.cryptoText.hidden = files;
    elements.cryptoFiles.hidden = !files;
    document.querySelectorAll('[data-crypto-kind]').forEach((field) => {
        field.hidden = field.dataset.cryptoKind !== kind;
    });
    // Files carry their nonce in front of the ciphertext; only text needs the field.
    if (files) elements.cryptoNonceWrap.hidden = true;
    elements.cryptoHint.textContent = hint;
    elements.cryptoInputLabel.textContent = decrypt ? t('Ciphertext') : t('Plaintext');
    elements.cryptoOutputLabel.textContent = decrypt ? t('Plaintext') : t('Ciphertext');
    if (!decrypt) elements.cryptoInput.placeholder = t('Type or paste text to encrypt');
    else {
        elements.cryptoInput.placeholder =
            cryptoFormats[format]?.placeholder || t('Paste the ciphertext as Base64 or hex');
    }
    elements.cryptoNonce.placeholder = decrypt
        ? t('The nonce it was encrypted with')
        : t('New for every run');
    elements.cryptoKey.placeholder = decrypt
        ? t('The key it was encrypted with')
        : t('Base64, hex or text · made for you on the first run');
    elements.cryptoPassword.placeholder = decrypt
        ? t('The password it was encrypted with')
        : t('A few random words are harder to guess than one odd one');
    elements.cryptoPublicKey.placeholder = decrypt ? t('Only needed to encrypt') : publicKey;
    elements.cryptoPrivateKey.placeholder = decrypt ? privateKey : t('Only needed to decrypt');
    elements.cryptoDropMeta.textContent = cryptoFileHints[kind][state.crypto.direction];
    // Decrypting text gives the same answer every time, so it follows the typing; encrypting
    // draws a fresh nonce and a password takes about a second, so those wait to be asked.
    elements.cryptoRun.hidden = decryptsWhileTyping();
    renderCryptoRunLabel();
    renderCryptoFiles();
    renderCryptoInputMeta();
    if (decryptsWhileTyping()) runCryptoDecryptText();
}

function decryptsWhileTyping() {
    return (
        state.crypto.direction === 'decrypt' &&
        state.crypto.inputMode === 'text' &&
        cryptoSuites[elements.cryptoAlgorithm.value].kind !== 'password'
    );
}

function renderCryptoRunLabel() {
    const decrypt = state.crypto.direction === 'decrypt';
    const count = state.crypto.files.length;
    const files = state.crypto.inputMode === 'files';
    let label = decrypt ? t('Decrypt') : t('Encrypt');
    if (files && count === 1) label = decrypt ? t('Decrypt 1 file') : t('Encrypt 1 file');
    else if (files && count) {
        label = decrypt
            ? t('Decrypt {count} files', { count })
            : t('Encrypt {count} files', { count });
    }
    elements.cryptoRunLabel.textContent = label;
    elements.cryptoRun.disabled = files && !count;
}

function renderCryptoInputMeta() {
    const text = elements.cryptoInput.value;
    elements.cryptoInputMeta.textContent =
        text && state.crypto.direction === 'encrypt'
            ? formatCount(utf8ToBytes(text).length, 'byte')
            : '';
}

function handleCryptoInput() {
    renderCryptoInputMeta();
    if (decryptsWhileTyping()) {
        clearTimeout(state.crypto.timer);
        state.crypto.timer = setTimeout(runCryptoDecryptText, 150);
    }
}

function handleCryptoKeyChange() {
    if (decryptsWhileTyping()) handleCryptoInput();
}

function runCrypto() {
    if (!state.wasmReady) return;
    if (state.crypto.inputMode === 'files') runCryptoFiles();
    else if (state.crypto.direction === 'encrypt') runCryptoEncryptText();
    else runCryptoDecryptText();
}

// The secret the chosen algorithm works with in this direction.
function cryptoSecret() {
    const { kind } = cryptoSuites[elements.cryptoAlgorithm.value];
    if (kind === 'password') return elements.cryptoPassword.value;
    if (kind === 'shared') return elements.cryptoKey.value.trim();
    return state.crypto.direction === 'decrypt'
        ? elements.cryptoPrivateKey.value.trim()
        : elements.cryptoPublicKey.value.trim();
}

function showCryptoResult(value, meta) {
    elements.cryptoError.hidden = true;
    setEditorText(elements.cryptoOutput, value);
    elements.cryptoOutputMeta.textContent = meta;
}

function showCryptoError(err) {
    elements.cryptoOutput.value = '';
    elements.cryptoOutputMeta.textContent = '';
    state.crypto.textResult = null;
    elements.cryptoError.textContent = cryptoErrorText(err);
    elements.cryptoError.hidden = false;
}

// A failed decryption says nothing a person can act on; these are the ways it happens.
const cryptoFailures = {
    shared: t('Wrong key, nonce or algorithm, or the ciphertext was changed'),
    password: t('Wrong password, or the file was changed'),
    pair: t('This private key does not open it, or the file was changed'),
};

function cryptoErrorText(err) {
    const { kind } = cryptoSuites[elements.cryptoAlgorithm.value];
    return String(err?.message || err).startsWith('decryption failed')
        ? cryptoFailures[kind]
        : say(err);
}

async function runCryptoEncryptText() {
    const algo = elements.cryptoAlgorithm.value;
    const plaintext = utf8ToBytes(elements.cryptoInput.value);
    const typedKey = cryptoSecret();
    const format = cryptoFormats[cryptoSuites[algo].format];
    if (format) {
        await runCryptoSlowly(t('Encrypting…'), () => {
            const armored = encrypt_armored(algo, plaintext, typedKey);
            state.crypto.textResult = { name: format.textName, bytes: utf8ToBytes(armored) };
            showCryptoResult(armored, format.made);
        });
        return;
    }
    // A nonce this page drew is never used twice with a key; one the user typed is theirs to reuse.
    const typedNonce = elements.cryptoNonce.value.trim();
    const nonce = typedNonce && typedNonce !== state.crypto.madeNonce ? typedNonce : undefined;
    try {
        const result = encrypt_bytes(algo, plaintext, typedKey || undefined, nonce);
        if (!typedKey) {
            elements.cryptoKey.value = result.keyB64;
            state.crypto.madeKey = result.keyB64;
        }
        if (!nonce) {
            elements.cryptoNonce.value = result.nonceB64;
            state.crypto.madeNonce = result.nonceB64;
        }
        state.crypto.textResult = {
            name: 'ciphertext.txt',
            bytes: utf8ToBytes(result.ciphertextB64),
        };
        showCryptoResult(
            result.ciphertextB64,
            t('Base64 · {bytes} + 16-byte tag', { bytes: formatCount(plaintext.length, 'byte') })
        );
    } catch (err) {
        showCryptoError(err);
    }
}

// A password is stretched for about a second, during which the page cannot repaint.
async function runCryptoSlowly(meta, work) {
    const algo = elements.cryptoAlgorithm.value;
    const { direction } = state.crypto;
    showCryptoResult('', meta);
    elements.cryptoRun.disabled = true;
    await nextPaint();
    renderCryptoRunLabel();
    // The settings were changed meanwhile.
    if (algo !== elements.cryptoAlgorithm.value || direction !== state.crypto.direction) return;
    try {
        work();
    } catch (err) {
        showCryptoError(err);
    }
}

const cryptoMissing = {
    shared: t('needs the key and nonce it was encrypted with'),
    password: t('needs the password it was encrypted with'),
    pair: t('needs the private key'),
};

async function runCryptoDecryptText() {
    const algo = elements.cryptoAlgorithm.value;
    const { kind, format } = cryptoSuites[algo];
    const cipher = elements.cryptoInput.value.trim();
    const key = cryptoSecret();
    const nonce = kind === 'shared' ? elements.cryptoNonce.value.trim() : '';
    state.crypto.textResult = null;
    const pasted = cryptoFormatOf(cipher);
    if (pasted && pasted !== format) {
        showCryptoError(cryptoFormats[pasted].elsewhere);
        return;
    }
    if (!cipher || !key || (kind === 'shared' && !nonce) || !state.wasmReady) {
        showCryptoResult('', cipher ? cryptoMissing[kind] : '');
        return;
    }
    const open = () => {
        const bytes = decrypt_bytes(algo, cipher, key, nonce);
        const text = readableText(bytes);
        state.crypto.textResult = {
            name: text === null ? 'decrypted.bin' : 'decrypted.txt',
            bytes,
        };
        if (text === null) {
            showCryptoResult(
                '',
                t('{size} of binary data · save it as a file', { size: formatBytes(bytes.length) })
            );
        } else {
            showCryptoResult(text, formatCount(bytes.length, 'byte'));
        }
    };
    if (kind === 'password') {
        await runCryptoSlowly(t('Decrypting…'), open);
        return;
    }
    try {
        open();
    } catch (err) {
        showCryptoError(err);
    }
}

function saveCryptoText() {
    const result = state.crypto.textResult;
    if (!result) return;
    saveFile(new Blob([result.bytes], { type: 'application/octet-stream' }), result.name);
}

async function addCryptoFiles(list) {
    if (!list.length) return;
    const buffers = await Promise.all(list.map((file) => file.arrayBuffer()));
    state.crypto.files = list.map((file, i) => ({
        name: file.name,
        bytes: new Uint8Array(buffers[i]),
    }));
    state.crypto.results = [];
    renderCryptoFiles();
    renderCryptoRunLabel();
}

async function runCryptoFiles() {
    const algo = elements.cryptoAlgorithm.value;
    const { kind, format } = cryptoSuites[algo];
    const extension = cryptoFormats[format]?.extension || 'encrypted';
    const decrypt = state.crypto.direction === 'decrypt';
    if (!decrypt && kind === 'shared' && !cryptoSecret()) seedCryptoKey();
    const key = cryptoSecret();
    const { files } = state.crypto;
    const results = [];
    elements.cryptoRun.disabled = true;
    for (const file of files) {
        await nextPaint();
        try {
            if (!key && decrypt) throw cryptoMissing[kind];
            results.push({
                name: decrypt ? deriveDecryptedName(file.name) : `${file.name}.${extension}`,
                bytes: (decrypt ? decrypt_file : encrypt_file)(algo, file.bytes, key),
            });
        } catch (err) {
            results.push({ error: cryptoErrorText(err) });
        }
    }
    elements.cryptoRun.disabled = false;
    // The files, the key or the settings were changed meanwhile.
    if (
        files !== state.crypto.files ||
        decrypt !== (state.crypto.direction === 'decrypt') ||
        algo !== elements.cryptoAlgorithm.value ||
        key !== cryptoSecret()
    ) {
        return;
    }
    state.crypto.results = results;
    renderCryptoFiles();
}

function renderCryptoFiles() {
    const { files, results } = state.crypto;
    elements.cryptoDrop.classList.toggle('compact', files.length > 0);
    elements.cryptoFileTable.hidden = !files.length;
    elements.cryptoDownload.hidden = results.filter((r) => r.bytes).length < 2;
    elements.cryptoFileList.innerHTML = files
        .map((file, i) => {
            const result = results[i];
            const outcome = !result
                ? ''
                : result.error
                  ? `<span class="error">${escapeHTML(result.error)}</span>`
                  : `<span class="ok">${escapeHTML(result.name)} · ${formatBytes(result.bytes.length)}</span>`;
            const save = result?.bytes
                ? `<button class="icon-btn" type="button" title="${escapeAttr(t('Save {name}', { name: result.name }))}" data-crypto-save="${i}"><svg class="i"><use href="#i-save" /></svg></button>`
                : '';
            return `<tr><td>${escapeHTML(file.name)}</td><td>${formatBytes(file.bytes.length)}</td><td>${outcome}</td><td>${save}</td></tr>`;
        })
        .join('');
}

function saveCryptoResult(result) {
    saveFile(new Blob([result.bytes], { type: 'application/octet-stream' }), result.name);
}

function handleCryptoFileListClick(event) {
    const button = event.target.closest('[data-crypto-save]');
    const result = button && state.crypto.results[Number(button.dataset.cryptoSave)];
    if (result?.bytes) saveCryptoResult(result);
}

function handleCryptoDownload() {
    state.crypto.results
        .filter((result) => result.bytes)
        .forEach((result, i) => setTimeout(() => saveCryptoResult(result), i * 100));
}

function deriveDecryptedName(original) {
    const name = original.replace(/\.(encrypted|enc|age|p7m)$/i, '');
    return name === original ? `${original}.decrypted` : name || 'decrypted';
}

function seedCryptoKey() {
    const suite = cryptoSuites[elements.cryptoAlgorithm.value];
    state.crypto.madeKey = randomSaltBase64(suite.keyLen);
    elements.cryptoKey.value = state.crypto.madeKey;
    handleCryptoKeyChange();
}

function seedCryptoPair() {
    if (!state.wasmReady) return;
    const pair = generate_key_pair(elements.cryptoAlgorithm.value);
    elements.cryptoPublicKey.value = pair.publicKey;
    elements.cryptoPrivateKey.value = pair.privateKey;
    handleCryptoKeyChange();
}

function clampNumber(value, min, max, fallback) {
    const num = Number(value);
    if (!Number.isFinite(num)) return fallback;
    return Math.min(max, Math.max(min, num));
}

function bytesToBase64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
}

function utf8ToBytes(text) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(text);
    const bytes = new Uint8Array(text.length);
    for (let i = 0; i < text.length; i += 1) bytes[i] = text.charCodeAt(i);
    return bytes;
}

function bytesToUtf8Strict(bytes) {
    if (typeof TextDecoder === 'undefined') return null;
    try {
        return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch (err) {
        return null;
    }
}

function randomSaltBase64(byteLength = 16) {
    const arr = new Uint8Array(byteLength);
    crypto.getRandomValues(arr);
    return bytesToBase64(arr);
}

function sanitizeRandomExclude(value) {
    if (!value) return '';
    const compact = value.replace(/\s+/g, '');
    if (!compact) return '';
    const seen = new Set();
    let result = '';
    for (const ch of compact) {
        if (!seen.has(ch)) {
            seen.add(ch);
            result += ch;
        }
    }
    return result;
}

async function copyText(value, message = t('Copied')) {
    try {
        await navigator.clipboard.writeText(value);
        showCopyFeedback(message);
    } catch (err) {
        console.error(err);
        setStatus(t('Unable to access clipboard'), true);
        showCopyFeedback(t('Failed to copy'));
    }
}

function showCopyFeedback(message) {
    document.querySelector('.toast')?.remove();
    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.setAttribute('role', 'status');
    toast.textContent = message;
    document.body.appendChild(toast);
    toast.addEventListener('animationend', () => toast.remove());
}

function escapeHTML(value = '') {
    const text = value == null ? '' : String(value);
    return text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function escapeAttr(value = '') {
    return escapeHTML(value).replace(/'/g, '&#39;');
}

function normalizeMapResult(value) {
    if (!value) {
        return {};
    }
    if (value instanceof Map) {
        const record = {};
        value.forEach((val, key) => {
            record[String(key)] = typeof val === 'string' ? val : String(val ?? '');
        });
        return record;
    }
    if (typeof value === 'object' && !Array.isArray(value)) {
        const record = {};
        Object.keys(value).forEach((key) => {
            const val = value[key];
            record[key] = typeof val === 'string' ? val : String(val ?? '');
        });
        return record;
    }
    return {};
}

function capitalize(text) {
    if (!text) return '';
    return text.charAt(0).toUpperCase() + text.slice(1);
}

boot();
