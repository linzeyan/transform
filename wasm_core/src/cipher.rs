//! Encrypt / Decrypt. Three kinds of secret: a key both sides share, a password, and a
//! key pair. Every one of them notices a changed ciphertext, and none rests on RSA or
//! elliptic curves alone.
use std::iter::once;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::generic_array::typenum::Unsigned;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::aes::Aes192;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use aes_gcm_siv::Aes256GcmSiv;
use age::armor::ArmoredReader;
use age::secrecy::{ExposeSecret, SecretString};
use ascon_aead::AsconAead128;
use base64::Engine;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use js_sys::Uint8Array;
use serde::Serialize;
use wasm_bindgen::prelude::*;

use crate::random_bytes;

#[path = "cms.rs"]
mod cms;

/// The page tells a wrong secret from a malformed one by this prefix.
const FAILED: &str = "decryption failed";
/// Every shared-key cipher here ends with a tag of this length.
const TAG_LEN: usize = 16;

type Tag = [u8; TAG_LEN];
/// key, nonce, data
type Seal = fn(&[u8], &[u8], &mut [u8]) -> Tag;
/// key, nonce, data, tag
type Open = fn(&[u8], &[u8], &mut [u8], &[u8]) -> bool;

/// A cipher with a key both sides share, working on the data where it lies.
struct Suite {
    id: &'static str,
    key_len: usize,
    nonce_len: usize,
    seal: Seal,
    open: Open,
}

const SUITES: &[Suite] = &[
    aead::<Aes256Gcm>("aes-256-gcm"),
    aead::<AesGcm<Aes192, U12>>("aes-192-gcm"),
    aead::<Aes128Gcm>("aes-128-gcm"),
    aead::<Aes256GcmSiv>("aes-256-gcm-siv"),
    aead::<ChaCha20Poly1305>("chacha20-poly1305"),
    aead::<XChaCha20Poly1305>("xchacha20-poly1305"),
    aead::<AsconAead128>("ascon-aead128"),
];

const fn aead<C: AeadInPlace + KeyInit>(id: &'static str) -> Suite {
    assert!(C::TagSize::USIZE == TAG_LEN);
    Suite {
        id,
        key_len: C::KeySize::USIZE,
        nonce_len: C::NonceSize::USIZE,
        seal: |key, nonce, data| {
            C::new(key.into())
                .encrypt_in_place_detached(nonce.into(), b"", data)
                .expect("no input here is long enough to fail")
                .as_slice()
                .try_into()
                .expect("the tag's length is checked above")
        },
        open: |key, nonce, data, tag| {
            C::new(key.into())
                .decrypt_in_place_detached(nonce.into(), b"", data, tag.into())
                .is_ok()
        },
    }
}

enum Scheme {
    Shared(&'static Suite),
    /// An age file locked with a password (scrypt).
    Password,
    /// An age file for one key pair (ML-KEM-768 with X25519).
    KeyPair,
    /// A CMS file for one ML-KEM-1024 key pair.
    Cms,
}

fn parse_scheme(name: &str) -> Result<Scheme, String> {
    let id = name.trim().to_lowercase().replace('_', "-");
    let id = match id.as_str() {
        "aes" | "aes-gcm" => "aes-256-gcm",
        "chacha20" => "chacha20-poly1305",
        "xchacha20" => "xchacha20-poly1305",
        id => id,
    };
    match id {
        "age-password" => Ok(Scheme::Password),
        "age-key-pair" => Ok(Scheme::KeyPair),
        "cms-ml-kem-1024" => Ok(Scheme::Cms),
        _ => SUITES
            .iter()
            .find(|suite| suite.id == id)
            .map(Scheme::Shared)
            .ok_or_else(|| format!("unsupported algorithm '{name}'")),
    }
}

/// Base64 in either alphabet, padded or not, wrapped over lines or not.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    const ANY: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    let plain: String = text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    ANY.decode(plain).ok()
}

/// A key or nonce as Base64, hex or the characters themselves. For any one length the
/// three are of different lengths, so there is nothing to choose.
fn read_secret(text: &str, len: usize, label: &str) -> Result<Vec<u8>, String> {
    if text.len() == len * 2
        && let Ok(bytes) = hex::decode(text)
    {
        return Ok(bytes);
    }
    match decode_base64(text) {
        Some(bytes) if bytes.len() == len => Ok(bytes),
        _ if text.len() == len => Ok(text.as_bytes().to_vec()),
        decoded => Err(format!(
            "{label} must be {len} bytes (got {})",
            decoded.map_or(text.len(), |bytes| bytes.len())
        )),
    }
}

fn read_or_make(text: Option<String>, len: usize, label: &str) -> Result<Vec<u8>, String> {
    match text.as_deref().map(str::trim) {
        Some(text) if !text.is_empty() => read_secret(text, len, label),
        _ => Ok(random_bytes(len)),
    }
}

fn read_required(text: &str, len: usize, label: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("{label} is required for decryption"));
    }
    read_secret(text, len, label)
}

/// Ciphertext as Base64, hex or an armored age file.
fn read_ciphertext(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text.starts_with("-----BEGIN AGE ") {
        return Ok(text.as_bytes().to_vec());
    }
    let digits: String = text.split_whitespace().collect();
    hex::decode(&digits)
        .ok()
        .or_else(|| decode_base64(&digits))
        .ok_or_else(|| "The ciphertext is not Base64 or hex".into())
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CipherOutput {
    pub algorithm: String,
    pub key_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[wasm_bindgen]
/// Encrypts bytes (UTF-8 text or a file's contents) with a key both sides share, and
/// returns `ciphertextB64` with the `keyB64` and `nonceB64` that open it.
///
/// `algorithm`: `aes-256-gcm`, `aes-192-gcm`, `aes-128-gcm`, `aes-256-gcm-siv`,
/// `chacha20-poly1305`, `xchacha20-poly1305` or `ascon-aead128`.
/// `key`, `nonce`: Base64, hex or plain characters; one left out is drawn at random.
pub fn encrypt_bytes(
    algorithm: &str,
    plaintext: &[u8],
    key: Option<String>,
    nonce: Option<String>,
) -> Result<JsValue, JsValue> {
    encrypt_bytes_internal(algorithm, plaintext, key, nonce)
        .and_then(|out| serde_wasm_bindgen::to_value(&out).map_err(|err| err.to_string()))
        .map_err(|err| JsValue::from_str(&err))
}

pub(crate) fn encrypt_bytes_internal(
    algorithm: &str,
    plaintext: &[u8],
    key: Option<String>,
    nonce: Option<String>,
) -> Result<CipherOutput, String> {
    let Scheme::Shared(suite) = parse_scheme(algorithm)? else {
        return Err(format!(
            "{algorithm} makes a file of its own: use encrypt_armored"
        ));
    };
    let key = read_or_make(key, suite.key_len, "key")?;
    let nonce = read_or_make(nonce, suite.nonce_len, "nonce")?;
    let mut data = plaintext.to_vec();
    let tag = (suite.seal)(&key, &nonce, &mut data);
    data.extend_from_slice(&tag);
    Ok(CipherOutput {
        algorithm: suite.id.into(),
        key_b64: STANDARD.encode(&key),
        nonce_b64: STANDARD.encode(&nonce),
        ciphertext_b64: STANDARD.encode(data),
    })
}

#[wasm_bindgen]
/// Decrypts a ciphertext given as Base64 or hex, an armored age file or a CMS file. `key`
/// is the shared key, the password or the private key; the last two take no `nonce`.
pub fn decrypt_bytes(
    algorithm: &str,
    ciphertext: &str,
    key: &str,
    nonce: &str,
) -> Result<Vec<u8>, JsValue> {
    decrypt_bytes_internal(algorithm, ciphertext, key, nonce).map_err(|err| JsValue::from_str(&err))
}

pub(crate) fn decrypt_bytes_internal(
    algorithm: &str,
    ciphertext: &str,
    key: &str,
    nonce: &str,
) -> Result<Vec<u8>, String> {
    let scheme = parse_scheme(algorithm)?;
    let Scheme::Shared(suite) = scheme else {
        return match scheme {
            Scheme::Cms => cms::decrypt(ciphertext.trim().as_bytes(), key),
            _ => open_age(&scheme, &read_ciphertext(ciphertext)?, key),
        };
    };
    let key = read_required(key, suite.key_len, "key")?;
    let nonce = read_required(nonce, suite.nonce_len, "nonce")?;
    let mut data = read_ciphertext(ciphertext)?;
    let tag = data.split_off(data.len().checked_sub(TAG_LEN).ok_or(FAILED)?);
    if !(suite.open)(&key, &nonce, &mut data, &tag) {
        return Err(FAILED.into());
    }
    Ok(data)
}

#[wasm_bindgen]
/// Encrypts a file. With a shared key: the nonce, drawn fresh, then the ciphertext with
/// its tag. With a password or a public key: an age file, or for `cms-ml-kem-1024` a CMS
/// file in DER.
pub fn encrypt_file(algorithm: &str, data: &[u8], key: &str) -> Result<Uint8Array, JsValue> {
    encrypt_file_internal(algorithm, data, key)
        .map(|out| Uint8Array::from(out.as_slice()))
        .map_err(|err| JsValue::from_str(&err))
}

pub(crate) fn encrypt_file_internal(
    algorithm: &str,
    data: &[u8],
    key: &str,
) -> Result<Vec<u8>, String> {
    let scheme = parse_scheme(algorithm)?;
    let Scheme::Shared(suite) = scheme else {
        return match scheme {
            Scheme::Cms => return cms::encrypt(data, key),
            Scheme::Password => age::encrypt(&password_recipient(key)?, data),
            _ => age::encrypt(&public_key(key)?, data),
        }
        .map_err(|err| err.to_string());
    };
    let key = read_required(key, suite.key_len, "key")?;
    let mut out = Vec::with_capacity(suite.nonce_len + data.len() + TAG_LEN);
    out.extend(random_bytes(suite.nonce_len));
    out.extend_from_slice(data);
    let (nonce, body) = out.split_at_mut(suite.nonce_len);
    let tag = (suite.seal)(&key, nonce, body);
    out.extend_from_slice(&tag);
    Ok(out)
}

#[wasm_bindgen]
/// Reads back what `encrypt_file` wrote.
pub fn decrypt_file(algorithm: &str, data: &[u8], key: &str) -> Result<Uint8Array, JsValue> {
    match parse_scheme(algorithm) {
        Ok(Scheme::Shared(_)) | Err(_) => decrypt_file_internal(algorithm, &mut data.to_vec(), key)
            .map(|plain| Uint8Array::from(&*plain)),
        Ok(Scheme::Cms) => cms::decrypt(data, key).map(|plain| Uint8Array::from(plain.as_slice())),
        Ok(scheme) => open_age(&scheme, data, key).map(|plain| Uint8Array::from(plain.as_slice())),
    }
    .map_err(|err| JsValue::from_str(&err))
}

pub(crate) fn decrypt_file_internal<'a>(
    algorithm: &str,
    data: &'a mut [u8],
    key: &str,
) -> Result<&'a mut [u8], String> {
    let Scheme::Shared(suite) = parse_scheme(algorithm)? else {
        return Err(format!("{algorithm} makes a file of its own"));
    };
    let key = read_required(key, suite.key_len, "key")?;
    if data.len() < suite.nonce_len + TAG_LEN {
        return Err("Too short to be a file this page encrypted".into());
    }
    let (nonce, rest) = data.split_at_mut(suite.nonce_len);
    let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
    if !(suite.open)(&key, nonce, body, tag) {
        return Err(FAILED.into());
    }
    Ok(body)
}

#[wasm_bindgen]
/// Encrypts bytes into text that survives a chat or a mail. `algorithm` is `age-password`
/// (`key` is the password) or `age-key-pair` (`key` is the public key, `age1pq…`), which
/// `age -d` opens, or `cms-ml-kem-1024` (`key` is the public key in PEM), which
/// `openssl cms -decrypt -inform PEM -inkey private.pem` opens.
pub fn encrypt_armored(algorithm: &str, plaintext: &[u8], key: &str) -> Result<String, JsValue> {
    encrypt_armored_internal(algorithm, plaintext, key).map_err(|err| JsValue::from_str(&err))
}

pub(crate) fn encrypt_armored_internal(
    algorithm: &str,
    plaintext: &[u8],
    key: &str,
) -> Result<String, String> {
    match parse_scheme(algorithm)? {
        Scheme::Password => age::encrypt_and_armor(&password_recipient(key)?, plaintext),
        Scheme::KeyPair => age::encrypt_and_armor(&public_key(key)?, plaintext),
        Scheme::Cms => return Ok(cms::pem("CMS", &cms::encrypt(plaintext, key)?)),
        Scheme::Shared(suite) => return Err(format!("{} has no armored form", suite.id)),
    }
    .map_err(|err| err.to_string())
}

/// scrypt with N = 2^17, OWASP's minimum: 128 MB for as long as it runs.
const AGE_WORK_FACTOR: u8 = 17;
/// 2^20 takes 1 GB, about what a page can still ask for; `age` itself writes 2^18.
const AGE_MAX_WORK_FACTOR: u8 = 20;

fn password(text: &str) -> Result<SecretString, String> {
    if text.is_empty() {
        return Err("Enter a password".into());
    }
    Ok(text.to_owned().into())
}

fn password_recipient(text: &str) -> Result<age::scrypt::Recipient, String> {
    let mut recipient = age::scrypt::Recipient::new(password(text)?);
    recipient.set_work_factor(AGE_WORK_FACTOR);
    Ok(recipient)
}

fn public_key(text: &str) -> Result<age::pq::Recipient, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Enter the public key".into());
    }
    text.parse()
        .map_err(|_| "Not a public key this page can use: it starts with age1pq1".into())
}

fn private_key(text: &str) -> Result<age::pq::Identity, String> {
    // A key file has comment lines above the key, and a one-line field joins them to it.
    text.find("AGE-SECRET-KEY-")
        .and_then(|start| text[start..].split_whitespace().next()?.parse().ok())
        .ok_or_else(|| {
            "Not a private key this page can use: it starts with AGE-SECRET-KEY-PQ-1".into()
        })
}

fn open_age(scheme: &Scheme, data: &[u8], key: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;

    let (scrypt, pq);
    let identity: &dyn age::Identity = if matches!(scheme, Scheme::Password) {
        let mut identity = age::scrypt::Identity::new(password(key)?);
        identity.set_max_work_factor(AGE_MAX_WORK_FACTOR);
        scrypt = identity;
        &scrypt
    } else {
        pq = private_key(key)?;
        &pq
    };
    let reason = |err: age::DecryptError| match err {
        age::DecryptError::InvalidHeader | age::DecryptError::UnknownFormat => {
            "Not an age file".to_string()
        }
        age::DecryptError::Io(_) => "Not an age file".to_string(),
        age::DecryptError::ExcessiveWork { .. } => {
            "This file needs more memory than a page can use: open it with the age command"
                .to_string()
        }
        _ => FAILED.to_string(),
    };
    let mut plain = Vec::with_capacity(data.len());
    age::Decryptor::new_buffered(ArmoredReader::new(data))
        .and_then(|decryptor| decryptor.decrypt(once(identity)))
        .map_err(reason)?
        .read_to_end(&mut plain)
        .map_err(|_| FAILED)?;
    Ok(plain)
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyPair {
    pub public_key: String,
    pub private_key: String,
}

#[wasm_bindgen]
/// A new `publicKey` and `privateKey`. For `age-key-pair`, `age1pq1…` and
/// `AGE-SECRET-KEY-PQ-1…` as `age-keygen -pq` makes them; for `cms-ml-kem-1024`, both in
/// PEM as `openssl genpkey -algorithm ML-KEM-1024` makes them.
pub fn generate_key_pair(algorithm: &str) -> Result<JsValue, JsValue> {
    generate_key_pair_internal(algorithm)
        .and_then(|pair| serde_wasm_bindgen::to_value(&pair).map_err(|err| err.to_string()))
        .map_err(|err| JsValue::from_str(&err))
}

pub(crate) fn generate_key_pair_internal(algorithm: &str) -> Result<KeyPair, String> {
    match parse_scheme(algorithm)? {
        Scheme::KeyPair => {
            let identity = age::pq::Identity::generate();
            Ok(KeyPair {
                public_key: identity.to_public().to_string(),
                private_key: identity.to_string().expose_secret().to_string(),
            })
        }
        Scheme::Cms => Ok(cms::generate_key_pair()),
        _ => Err(format!("{algorithm} has no key pair")),
    }
}

#[cfg(test)]
#[path = "cipher_tests.rs"]
mod tests;
