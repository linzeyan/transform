//! CMS files locked with one ML-KEM-1024 public key, in the form the CNSA 2.0 profile of
//! S/MIME asks for. `openssl cms` (3.6 or later) reads and writes them.
use std::borrow::Cow;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::aes::cipher::generic_array::typenum::Unsigned;
use aes_gcm::{AeadCore, Aes256Gcm, Tag as GcmTag};
use aes_kw::KekAes256;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use der::asn1::{AnyRef, ObjectIdentifier, OctetStringRef};
use der::{Decode, Encode, Reader, Sequence, SliceReader, Tag, TagNumber, Tagged};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Generate};
use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use ml_kem::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use super::{FAILED, KeyPair, TAG_LEN, decode_base64, read_ciphertext};
use crate::random_bytes;

const fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(text)
}

const DATA: ObjectIdentifier = oid("1.2.840.113549.1.7.1");
const ENVELOPED_DATA: ObjectIdentifier = oid("1.2.840.113549.1.7.3");
const AUTH_ENVELOPED_DATA: ObjectIdentifier = oid("1.2.840.113549.1.9.16.1.23");
const KEM_RECIPIENT: ObjectIdentifier = oid("1.2.840.113549.1.9.16.13.3");
const ML_KEM_1024: ObjectIdentifier = oid("2.16.840.1.101.3.4.4.3");
const HKDF_SHA256: ObjectIdentifier = oid("1.2.840.113549.1.9.16.3.28");
const HKDF_SHA384: ObjectIdentifier = oid("1.2.840.113549.1.9.16.3.29");
const HKDF_SHA512: ObjectIdentifier = oid("1.2.840.113549.1.9.16.3.30");
const AES256_WRAP: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.45");
const AES256_WRAP_PAD: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.48");
const AES256_GCM: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.46");

const KEY_LEN: usize = 32;
/// Both key wraps add 8 bytes to a 32-byte key.
const WRAPPED_KEY_LEN: usize = KEY_LEN + 8;
const NONCE_LEN: usize = <Aes256Gcm as AeadCore>::NonceSize::USIZE;

/// Far more recipients than a real file has; without a limit a crafted one fills the memory.
const MAX_CHILDREN: usize = 10_000;

const UNREADABLE: &str = "Not a CMS file this page can read";

#[derive(Clone, Copy, Sequence)]
struct Algorithm<'a> {
    oid: ObjectIdentifier,
    parameters: Option<AnyRef<'a>>,
}

impl Algorithm<'_> {
    const fn plain(oid: ObjectIdentifier) -> Self {
        Self {
            oid,
            parameters: None,
        }
    }
}

/// KEMRecipientInfo, RFC 9629 section 3.
#[derive(Sequence)]
struct KemRecipient<'a> {
    version: u8,
    recipient: AnyRef<'a>,
    kem: Algorithm<'a>,
    kem_ciphertext: &'a OctetStringRef,
    kdf: Algorithm<'a>,
    wrap_key_len: u16,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    keying_material: Option<&'a OctetStringRef>,
    wrap: Algorithm<'a>,
    wrapped_key: &'a OctetStringRef,
}

impl KemRecipient<'_> {
    fn is_supported(&self) -> bool {
        [HKDF_SHA256, HKDF_SHA384, HKDF_SHA512].contains(&self.kdf.oid)
            && [AES256_WRAP, AES256_WRAP_PAD].contains(&self.wrap.oid)
            && usize::from(self.wrap_key_len) == KEY_LEN
    }
}

/// CMSORIforKEMOtherInfo, RFC 9629 section 5: what ties the derived key to its use.
#[derive(Sequence)]
struct WrapInfo<'a> {
    wrap: Algorithm<'a>,
    wrap_key_len: u16,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    keying_material: Option<&'a OctetStringRef>,
}

/// RFC 5084 section 3.2.
#[derive(Sequence)]
struct GcmParameters<'a> {
    nonce: &'a OctetStringRef,
    #[asn1(default = "gcm_default_tag_len")]
    tag_len: u8,
}

fn gcm_default_tag_len() -> u8 {
    12
}

fn children(value: &[u8]) -> der::Result<Vec<AnyRef<'_>>> {
    let mut reader = SliceReader::new(value)?;
    let mut found = Vec::new();
    while !reader.is_finished() {
        if found.len() == MAX_CHILDREN {
            return Err(der::ErrorKind::Failed.into());
        }
        found.push(AnyRef::decode(&mut reader)?);
    }
    Ok(found)
}

fn context(number: u32, constructed: bool) -> Tag {
    Tag::ContextSpecific {
        constructed,
        number: TagNumber(number),
    }
}

fn wrapping_key(recipient: &KemRecipient, shared: &[u8]) -> Result<Option<KekAes256>, der::Error> {
    let info = WrapInfo {
        wrap: recipient.wrap,
        wrap_key_len: recipient.wrap_key_len,
        keying_material: recipient.keying_material,
    }
    .to_der()?;
    let mut key = Zeroizing::new([0; KEY_LEN]);
    let made = match recipient.kdf.oid {
        HKDF_SHA256 => Hkdf::<Sha256>::new(None, shared).expand(&info, key.as_mut()),
        HKDF_SHA384 => Hkdf::<Sha384>::new(None, shared).expand(&info, key.as_mut()),
        HKDF_SHA512 => Hkdf::<Sha512>::new(None, shared).expand(&info, key.as_mut()),
        _ => return Ok(None),
    };
    made.expect("HKDF gives 32 bytes with every hash above");
    Ok((usize::from(recipient.wrap_key_len) == KEY_LEN).then(|| KekAes256::from(*key)))
}

// ---- Writing ----

/// The tag and length in front of `len` bytes.
fn header(tag: Tag, len: usize) -> der::Result<Vec<u8>> {
    der::Header::new(tag, der::Length::try_from(len)?).to_der()
}

fn wrapped(tag: Tag, content: &[&[u8]]) -> der::Result<Vec<u8>> {
    let mut out = header(tag, content.iter().map(|part| part.len()).sum())?;
    content.iter().for_each(|part| out.extend_from_slice(part));
    Ok(out)
}

pub(super) fn encrypt(data: &[u8], key: &str) -> Result<Vec<u8>, String> {
    seal(data, &public_key(key)?).map_err(|err| err.to_string())
}

fn seal(data: &[u8], recipient_key: &EncapsulationKey) -> der::Result<Vec<u8>> {
    let content_key = Zeroizing::new(random_bytes(KEY_LEN));
    let nonce = random_bytes(NONCE_LEN);
    let (kem_ciphertext, shared) = recipient_key.encapsulate();
    let shared = Zeroizing::new(shared);
    let key_id = key_id(recipient_key);
    let mut recipient = KemRecipient {
        version: 0,
        recipient: AnyRef::new(context(0, false), &key_id)?,
        kem: Algorithm::plain(ML_KEM_1024),
        kem_ciphertext: OctetStringRef::new(&kem_ciphertext)?,
        kdf: Algorithm::plain(HKDF_SHA384),
        wrap_key_len: KEY_LEN as u16,
        keying_material: None,
        wrap: Algorithm::plain(AES256_WRAP_PAD),
        wrapped_key: OctetStringRef::new(&[])?,
    };
    let wrapped_key = wrapping_key(&recipient, &shared)?
        .expect("written with a KDF listed there")
        .wrap_with_padding_vec(&content_key)
        .expect("32 bytes can be wrapped");
    recipient.wrapped_key = OctetStringRef::new(&wrapped_key)?;

    let recipients = wrapped(
        Tag::Set,
        &[&wrapped(
            context(4, true),
            &[&KEM_RECIPIENT.to_der()?, &recipient.to_der()?],
        )?],
    )?;
    let parameters = GcmParameters {
        nonce: OctetStringRef::new(&nonce)?,
        tag_len: TAG_LEN as u8,
    }
    .to_der()?;
    let cipher = Algorithm {
        oid: AES256_GCM,
        parameters: Some(AnyRef::try_from(parameters.as_slice())?),
    };
    let content_head = [
        DATA.to_der()?,
        cipher.to_der()?,
        header(context(0, false), data.len())?,
    ]
    .concat();
    // Everything in front of the ciphertext, innermost length first, so that a large file
    // is copied once and encrypted where it lies.
    let tail_len = 2 + TAG_LEN;
    let mut head = [
        0u8.to_der()?,
        recipients,
        header(Tag::Sequence, content_head.len() + data.len())?,
        content_head,
    ]
    .concat();
    for (tag, before) in [
        (Tag::Sequence, vec![]),
        (context(0, true), AUTH_ENVELOPED_DATA.to_der()?),
        (Tag::Sequence, vec![]),
    ] {
        let len = head.len() + data.len() + tail_len;
        head = [before, header(tag, len)?, head].concat();
    }

    let mut out = Vec::with_capacity(head.len() + data.len() + tail_len);
    out.extend_from_slice(&head);
    out.extend_from_slice(data);
    let tag = Aes256Gcm::new_from_slice(&content_key)
        .expect("a 32-byte key")
        .encrypt_in_place_detached(nonce.as_slice().into(), b"", &mut out[head.len()..])
        .expect("no input here is long enough to fail");
    out.extend(header(Tag::OctetString, TAG_LEN)?);
    out.extend_from_slice(&tag);
    Ok(out)
}

// ---- Reading ----

pub(super) fn decrypt(file: &[u8], key: &str) -> Result<Vec<u8>, String> {
    let key = private_key(key)?;
    let file = read_file(file)?;
    // OpenSSL's -stream leaves every length open.
    if file.get(1) == Some(&0x80) {
        return Err("This CMS file was written as a stream: make it without -stream".into());
    }
    let (kind, content) = content_info(&file).map_err(|_| UNREADABLE)?;
    match kind {
        AUTH_ENVELOPED_DATA => open(content, &key),
        ENVELOPED_DATA => Err(
            "Nothing in this CMS file shows whether it was changed: make it with AES-256-GCM"
                .into(),
        ),
        _ => Err("This CMS file is not encrypted".into()),
    }
}

/// DER as it is, or taken out of PEM, a mail (what `openssl cms` writes when no format is
/// named; every header has a colon, Base64 never does), Base64 or hex.
fn read_file(file: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    if file.first() == Some(&0x30) {
        return Ok(file.into());
    }
    let text = std::str::from_utf8(file).map_err(|_| UNREADABLE)?.trim();
    let body = pem_body(text, "CMS").or_else(|| {
        let (headers, body) = ["\n\n", "\r\n\r\n"]
            .iter()
            .find_map(|blank| text.split_once(blank))?;
        headers.contains(':').then_some(body)
    });
    match body {
        Some(body) => decode_base64(body).ok_or_else(|| UNREADABLE.into()),
        None => read_ciphertext(text),
    }
    .map(Cow::Owned)
}

fn content_info(file: &[u8]) -> der::Result<(ObjectIdentifier, &[u8])> {
    let outer = AnyRef::from_der(file)?;
    outer.tag().assert_eq(Tag::Sequence)?;
    match children(outer.value())?[..] {
        [kind, content] => {
            let kind = kind.decode_as()?;
            content.tag().assert_eq(context(0, true))?;
            let inner = AnyRef::from_der(content.value())?;
            inner.tag().assert_eq(Tag::Sequence)?;
            Ok((kind, inner.value()))
        }
        _ => Err(der::ErrorKind::Failed.into()),
    }
}

struct Sealed<'a> {
    recipients: Vec<AnyRef<'a>>,
    cipher: Algorithm<'a>,
    data: &'a [u8],
    tag: &'a [u8],
    /// What the tag covers besides the data.
    attributes: Vec<u8>,
}

fn auth_enveloped_data(content: &[u8]) -> der::Result<Sealed<'_>> {
    let mut fields = children(content)?;
    // The originator's certificates and the unauthenticated attributes say nothing needed here.
    fields.retain(|field| ![context(0, true), context(2, true)].contains(&field.tag()));
    // Stored as [1], authenticated as the SET OF they are (RFC 5083 section 2.2).
    let attributes = match fields
        .iter()
        .position(|field| field.tag() == context(1, true))
    {
        Some(at) => wrapped(Tag::Set, &[fields.remove(at).value()])?,
        None => Vec::new(),
    };
    let [_version, recipients, info, tag] = fields[..] else {
        return Err(der::ErrorKind::Failed.into());
    };
    recipients.tag().assert_eq(Tag::Set)?;
    info.tag().assert_eq(Tag::Sequence)?;
    let [_kind, cipher, data] = children(info.value())?[..] else {
        return Err(der::ErrorKind::Failed.into());
    };
    data.tag().assert_eq(context(0, false))?;
    Ok(Sealed {
        recipients: children(recipients.value())?,
        cipher: cipher.decode_as()?,
        data: data.value(),
        tag: tag.decode_as::<&OctetStringRef>()?.as_bytes(),
        attributes,
    })
}

/// The recipient's entry, when it is one for an ML-KEM-1024 key.
fn kem_recipient<'a>(entry: &AnyRef<'a>) -> der::Result<Option<KemRecipient<'a>>> {
    if entry.tag() != context(4, true) {
        return Ok(None);
    }
    let [kind, value] = children(entry.value())?[..] else {
        return Err(der::ErrorKind::Failed.into());
    };
    if kind.decode_as::<ObjectIdentifier>()? != KEM_RECIPIENT {
        return Ok(None);
    }
    let recipient: KemRecipient = value.decode_as()?;
    Ok((recipient.kem.oid == ML_KEM_1024).then_some(recipient))
}

fn open(content: &[u8], key: &DecapsulationKey) -> Result<Vec<u8>, String> {
    let sealed = auth_enveloped_data(content).map_err(|_| UNREADABLE)?;
    let mut ours = Vec::new();
    for entry in &sealed.recipients {
        ours.extend(kem_recipient(entry).map_err(|_| UNREADABLE)?);
    }
    if ours.is_empty() {
        return Err("This CMS file is not locked with an ML-KEM-1024 key".into());
    }
    if sealed.cipher.oid != AES256_GCM {
        return Err("This CMS file is not encrypted with AES-256-GCM".into());
    }
    let parameters: GcmParameters = sealed
        .cipher
        .parameters
        .and_then(|parameters| parameters.decode_as().ok())
        .ok_or(UNREADABLE)?;
    let nonce = parameters.nonce.as_bytes();
    if nonce.len() != NONCE_LEN
        || usize::from(parameters.tag_len) != TAG_LEN
        || sealed.tag.len() != TAG_LEN
    {
        return Err(UNREADABLE.into());
    }
    let content_key = ours
        .iter()
        .find_map(|recipient| content_key(recipient, key))
        .ok_or_else(|| {
            if ours.iter().all(KemRecipient::is_supported) {
                FAILED
            } else {
                "This CMS file has a key this page cannot unwrap: it reads HKDF with AES-256 key wrap"
            }
        })?;
    let mut data = sealed.data.to_vec();
    Aes256Gcm::new_from_slice(content_key.as_slice())
        .expect("a 32-byte key")
        .decrypt_in_place_detached(
            nonce.into(),
            &sealed.attributes,
            &mut data,
            GcmTag::from_slice(sealed.tag),
        )
        .map_err(|_| FAILED)?;
    Ok(data)
}

fn content_key(recipient: &KemRecipient, key: &DecapsulationKey) -> Option<Zeroizing<Vec<u8>>> {
    let wrapped = recipient.wrapped_key.as_bytes();
    if wrapped.len() != WRAPPED_KEY_LEN {
        return None;
    }
    let ciphertext = recipient.kem_ciphertext.as_bytes();
    let shared = Zeroizing::new(key.decapsulate_slice(ciphertext).ok()?);
    let wrapping_key = wrapping_key(recipient, &shared).ok()??;
    match recipient.wrap.oid {
        AES256_WRAP => wrapping_key.unwrap_vec(wrapped),
        AES256_WRAP_PAD => wrapping_key.unwrap_with_padding_vec(wrapped),
        _ => return None,
    }
    .ok()
    .filter(|key| key.len() == KEY_LEN)
    .map(Zeroizing::new)
}

// ---- Keys and PEM ----

pub(super) fn generate_key_pair() -> KeyPair {
    let key = DecapsulationKey::generate();
    let private = key.to_pkcs8_der().expect("a key made from its seed");
    let public = key.encapsulation_key().to_public_key_der();
    KeyPair {
        public_key: pem("PUBLIC KEY", public.expect("a public key").as_bytes()),
        private_key: pem("PRIVATE KEY", private.as_bytes()),
    }
}

/// The subject key identifier `openssl x509` gives a certificate for this key.
fn key_id(key: &EncapsulationKey) -> [u8; 20] {
    use ml_kem::KeyExport;
    Sha1::digest(key.to_bytes()).into()
}

fn public_key(text: &str) -> Result<EncapsulationKey, String> {
    if text.trim().is_empty() {
        return Err("Enter the public key".into());
    }
    pem_body(text, "PUBLIC KEY")
        .and_then(decode_base64)
        .and_then(|der| EncapsulationKey::from_public_key_der(&der).ok())
        .ok_or_else(|| {
            "Not a public key this page can use: an ML-KEM-1024 key starts with -----BEGIN PUBLIC KEY-----"
                .into()
        })
}

fn private_key(text: &str) -> Result<DecapsulationKey, String> {
    pem_body(text, "PRIVATE KEY")
        .and_then(decode_base64)
        .and_then(|der| read_private_key(&der).ok().flatten())
        .ok_or_else(|| {
            "Not a private key this page can use: an ML-KEM-1024 key starts with -----BEGIN PRIVATE KEY-----"
                .into()
        })
}

/// RFC 9935 section 6: the seed, the expanded key, or both, which then have to agree.
#[allow(deprecated)]
fn read_private_key(file: &[u8]) -> der::Result<Option<DecapsulationKey>> {
    let from_seed = |seed: &[u8]| Some(DecapsulationKey::from_seed(seed.try_into().ok()?));
    let from_expanded = |key: &[u8]| DecapsulationKey::from_expanded(key.try_into().ok()?).ok();

    let fields = children(AnyRef::from_der(file)?.value())?;
    let [_version, algorithm, key, ..] = fields[..] else {
        return Ok(None);
    };
    if algorithm.decode_as::<Algorithm>()?.oid != ML_KEM_1024 {
        return Ok(None);
    }
    let key = AnyRef::from_der(key.decode_as::<&OctetStringRef>()?.as_bytes())?;
    Ok(match key.tag() {
        Tag::OctetString => from_expanded(key.value()),
        Tag::Sequence => match children(key.value())?[..] {
            [seed, expanded] => from_seed(seed.value())
                .filter(|key| from_expanded(expanded.value()).as_ref() == Some(key)),
            _ => None,
        },
        tag if tag == context(0, false) => from_seed(key.value()),
        _ => None,
    })
}

pub(super) fn pem(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("Base64 is ASCII"));
        out.push('\n');
    }
    out + &format!("-----END {label}-----\n")
}

/// What is between the lines of a PEM block, even when a one-line field joined them.
fn pem_body<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(&format!("-----BEGIN {label}-----"))?;
    rest.split_once("-----END").map(|(body, _)| body)
}

#[cfg(test)]
#[path = "cms_tests.rs"]
mod tests;
