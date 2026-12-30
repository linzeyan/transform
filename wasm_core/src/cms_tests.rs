use super::*;

const MESSAGE: &str = "Meet at 10. 十點見。";

/// Written by OpenSSL 3.6.5 on 2026-12-30 for the key whose seed is 00 01 02 … 3f.
macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../tests/fixtures/cms/", $name)).as_slice()
    };
}

const KEY: &[u8] = fixture!("key-seed.pem");

fn text(file: &[u8]) -> &str {
    std::str::from_utf8(file).unwrap()
}

fn open_with_key(file: &[u8]) -> Result<String, String> {
    decrypt(file, text(KEY)).map(|plain| String::from_utf8(plain).unwrap())
}

fn der_of(pem: &str, label: &str) -> Vec<u8> {
    decode_base64(pem_body(pem, label).unwrap()).unwrap()
}

#[test]
fn files_made_by_openssl_open() {
    for (name, file) in [
        ("HKDF-SHA256, AES wrap, DER", fixture!("sha256-wrap.p7m")),
        (
            "HKDF-SHA384, padded wrap, PEM",
            fixture!("sha384-wrap-pad.pem"),
        ),
        ("HKDF-SHA512", fixture!("sha512-wrap.pem")),
        ("a mail, openssl's default output", fixture!("mail.txt")),
        (
            "the last of four recipients",
            fixture!("four-recipients.pem"),
        ),
        // Not by OpenSSL's command line, which cannot add them; it does open this file.
        ("authenticated attributes", fixture!("attributes.p7m")),
    ] {
        assert_eq!(open_with_key(file).as_deref(), Ok(MESSAGE), "{name}");
    }
}

/// Pasted text arrives with its line breaks changed or gone, or as bare Base64 or hex.
#[test]
fn a_file_opens_however_its_text_was_pasted() {
    let pem = text(fixture!("sha384-wrap-pad.pem"));
    let der = fixture!("sha256-wrap.p7m");
    for pasted in [
        pem.replace('\n', "\r\n"),
        pem.replace('\n', ""),
        pem.replace('\n', " "),
        format!("Here it is:\n\n{pem}\nBye"),
        text(fixture!("mail.txt")).replace('\n', "\r\n"),
        STANDARD.encode(der),
        hex::encode(der),
        format!("\n{}\n\n", STANDARD.encode(der)),
        format!("{}\r\n\r\n", hex::encode(der)),
    ] {
        assert_eq!(
            open_with_key(pasted.as_bytes()).as_deref(),
            Ok(MESSAGE),
            "{pasted}"
        );
    }
}

#[test]
fn every_form_of_a_private_key_opens_the_file() {
    for (form, key) in [
        ("seed", KEY),
        ("expanded", fixture!("key-expanded.pem")),
        ("both", fixture!("key-both.pem")),
    ] {
        for key in [text(key).to_string(), text(key).replace('\n', "")] {
            let plain = decrypt(fixture!("sha256-wrap.p7m"), &key);
            assert_eq!(plain.as_deref(), Ok(MESSAGE.as_bytes()), "{form}");
        }
    }
}

/// RFC 9935 section 8: a key whose seed and expanded half differ must be rejected.
#[test]
fn a_private_key_that_contradicts_itself_is_rejected() {
    let both = der_of(text(fixture!("key-both.pem")), "PRIVATE KEY");
    let seed = der_of(text(KEY), "PRIVATE KEY");
    let seed_at = both
        .windows(64)
        .position(|window| window == &seed[seed.len() - 64..])
        .unwrap();
    for changed in [seed_at, seed_at + 63, seed_at + 64 + 4, both.len() - 1] {
        let mut key = both.clone();
        key[changed] ^= 1;
        let key = pem("PRIVATE KEY", &key);
        assert!(
            decrypt(fixture!("sha256-wrap.p7m"), &key).is_err(),
            "{changed}"
        );
    }
}

#[test]
fn what_this_page_locks_only_its_own_key_opens() {
    let pair = generate_key_pair();
    let file = encrypt(MESSAGE.as_bytes(), &pair.public_key).unwrap();
    let plain = decrypt(&file, &pair.private_key).unwrap();
    assert_eq!(plain, MESSAGE.as_bytes());
    assert_eq!(decrypt(&file, text(KEY)), Err(FAILED.to_string()));

    let again = encrypt(MESSAGE.as_bytes(), &pair.public_key).unwrap();
    assert_ne!(file, again, "each file gets its own key and nonce");
}

/// The length fields take one byte more at 128, 256 and 65,536.
#[test]
fn files_of_every_length_come_back() {
    let pair = generate_key_pair();
    for len in [0, 1, 127, 128, 255, 256, 65_535, 65_536, 1 << 20] {
        let data: Vec<u8> = (0..len).map(|at| at as u8).collect();
        let file = encrypt(&data, &pair.public_key).unwrap();
        assert!(
            decrypt(&file, &pair.private_key).unwrap() == data,
            "{len} bytes"
        );
    }
}

/// What the CNSA 2.0 profile of S/MIME (draft-becker-cnsa2-smime-profile) requires.
#[test]
fn files_follow_the_cnsa_2_profile() {
    let pair = generate_key_pair();
    let file = encrypt(MESSAGE.as_bytes(), &pair.public_key).unwrap();
    let (kind, content) = content_info(&file).unwrap();
    assert_eq!(kind, AUTH_ENVELOPED_DATA);
    let sealed = auth_enveloped_data(content).unwrap();
    assert_eq!(sealed.cipher.oid, AES256_GCM);
    let gcm: GcmParameters = sealed.cipher.parameters.unwrap().decode_as().unwrap();
    assert_eq!((gcm.nonce.as_bytes().len(), gcm.tag_len), (12, 16));

    let recipient = kem_recipient(&sealed.recipients[0]).unwrap().unwrap();
    assert_eq!(recipient.version, 0);
    assert_eq!(recipient.kdf.oid, HKDF_SHA384);
    assert_eq!(recipient.wrap.oid, AES256_WRAP_PAD);
    assert_eq!(recipient.wrap_key_len, 32);
    assert!(recipient.keying_material.is_none());
    for algorithm in [recipient.kem, recipient.kdf, recipient.wrap] {
        assert!(algorithm.parameters.is_none());
    }
}

/// A changed byte may leave the message as it was (a name nothing depends on), but it
/// never gives another message.
#[test]
fn a_changed_file_never_opens_as_something_else() {
    let file = fixture!("sha256-wrap.p7m");
    let key = private_key(text(KEY)).unwrap();
    let opened = (0..file.len())
        .filter(|at| {
            let mut changed = file.to_vec();
            changed[*at] ^= 1;
            let Ok((AUTH_ENVELOPED_DATA, content)) = content_info(&changed) else {
                return false;
            };
            open(content, &key).is_ok_and(|plain| {
                assert_eq!(plain, MESSAGE.as_bytes(), "byte {at}");
                true
            })
        })
        .count();
    assert!(opened < 80, "{opened} bytes can change unnoticed");
    for len in 0..file.len() {
        assert!(
            decrypt(&file[..len], text(KEY)).is_err(),
            "cut to {len} bytes"
        );
    }
}

#[test]
fn a_file_that_cannot_be_opened_says_why() {
    let error = |file: &[u8]| open_with_key(file).unwrap_err();
    assert!(error(fixture!("cbc.pem")).contains("make it with AES-256-GCM"));
    assert!(error(fixture!("stream.p7m")).contains("without -stream"));
    assert!(error(fixture!("ml-kem-768.pem")).contains("not locked with an ML-KEM-1024 key"));
    assert_eq!(
        error(b"-----BEGIN CMS-----\nMAA=\n-----END CMS-----"),
        UNREADABLE
    );
    assert_eq!(error(b"\xff\xfe"), UNREADABLE);
    assert!(error(fixture!("aes128-wrap.pem")).contains("HKDF with AES-256 key wrap"));
    assert!(error(fixture!("aes-128-gcm.pem")).contains("not encrypted with AES-256-GCM"));
}

/// The key wrap crate subtracts from a length it never checks.
#[test]
fn a_wrapped_key_of_another_length_is_refused() {
    let key = private_key(text(KEY)).unwrap();
    let (_, content) = content_info(fixture!("sha256-wrap.p7m")).unwrap();
    let sealed = auth_enveloped_data(content).unwrap();
    let mut recipient = kem_recipient(&sealed.recipients[0]).unwrap().unwrap();
    assert!(content_key(&recipient, &key).is_some());
    let mut other = [0; 48];
    other[..4].copy_from_slice(&[0xa6, 0x59, 0x59, 0xa6]);
    for len in [0, 8, 16, 32, 48] {
        recipient.wrapped_key = OctetStringRef::new(&other[..len]).unwrap();
        for wrap in [AES256_WRAP, AES256_WRAP_PAD] {
            recipient.wrap = Algorithm::plain(wrap);
            assert!(content_key(&recipient, &key).is_none(), "{len} bytes");
        }
    }
}

/// Two bytes are one element, so a small upload could ask for gigabytes of them.
#[test]
fn a_file_of_nothing_but_elements_is_refused() {
    let nulls = |count| [5, 0].repeat(count);
    assert_eq!(children(&nulls(MAX_CHILDREN)).unwrap().len(), MAX_CHILDREN);
    assert!(children(&nulls(MAX_CHILDREN + 1)).is_err());
}

#[test]
fn a_key_of_another_kind_is_refused() {
    let file = fixture!("sha256-wrap.p7m");
    let public = generate_key_pair().public_key;
    for key in ["", "age1pq1qqqq", text(KEY), &public.replace("MII", "MIJ")] {
        assert!(encrypt(b"x", key).is_err(), "{key}");
    }
    for key in [
        "",
        "AGE-SECRET-KEY-PQ-1QQQQ",
        &public,
        &pem("PRIVATE KEY", b"0"),
    ] {
        let error = decrypt(file, key).unwrap_err();
        assert!(error.starts_with("Not a private key"), "{error}");
    }
}
