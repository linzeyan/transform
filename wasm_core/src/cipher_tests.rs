use super::*;

const MESSAGE: &str = "Meet at 10. 十點見。";

struct Vector {
    cipher: &'static str,
    key: &'static str,
    nonce: &'static str,
    plain: &'static str,
    sealed: &'static str,
}

/// From other implementations, 2026-12-28: AES-GCM and ChaCha20-Poly1305 by Node (OpenSSL),
/// AES-GCM-SIV by Python's cryptography, XChaCha20-Poly1305 by libsodium, and Ascon's own
/// known answers (ascon-c, LWC_AEAD_KAT_128_128, count 793).
const VECTORS: &[Vector] = &[
    Vector {
        cipher: "aes-256-gcm",
        key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce: "f0f1f2f3f4f5f6f7f8f9fafb",
        plain: "4d6565742061742031302e20e58d81e9bb9ee8a68be38082",
        sealed: "246326745c5ba654aec7d9ba6bc7e35fab7fb164b3e4cf1aa13952310313548edac2dbc76e610492",
    },
    Vector {
        cipher: "aes-192-gcm",
        key: "000102030405060708090a0b0c0d0e0f1011121314151617",
        nonce: "f0f1f2f3f4f5f6f7f8f9fafb",
        plain: "4d6565742061742031302e20e58d81e9bb9ee8a68be38082",
        sealed: "a19c6849ac010e3a74d1e871eaa3c7361866ae03f2b4a6250357593057cf7ac3e301b9766e87f713",
    },
    Vector {
        cipher: "aes-128-gcm",
        key: "000102030405060708090a0b0c0d0e0f",
        nonce: "f0f1f2f3f4f5f6f7f8f9fafb",
        plain: "4d6565742061742031302e20e58d81e9bb9ee8a68be38082",
        sealed: "5c7f83071ab9115402cc1190328d2c9efe11cb92602877cf562c31871d50a5907e75e2cbf2bdda15",
    },
    Vector {
        cipher: "aes-256-gcm-siv",
        key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce: "f0f1f2f3f4f5f6f7f8f9fafb",
        plain: "4d6565742061742031302e20e58d81e9bb9ee8a68be38082",
        sealed: "f6b44bd6d273fd8ec224d3ff2f41490fc80dbb21644254dd9683f5a3ba5b7dbd3f7cacace21b4a3e",
    },
    Vector {
        cipher: "chacha20-poly1305",
        key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce: "f0f1f2f3f4f5f6f7f8f9fafb",
        plain: "4d6565742061742031302e20e58d81e9bb9ee8a68be38082",
        sealed: "8d295bb2a7c9aaf76eceb5dd62a0b9388e154c34896063c85fbb4e88ab84ab394f6c43b07f15930a",
    },
    Vector {
        cipher: "xchacha20-poly1305",
        key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce: "f0f1f2f3f4f5f6f7f8f9fafbfcfdfefff0f1f2f3f4f5f6f7",
        plain: "4d6565742061742031302e20e58d81e9bb9ee8a68be38082",
        sealed: "62baa639e0a51cd2f4d9b52e6aafaee99da60b0003d187d427cacf16e9be53873e554abc2da93152",
    },
    Vector {
        cipher: "ascon-aead128",
        key: "000102030405060708090a0b0c0d0e0f",
        nonce: "101112131415161718191a1b1c1d1e1f",
        plain: "202122232425262728292a2b2c2d2e2f3031323334353637",
        sealed: "e8c3deee246cc5eae3e872313897a2bb6089aa3e15e80307f2d00b0754cb343b0ea742a196423647",
    },
];

#[test]
fn ciphers_agree_with_other_implementations() {
    assert_eq!(VECTORS.len(), SUITES.len(), "every cipher has a vector");
    for v in VECTORS {
        let plain = hex::decode(v.plain).unwrap();
        let out =
            encrypt_bytes_internal(v.cipher, &plain, Some(v.key.into()), Some(v.nonce.into()))
                .expect(v.cipher);
        assert_eq!(
            hex::encode(STANDARD.decode(&out.ciphertext_b64).unwrap()),
            v.sealed,
            "{}",
            v.cipher
        );
        let opened = decrypt_bytes_internal(v.cipher, v.sealed, v.key, v.nonce).expect(v.cipher);
        assert_eq!(opened, plain, "{}", v.cipher);
    }
}

// What makes a cipher fit to offer here: a changed byte, wherever it is, never opens.
#[test]
fn a_changed_ciphertext_never_opens() {
    for v in VECTORS {
        let sealed = hex::decode(v.sealed).unwrap();
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            let opened = decrypt_bytes_internal(v.cipher, &hex::encode(changed), v.key, v.nonce);
            assert_eq!(
                opened.unwrap_err(),
                "decryption failed",
                "{}, byte {at}",
                v.cipher
            );
        }
    }
}

#[test]
fn unsafe_ciphers_are_not_offered() {
    for cipher in [
        "aes-256-ecb",
        "aes-256-cbc",
        "aes-256-ctr",
        "3des-cbc",
        "rc4",
        "rsa-pkcs1",
        "rsa-oaep-sha256",
        "age-x25519",
    ] {
        let err = encrypt_bytes_internal(cipher, b"x", None, None).unwrap_err();
        assert!(err.starts_with("unsupported algorithm"), "{cipher}: {err}");
    }
}

#[test]
fn a_key_reads_as_base64_hex_or_plain_characters() {
    let raw = b"0123456789abcdefghijklmnopqrstuv";
    let standard = STANDARD.encode(raw);
    for text in [
        "0123456789abcdefghijklmnopqrstuv".to_string(),
        hex::encode(raw),
        hex::encode_upper(raw),
        standard.trim_end_matches('=').to_string(),
        standard,
    ] {
        assert_eq!(read_secret(&text, 32, "key").expect(&text), raw, "{text}");
    }
    let bytes = [0xfb; 32];
    let url_safe = STANDARD.encode(bytes).replace('+', "-").replace('/', "_");
    assert_eq!(read_secret(&url_safe, 32, "key").unwrap(), bytes);
    let err = read_secret("too short", 32, "key").unwrap_err();
    assert!(err.contains("must be 32 bytes"), "{err}");
}

/// `AGE_PASSPHRASE=hunter2 age -e -j batchpass -a`, age 1.3.1.
const AGE_PASSWORD_FILE: &str = "\
-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBzVE5rbllBOGdVNzRoeHU5
MEFYYkNRIDEwClpTSnBEYkltOGtQd0NqMHFEWkdCeDdSMVFPWW8waXdUN3VIdXdq
alJ6TXMKLS0tICtYS0ExbVpMbWNhN1N2WnZKQXJKcTJBQXJaV2MzVm85d2dJa2hX
TFVET1EK5GIuzKQoZKIlg9534bSzZ5LT5J2+A2qZDrWbzqWVS+X+zUYStK83pHpn
paF4MLkqP7wMUeXrtAU=
-----END AGE ENCRYPTED FILE-----";

/// `age-keygen -pq` and `age -a -r age1pq1…`, age 1.3.1.
const AGE_PRIVATE_KEY: &str =
    "AGE-SECRET-KEY-PQ-1Q2E27C2YMVN22W4TR6Q78CMGHUPQ0K9XDZ99FTSVLU7FV4CXCWHQE60GFP";
const AGE_KEY_PAIR_FILE: &str = "\
-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IE4yUGc5Z0lU
Mmh4UWJmcm9YK294bHJ0SVBRQXJ1MHFQblBVV3F0NFU0KzdhUkMyaDdMRE9aSytR
d1RSMEdPcUpaOGZ2UStvYkpXZ2VLVzFHRGZ1Y3NLZW5xd3phaGNoR0QyeGcvcWsr
ZFVDQWpRQlFrRVpiY2ZiVlJvOHNURmdmV3JSd0I0Y3p6NlRPdHVNVkthOXp1ZHZj
Ly9BZXZoWmRTbUN2aHpJalFsWk9BSFJpaEw0dFh3RGV2alZXRUsvYktLWEZiR0Np
N0NBUmxiMnV4ZWRvaGlUSm1wZmQ4anZQMENRcjgzMTRnWno1VnFuSzFRcWhtNytY
WVJZeS9WQyt4a04vbFMxT21vV205UVZlNU1ZMUNKUDgzYVl2TStvcmgxSHpGSUFB
VXFsSjJka2FFanJPZHBSZldnTnhsQW9kdjhEbVIyMjluWG92a3VmdG44RDdYQ1RX
cDlCeTdMdWhQQVFNNnJSbXByOHFyemJpdzk1TUU1RHVKUVVKZ1hDMG9aWmxVbmhD
SSs3Z3dBUTJ2eFJheUZxNHVHVkhjVVllM21GV01yN3hwSHg4ZVlFSmM0T2xsbW5C
TG45RUNoNit4RkF3YmJlR0NkdkpGWmxXelRUT1RyNHdldTBaOHdEWTE4ZkduZ3Nr
RmcxLzJIeGtEd1F2VkZGQmhWcEpXaUhsaC9vNnRtYVhpMVd6dWpuL3V2K3VyMDlZ
VEZNeFVmZ01CVTNuTGpqUlBmVGlwNFVtZGlBYzdWQzZkVXpxZkxEN01iamppaVQ5
QUYwWXVZczdSejYyOVJiK21UMmt4ZU1ybVlnWms2dW1ISkNKNTNKZmdtRHNTZjhC
TGFXVzBNaWhQcUlKWVJSajV2Tnc4ZlpTc1NlTk5jREZKdENTcXNYeldieXVpbG8x
Skw0WnZya05tWGZ2VGwyWXlocVRNOThhNkt2aWdqS0E5T0V1U3BZcVhkSkU3WjNG
dE4zTFhDTmx1YVJxN0xJSFVnUXhjcEJJZzR4Vjd3YlVVVUh3NEU5WktpRmRxNllS
WUdpd1I5UXA5QllUNW1CWXJOQzU2c1lYOVpsVUVuY1U5VFRURjU5M28xNHFPa2l0
T0ZYRDFBMitZbjdRMHRYY0NRRGIvV2VvSVNmOHRmTVpJZXQyNEVPQ3lTT1FDQm1h
TmhBeExybUZwYUZKOGxjeExBUDZnVmk2QTRSN3BxQW9PeXJUU3Qwc21iSmJDTEdE
YUZOY2wzaDZEQ2VhWWpBSTBuWXBkTXdBYldiRWJiMHFJUUZLT1MyTDZGdnRDZWU5
bmJJcVM5d0xJQnl1WCtYcUZ0OGIzL0NDNHRGUmc3cm9wNWFYVWRHSi9aR29RRDF3
S0pBcnJZbnp6UXh3R3pjMlE0VEJRTi9ZS0JTU2orMzFDeFBjQlNQbi9LY2hmSS9H
VzB6OC9mbHkwSSt4blZWRXZRdWcrZ1NFNjVzK1FUSUI3RjdlUEMyV3BiUjVFZXRm
RTdYdjRxS0xkYmtzZUowUWNZSnBrMzgxYXloTWZuRUpJbXE0alVQelFsQ2lyMGxU
bysyMlhGbkFsM256SndVTEk5TDNONGhuWWFVMlpBaXZCRmNoMUJXZzh3SjFZWTdh
R1hXaUpTaEtNTDRCLzQ1OXBUd0RrUTNZR3dFWWlZNEVnZzFqTlZkWEhXT2hhL09T
cTRuck1za3hGRkNOckl6WFBVdythUmllYlkxNElGdDFhbGRFbndidUZXK3g0V09y
USttdFJ4UEpncHZoa0NLQndqUkNldWl5RWR1NjhaZVM5ekJNa2k5V1oxRlEzczYr
NTFtYkZZb0NqLzRTQ1dyNXliZ1pQbXRvSHF3UGk5MjJ5Sjh3ZkFOd2lHR2d4VERi
RFZFQlNsZUNaOFBnYTR1b0RJVVJXRG1QbGhZYnA2R1lYMXBseHpZMER0TU14R01T
V1dZMGpNQi9BSnA5YStSMWNTb2hqQm40WHM4TURyY0lyYUhObWY0TEQ4NStZUQph
d2Vka0x1SktuSTkxTFViK1doTlAwVHFYWmwzaGZwQ1l3dUd2WjFmRVVrCi0tLSBI
aml5blN1anlNNmgxUmpZY1JzSE9mVUhKYjdTOXVITnRpUFFhZzJkVkdVCoAOHHuY
76m57tTO6tKSx9I+hNbf79Hw3lqqgbBEDNi5Sn/BE1V4KPQX3lC+fKqHsImaHEFM
19uA
-----END AGE ENCRYPTED FILE-----";

#[test]
fn files_made_by_the_age_command_open() {
    let plain = decrypt_bytes_internal("age-password", AGE_PASSWORD_FILE, "hunter2", "");
    assert_eq!(plain.unwrap(), MESSAGE.as_bytes());
    let key_file = format!("# created: 2026-12-28\n# public key: age1pq1…\n{AGE_PRIVATE_KEY}\n");
    // What a one-line field makes of the pasted file.
    let joined = key_file.replace('\n', "");
    for key in [AGE_PRIVATE_KEY, &key_file, &joined] {
        let plain = decrypt_bytes_internal("age-key-pair", AGE_KEY_PAIR_FILE, key, "");
        assert_eq!(plain.unwrap(), MESSAGE.as_bytes());
    }
}

#[test]
fn a_key_pair_opens_what_its_public_key_locked_and_no_other_does() {
    let ours = generate_key_pair_internal("age-key-pair").unwrap();
    let theirs = generate_key_pair_internal("age-key-pair").unwrap();
    let text =
        encrypt_armored_internal("age-key-pair", MESSAGE.as_bytes(), &ours.public_key).unwrap();
    assert!(text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
    let open = |key: &str| decrypt_bytes_internal("age-key-pair", &text, key, "");
    assert_eq!(open(&ours.private_key).unwrap(), MESSAGE.as_bytes());
    assert_eq!(open(&theirs.private_key).unwrap_err(), "decryption failed");
    let err = open(&ours.public_key).unwrap_err();
    assert!(err.contains("Not a private key"), "{err}");

    let file = encrypt_file_internal("age-key-pair", b"\0binary\xff", &ours.public_key).unwrap();
    let opened = open_age(&Scheme::KeyPair, &file, &ours.private_key).unwrap();
    assert_eq!(opened, b"\0binary\xff");
}

/// What a key pair locks stays text when it was text, and says what it is.
#[test]
fn an_ml_kem_1024_pair_locks_text_into_pem_and_files_into_der() {
    const ID: &str = "cms-ml-kem-1024";
    let pair = generate_key_pair_internal(ID).unwrap();
    assert!(pair.public_key.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    assert!(
        pair.private_key
            .starts_with("-----BEGIN PRIVATE KEY-----\n")
    );
    let text = encrypt_armored_internal(ID, MESSAGE.as_bytes(), &pair.public_key).unwrap();
    assert!(text.starts_with("-----BEGIN CMS-----\n"));
    assert!(text.lines().all(|line| line.len() <= 64));
    let plain = decrypt_bytes_internal(ID, &text, &pair.private_key, "").unwrap();
    assert_eq!(plain, MESSAGE.as_bytes());

    let file = encrypt_file_internal(ID, b"\0binary\xff", &pair.public_key).unwrap();
    assert_eq!(file[0], 0x30);
    assert_eq!(
        cms::decrypt(&file, &pair.private_key).unwrap(),
        b"\0binary\xff"
    );
}

#[test]
fn only_key_pair_algorithms_make_a_key_pair() {
    for id in ["aes-256-gcm", "age-password", "ml-kem-1024"] {
        assert!(generate_key_pair_internal(id).is_err(), "{id}");
    }
}

#[test]
fn a_wrong_password_and_a_wrong_file_say_so() {
    let open =
        |text: &str, key: &str| decrypt_bytes_internal("age-password", text, key, "").unwrap_err();
    assert_eq!(open(AGE_PASSWORD_FILE, "hunter3"), "decryption failed");
    assert_eq!(open(AGE_PASSWORD_FILE, ""), "Enter a password");
    assert_eq!(open("aGVsbG8=", "hunter2"), "Not an age file");
    assert_eq!(open(AGE_KEY_PAIR_FILE, "hunter2"), "decryption failed");
    let err = encrypt_armored_internal("age-password", b"x", "").unwrap_err();
    assert_eq!(err, "Enter a password");
}

#[test]
fn a_password_costs_what_owasp_asks_for() {
    let text = encrypt_armored_internal("age-password", MESSAGE.as_bytes(), "十點見").unwrap();
    let plain = decrypt_bytes_internal("age-password", &text, "十點見", "").unwrap();
    assert_eq!(plain, MESSAGE.as_bytes());
    let body: String = text.lines().filter(|line| !line.starts_with('-')).collect();
    let file = STANDARD.decode(body).unwrap();
    let header = String::from_utf8_lossy(&file);
    let stanza = header.lines().nth(1).unwrap();
    assert!(stanza.starts_with("-> scrypt "), "{stanza}");
    assert!(stanza.ends_with(" 17"), "N = 2^17: {stanza}");
}
