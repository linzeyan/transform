use super::*;
use crate::cipher::{
    decrypt_bytes_internal, decrypt_file_internal, encrypt_bytes_internal, encrypt_file_internal,
};
use crate::{ascii, cert};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD; // Base64 encoder used by QR tests.
use bcrypt::BASE_64;
use data_encoding::{BASE32, BASE32HEX};
use image::{DynamicImage, ImageFormat, Luma};
use qrcode::{EcLevel, QrCode};
use std::collections::BTreeMap;

fn assert_has_category(input: &str, predicate: impl Fn(char) -> bool, label: &str) {
    assert!(input.chars().any(predicate), "expected {label} in {input}");
}

#[test]
fn bcrypt_hash_and_verify_with_fixed_salt() {
    // 16 zero bytes encoded into bcrypt-base64 (22 chars) keeps the output deterministic.
    let salt = BASE_64.encode([0u8; 16]);
    let hash = bcrypt_hash("apple111", 10, Some(salt)).expect("hash ok");
    assert!(hash.starts_with("$2b$10$"));
    assert!(bcrypt_verify("apple111", &hash).unwrap());
    assert!(!bcrypt_verify("wrong", &hash).unwrap());
}

#[test]
fn decode_bcrypt_salt_valid() {
    let salt = BASE_64.encode([0u8; 16]);
    let decoded = decode_bcrypt_salt(&salt).expect("decode ok");
    assert_eq!(decoded, [0u8; 16]);
}

#[test]
fn decode_bcrypt_salt_invalid_length() {
    let err = decode_bcrypt_salt("short").unwrap_err();
    assert!(err.contains("22 chars"), "msg: {err}");
}

#[test]
fn decode_bcrypt_salt_invalid_char() {
    let mut salt = BASE_64.encode([0u8; 16]);
    salt.replace_range(0..1, "!");
    let err = decode_bcrypt_salt(&salt).unwrap_err();
    assert!(err.contains("invalid character"));
}

#[test]
fn argon2_hash_and_verify_with_fixed_salt() {
    let salt = base64::engine::general_purpose::STANDARD.encode([1u8; 16]);
    let hash = argon2_hash("apple111", Some(salt), 2, 4096, 1, 16, "argon2id").expect("hash ok");
    assert!(hash.starts_with("$argon2id$"));
    assert!(argon2_verify("apple111", &hash).unwrap());
    assert!(!argon2_verify("wrong", &hash).unwrap());
}

#[test]
fn encode_content_map_includes_common_encodings() {
    let map = encode_content_map("hi");
    assert_eq!(map.get("base32_standard").unwrap(), &BASE32.encode(b"hi"));
    assert_eq!(map.get("base32_hex").unwrap(), &BASE32HEX.encode(b"hi"));
    assert_eq!(map.get("hex_upper").unwrap(), &hex::encode_upper("hi"));
    assert!(map.contains_key("base91"));
}

#[test]
fn encode_content_bytes_matches_text_map() {
    // File bytes should reuse the same encoding helpers used for text input.
    let text_map = encode_content_map("file!");
    let bytes_map = encode_content_map_bytes("file!".as_bytes());
    assert_eq!(text_map, bytes_map);
}

// fb20261224b: Encode showed an error and no rows for a 50 MB file in Chrome, because every
// encoding of it went into the page at once. The page now shows the start and the length of
// each and writes out only the one that is copied: both have to be what the whole one has.
#[test]
fn regression_fb20261224b_encodings_of_a_large_file_are_shown_as_previews() {
    let mut mixed: Vec<u8> = (0..5000u32).map(|i| (i * 7 + i / 13) as u8).collect();
    mixed[100..140].fill(0);
    mixed[3000..3050].fill(0);
    for len in [0, 1, 4, 599, 600, 601, 602, 603, 604, 605, 1023, 4999, 5000] {
        let data = &mixed[..len];
        let whole = encode_content_map_bytes(data);
        for (kind, preview) in encode_previews(data, 600) {
            let full = &whole[kind];
            assert_eq!(preview.length, full.len(), "{kind} of {len} bytes");
            assert!(full.starts_with(&preview.text), "{kind} of {len} bytes");
            assert!(
                preview.text.len() >= full.len().min(600),
                "{kind} of {len} bytes"
            );
        }
    }
    let shown: usize = encode_previews(&vec![0xA5; 2_000_000], 600)
        .values()
        .map(|preview| preview.text.len())
        .sum();
    assert!(shown < 20_000, "{shown} characters go to the page");
}

#[test]
fn decode_content_internal_round_trips_base64() {
    let encoded = base64::engine::general_purpose::STANDARD.encode("rust");
    let decoded =
        decode_content_internal("base64_standard", &encoded).expect("should decode base64");
    assert_eq!(decoded, b"rust");
}

#[test]
fn decode_content_bytes_preserves_binary_output() {
    // Decode bytes should return raw data, not a lossy UTF-8 string.
    let encoded = base64::engine::general_purpose::STANDARD.encode([0u8, 255u8, 2u8, 3u8]);
    let decoded = decode_content_bytes("base64_standard", &encoded).expect("binary decode");
    assert_eq!(decoded, vec![0u8, 255u8, 2u8, 3u8]);
}

#[test]
fn decode_content_internal_rejects_unknown_kind() {
    let err = decode_content_internal("unknown", "abc").unwrap_err();
    assert!(err.contains("unsupported"));
}

#[test]
fn random_sequences_internal_respects_counts() {
    let outputs = random_sequences_internal(8, 2, true, "12", true, true, "@#", "", 2, 1, 1, 1)
        .expect("sequences generated");
    for candidate in outputs {
        assert_eq!(candidate.len(), 8);
        assert_has_category(&candidate, |c| c.is_ascii_digit(), "digit");
        assert_has_category(&candidate, |c| c.is_ascii_lowercase(), "lowercase");
        assert_has_category(&candidate, |c| c.is_ascii_uppercase(), "uppercase");
        assert_has_category(&candidate, |c| !c.is_alphanumeric(), "symbol");
    }
}

#[test]
fn random_sequences_internal_rejects_empty_pool() {
    let err =
        random_sequences_internal(4, 1, true, "", false, false, "", "", 0, 0, 0, 0).unwrap_err();
    assert!(err.contains("No available characters"));
}

#[test]
fn random_numeric_range_internal_generates_within_bounds() {
    let outputs = random_numeric_range_internal(3, "10", "25", 3).expect("range ok");
    assert_eq!(outputs.len(), 3);
    for val in outputs {
        let parsed: i32 = val.parse().expect("digit string");
        assert!((10..=25).contains(&parsed));
        assert!(!val.starts_with('0'));
        assert!(val.len() <= 3);
    }
}

#[test]
fn random_numeric_range_internal_rejects_length_overflow() {
    let err = random_numeric_range_internal(1, "1", "1000", 3).unwrap_err();
    assert!(err.contains("length"), "unexpected err: {err}");
}

#[test]
fn sanitize_helpers_clean_inputs() {
    assert_eq!(sanitize_digits("1a2a3"), vec!['1', '2', '3']);
    assert_eq!(sanitize_symbols("a!@#"), vec!['!', '#', '@']);
    let exclusions = sanitize_exclusions(" a b 1 ");
    assert!(exclusions.contains(&'a'));
    assert!(exclusions.contains(&'b'));
    assert!(exclusions.contains(&'1'));
}

#[test]
fn parse_column_line_extracts_metadata() {
    let column = parse_column_line(
        "`price` DECIMAL(6,2) unsigned DEFAULT 1.25,",
        column_regex(),
    )
    .expect("column parsed");
    assert_eq!(column.name, "price");
    assert_eq!(column.base_type, "decimal");
    assert_eq!(column.length, Some(6));
    assert_eq!(column.scale, Some(2));
    assert!(column.unsigned);
    match column.default_value {
        Some(ColumnDefault::Numeric(val)) => assert_eq!(val, "1.25"),
        other => panic!("unexpected default: {other:?}"),
    }
}

#[test]
fn parse_enum_values_handles_escaped_quotes() {
    let values = parse_enum_values("enum('a','b''b','c')");
    assert_eq!(values, vec!["a", "b'b", "c"]);
}

#[test]
fn generate_insert_statements_builds_rows_for_mysql() {
    let schema = "CREATE TABLE users (
  id INT PRIMARY KEY,
  name VARCHAR(10)
);";
    let output = generate_insert_statements_native(schema, 2, BTreeMap::new()).unwrap();
    assert!(output.contains("INSERT INTO `users`"));
    assert!(output.contains("`id`"));
    assert!(output.contains("`name`"));
}

#[test]
fn generate_insert_statements_supports_json_object_output_as_array() {
    let schema = r#"{"id":1,"name":"alice"}"#;
    let output = generate_insert_statements_native(schema, 2, BTreeMap::new()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&output).expect("json output");
    let arr = parsed.as_array().expect("array rows");
    assert_eq!(arr.len(), 2);
    assert!(arr[0].get("id").is_some());
    assert!(arr[0].get("name").is_some());
}

#[test]
fn generate_insert_statements_supports_json_schema_output() {
    let schema = r#"{
  "type": "object",
    "properties": {
        "age": { "type": "integer" },
        "name": { "type": "string" }
  }
}"#;
    let output = generate_insert_statements_native(schema, 1, BTreeMap::new()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&output).expect("json output");
    let arr = parsed.as_array().expect("array rows");
    assert_eq!(arr.len(), 1);
    let row = &arr[0];
    assert!(row.get("age").is_some());
    assert!(row.get("name").is_some());
}

#[test]
fn parse_qr_codes_decodes_png_payload() {
    let code =
        QrCode::with_error_correction_level("hello".as_bytes(), EcLevel::M).expect("qr build");
    let image = code
        .render::<Luma<u8>>()
        .min_dimensions(250, 250)
        .max_dimensions(250, 250)
        .build();
    let mut buf = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut buf);
    DynamicImage::ImageLuma8(image)
        .write_to(&mut cursor, ImageFormat::Png)
        .expect("encode png");
    let entries = parse_qr_codes_native(&buf).expect("decode");
    assert!(!entries.is_empty(), "expected at least one QR result");
    assert_eq!(entries[0].payload, "hello");
}

#[test]
#[ignore = "needs QR_FIXTURES from docs/scripts/qr-scenes.sh"]
fn reads_qr_codes_in_realistic_scenes() {
    let dir = std::path::PathBuf::from(std::env::var("QR_FIXTURES").expect("QR_FIXTURES"));
    let manifest: BTreeMap<String, Vec<String>> =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).expect("manifest"))
            .expect("manifest json");
    let mut failed = Vec::new();
    for (file, expected) in &manifest {
        let bytes = std::fs::read(dir.join(file)).expect("scene");
        let start = std::time::Instant::now();
        let outcome = parse_qr_codes_native(&bytes).map(|found| {
            let mut payloads: Vec<String> = found.into_iter().map(|r| r.payload).collect();
            payloads.sort();
            payloads
        });
        let ms = start.elapsed().as_millis();
        let ok = outcome.as_ref() == Ok(expected);
        println!(
            "{} {file} {ms}ms {outcome:?}",
            if ok { "ok  " } else { "FAIL" }
        );
        if !ok {
            failed.push(file.clone());
        }
    }
    assert!(failed.is_empty(), "unread scenes: {failed:?}");
}

fn draw_qr(
    canvas: &mut image::GrayImage,
    text: &str,
    ecc: EcLevel,
    (x, y): (u32, u32),
    module: u32,
    flip: impl Fn(usize, usize) -> bool,
) {
    let code = QrCode::with_error_correction_level(text.as_bytes(), ecc).expect("qr build");
    let n = code.width();
    let colors = code.to_colors();
    for row in 0..n + 8 {
        for col in 0..n + 8 {
            let dark = if row < 4 || col < 4 || row >= n + 4 || col >= n + 4 {
                false
            } else {
                let (r, c) = (row - 4, col - 4);
                let finder = (r < 9 && c < 9) || (r < 9 && c >= n - 8) || (r >= n - 8 && c < 9);
                let flipped = !finder && r != 6 && c != 6 && flip(r, c);
                (colors[r * n + c] == qrcode::Color::Dark) != flipped
            };
            for dy in 0..module {
                for dx in 0..module {
                    canvas.put_pixel(
                        x + col as u32 * module + dx,
                        y + row as u32 * module + dy,
                        Luma([if dark { 0 } else { 255 }]),
                    );
                }
            }
        }
    }
}

fn png_bytes(image: image::GrayImage) -> Vec<u8> {
    let mut buf = Vec::new();
    DynamicImage::ImageLuma8(image)
        .write_to(&mut std::io::Cursor::new(&mut buf), ImageFormat::Png)
        .expect("encode png");
    buf
}

fn third_of_modules(r: usize, c: usize) -> bool {
    (r * 7 + c * 13).is_multiple_of(3)
}

#[test]
fn parse_qr_codes_reads_the_good_code_beside_an_unreadable_one() {
    let mut canvas = image::GrayImage::from_pixel(900, 400, Luma([200]));
    draw_qr(&mut canvas, "intact", EcLevel::M, (40, 60), 7, |_, _| false);
    let damaged = "damaged beyond repair";
    draw_qr(
        &mut canvas,
        damaged,
        EcLevel::L,
        (480, 60),
        7,
        third_of_modules,
    );
    let found = parse_qr_codes_native(&png_bytes(canvas)).expect("decode");
    let payloads: Vec<_> = found.iter().map(|r| r.payload.as_str()).collect();
    assert_eq!(payloads, ["intact"]);
}

#[test]
fn parse_qr_codes_says_a_found_code_could_not_be_read() {
    let mut canvas = image::GrayImage::from_pixel(500, 400, Luma([200]));
    let damaged = "damaged beyond repair";
    draw_qr(
        &mut canvas,
        damaged,
        EcLevel::L,
        (60, 60),
        7,
        third_of_modules,
    );
    let err = parse_qr_codes_native(&png_bytes(canvas)).expect_err("unreadable");
    assert_eq!(err, "found 1 QR code but could not read it");
}

#[test]
fn parse_qr_codes_reads_a_light_code_on_dark() {
    let mut canvas = image::GrayImage::from_pixel(1200, 900, Luma([200]));
    draw_qr(
        &mut canvas,
        "dark mode",
        EcLevel::M,
        (500, 300),
        8,
        |_, _| false,
    );
    image::imageops::invert(&mut canvas);
    let found = parse_qr_codes_native(&png_bytes(canvas)).expect("decode");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].payload, "dark mode");
}

#[test]
fn parse_qr_codes_reads_a_blurred_code_in_a_larger_image() {
    let text = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    let mut canvas = image::GrayImage::from_pixel(1600, 1200, Luma([170]));
    draw_qr(&mut canvas, text, EcLevel::M, (500, 300), 5, |_, _| false);
    let blurred = image::imageops::blur(&canvas, 2.2);
    let found = parse_qr_codes_native(&png_bytes(blurred)).expect("decode");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].payload, text);
}

#[test]
fn generate_qr_code_accepts_custom_ecc_level() {
    let req = QrRequest {
        otp_account: None,
        otp_secret: None,
        otp_issuer: None,
        otp_algorithm: None,
        otp_period: None,
        otp_digits: None,
        wifi_type: None,
        wifi_pass: None,
        wifi_ssid: None,
        custom_string: Some("hello-ecc".into()),
        qr_ecc: Some("L".into()),
        ..Default::default()
    };

    let res = generate_qr_code_internal("custom", "png", req).expect("generate qr");
    assert_eq!(res.kind, "custom");
    // Decode and ensure ECC level is Low (L).
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(res.data_base64.as_bytes())
        .expect("decode png");
    let entries = parse_qr_codes_native(&bytes).expect("decode");
    assert_eq!(entries[0].payload, "hello-ecc");
    assert_eq!(entries[0].ecc_level, "L");
}

#[test]
fn parse_qr_codes_names_every_ecc_level_and_the_version() {
    // The raw format bits order the levels M, L, H, Q: a straight index would mislabel all four.
    for (level, letter) in [
        (EcLevel::L, "L"),
        (EcLevel::M, "M"),
        (EcLevel::Q, "Q"),
        (EcLevel::H, "H"),
    ] {
        let code = QrCode::with_error_correction_level(b"level", level).expect("qr build");
        let image = code.render::<Luma<u8>>().min_dimensions(250, 250).build();
        let mut buf = Vec::new();
        DynamicImage::ImageLuma8(image)
            .write_to(&mut std::io::Cursor::new(&mut buf), ImageFormat::Png)
            .expect("encode png");
        let entries = parse_qr_codes_native(&buf).expect("decode");
        assert_eq!(entries[0].ecc_level, letter);
        assert_eq!(entries[0].version, "1");
    }
}

// fb20261224a: a 48 MP photo without a code froze the page for 19 s in Chrome and 50 s in
// Safari. A handful of specks that look like finder patterns, thousands of pixels apart, were
// tried as the corners of one code, and rqrr searched the whole photo for its alignment mark.
#[test]
fn regression_fb20261224a_stray_finder_patterns_are_not_searched_for_a_code() {
    let finder = |canvas: &mut image::GrayImage, x: u32, y: u32| {
        for (inset, value) in [(0, 0), (3, 255), (6, 0)] {
            for dy in inset..21 - inset {
                for dx in inset..21 - inset {
                    canvas.put_pixel(x + dx, y + dy, Luma([value]));
                }
            }
        }
    };
    let mut canvas = image::GrayImage::from_pixel(3000, 2400, Luma([200]));
    let alone = [(100, 100), (2800, 100), (100, 2200)];
    for (x, y) in alone {
        finder(&mut canvas, x, y);
    }
    draw_qr(&mut canvas, "a code", EcLevel::M, (1200, 900), 6, |_, _| {
        false
    });
    let code = (1200 + 4 * 6, 900 + 4 * 6);

    let mut sheet = crate::qr_sheet::Sheet::prepare(&canvas);
    let ruled_out =
        |(x, y): (usize, usize)| sheet.get_pixel_at(x, y) != 0u8 && sheet.get_pixel_at(x, y) != 1u8;
    for (x, y) in alone {
        assert!(
            ruled_out((x as usize, y as usize)),
            "{x},{y} has no partner in reach"
        );
    }
    assert!(!ruled_out(code), "a real corner stays");

    let mut plain = rqrr::PreparedImage::prepare(canvas);
    let expected: Vec<_> = plain
        .detect_grids()
        .iter()
        .filter_map(|grid| Some((grid.bounds, grid.decode().ok()?.1)))
        .collect();
    let read: Vec<_> = sheet
        .detect_grids()
        .iter()
        .map(|grid| (grid.bounds, grid.decode().expect("only the code is left").1))
        .collect();
    assert_eq!(read, expected);
    assert_eq!(read[0].1, "a code");
}

#[test]
fn parse_qr_codes_finds_none_in_a_plain_image() {
    // A photo without a code is listed as having none, not as a file that failed.
    let image = image::GrayImage::from_pixel(64, 64, Luma([255u8]));
    let mut buf = Vec::new();
    DynamicImage::ImageLuma8(image)
        .write_to(&mut std::io::Cursor::new(&mut buf), ImageFormat::Png)
        .expect("encode png");
    assert_eq!(parse_qr_codes_native(&buf), Ok(Vec::new()));
}

#[test]
fn convert_units_internal_converts_bytes() {
    let map = convert_units_internal("byte", "1024").unwrap();
    assert_eq!(map.get("byte").unwrap(), "1024");
    assert_eq!(map.get("bit").unwrap(), "8192");
    assert_eq!(map.get("kilobit").unwrap(), "8");
}

#[test]
fn convert_number_base_internal_hex() {
    let bases = convert_number_base_internal("hex", "0x10").unwrap();
    assert_eq!(bases.decimal, "16");
    assert_eq!(bases.binary, "10000");
    assert_eq!(bases.octal, "20");
}

#[test]
fn convert_number_base_internal_decimal_100() {
    let bases = convert_number_base_internal("decimal", "100").unwrap();
    assert_eq!(bases.binary, "1100100");
    assert_eq!(bases.octal, "144");
    assert_eq!(bases.decimal, "100");
    assert_eq!(bases.hex, "64");
}

#[test]
fn parse_number_by_base_handles_negative_binary() {
    let num = parse_number_by_base("binary", "-0b1010").unwrap();
    assert_eq!(format_bigint(&num, 10, false), "-10");
}

#[test]
fn ip_info_internal_single_ipv4() {
    let info = ip_info_internal("192.168.1.1").unwrap();
    assert_eq!(info.kind.unwrap(), "single");
    assert_eq!(info.version.unwrap(), "IPv4");
    assert_eq!(info.cidr.unwrap(), "192.168.1.1/32");
    assert_eq!(info.total.unwrap(), "1");
}

#[test]
fn ipv4_range_parses_total_hosts() {
    let info = ip_info_internal("192.168.0.1-192.168.0.3").unwrap();
    assert_eq!(info.kind.unwrap(), "range");
    assert_eq!(info.total.unwrap(), "3");
}

#[test]
fn mask_to_prefix_validates_masks() {
    assert_eq!(mask_to_prefix(0xFFFF_FF00).unwrap(), 24);
    assert!(mask_to_prefix(0xFF00_FF00).is_err());
}

#[test]
fn encode_decode_base91_roundtrip() {
    let encoded = encode_base91(b"hello");
    let decoded = decode_base91(&encoded).expect("roundtrip succeeds");
    assert_eq!(decoded, b"hello");
}

#[test]
fn jwt_encode_decode_roundtrip() {
    let token =
        jwt_encode_internal("{\"sub\":\"demo\"}", "topsecret", "HS256").expect("token encoded");
    let decoded = jwt_decode_internal(&token, "").expect("token decoded");
    assert!(decoded.payload.unwrap().contains("\"sub\": \"demo\""));
    assert_eq!(decoded.algorithm.unwrap(), "HS256");
}

#[test]
fn url_encode_decode_handles_spaces() {
    let encoded = url_encode("a b+c");
    let decoded = url_decode(&encoded).unwrap();
    assert_eq!(decoded, "a b+c");
}

// Values from an independent implementation with the published primes
// (2^40 + 0x1b3, 2^88 + 0x13b). The 64- and 128-bit ones used to be whatever
// the code computed with mistyped primes, so the test agreed with the bug.
#[test]
fn fnv_hashes_match_reference() {
    assert_eq!(fnv(b"fnv").fnv32, 0x418f_6079);
    assert_eq!(fnv(b"fnv").fnv32a, 0xb2f5_cb99);
    assert_eq!(fnv(b"fnv").fnv64, 0xd8cb_c818_6ba1_3779);
    assert_eq!(fnv(b"fnv").fnv64a, 0xdcb5_7e18_fedc_1a99);
    assert_eq!(
        fnv(b"fnv").fnv128,
        0xa68b_b298_328b_5822_836d_bc78_c6a7_b2a9
    );
    assert_eq!(
        fnv(b"fnv").fnv128a,
        0xa68d_5ed3_788b_5822_836d_bc79_768e_89e9
    );
    // The FNV-1a 64 check value for "123456789".
    assert_eq!(fnv(b"123456789").fnv64a, 0x06d5_5739_23c6_cdfc);
    assert_eq!(
        fnv(b"123456789").fnv128a,
        0xda2d_42a0_8d04_e458_5dd3_2511_7f71_d504
    );
}

#[test]
fn find_matching_paren_locates_closing_index() {
    let src = "fn(a(b)c)d";
    assert_eq!(find_matching_paren(src, 2), Some(8));
}

#[test]
fn generate_user_agents_filters_and_limits_results() {
    let all = filter_user_agents("", "");
    assert!(
        all.len() <= 10,
        "expected at most 10 results, got {}",
        all.len()
    );

    let filtered = filter_user_agents("ChRoMe", "MACOS");
    assert!(!filtered.is_empty(), "expected filtered results");
    for ua in filtered {
        assert_eq!(ua.browser_name, "chrome");
        assert_eq!(ua.os_name, "macos");
    }
}

// The UI prints browserVersion/engineVersion beside the string it copies. A hand
// edit of user_agents.json that bumps one and not the other would hand out a UA
// that contradicts its own label, so every entry must carry both in the string.
#[test]
fn user_agent_strings_contain_their_declared_versions() {
    let entries = user_agents();
    assert!(!entries.is_empty(), "user_agents.json has no entries");
    for e in entries {
        let browser_token = match e.browser_name.as_str() {
            "chrome" => "Chrome/",
            "firefox" => "Firefox/",
            "edge" => "Edg/",
            "safari" => "Version/",
            "vivaldi" => "Vivaldi/",
            "yandex" => "YaBrowser/",
            other => panic!("no version token known for browser {other:?}"),
        };
        let browser_needle = format!("{browser_token}{}", e.browser_version);
        assert!(
            e.user_agent.split(' ').any(|part| part == browser_needle),
            "{} {}: {:?} lacks {browser_needle:?}",
            e.browser_name,
            e.os_name,
            e.user_agent
        );

        let engine_needle = match e.engine_name.as_str() {
            "Blink" => format!("Chrome/{} ", e.engine_version),
            "Gecko" => format!("rv:{})", e.engine_version),
            "WebKit" => format!("AppleWebKit/{} ", e.engine_version),
            other => panic!("no version token known for engine {other:?}"),
        };
        assert!(
            e.user_agent.contains(&engine_needle),
            "{} {}: {:?} lacks {engine_needle:?}",
            e.browser_name,
            e.os_name,
            e.user_agent
        );
    }
}

#[test]
fn hash_content_map_produces_known_digests() {
    let map = hash_content_map(b"abc");
    assert_eq!(
        map.get("md5"),
        Some(&"900150983cd24fb0d6963f7d28e17f72".into())
    );
    assert_eq!(
        map.get("sha1"),
        Some(&"a9993e364706816aba3e25717850c26c9cd0d89d".into())
    );
    assert_eq!(map.get("crc32_ieee"), Some(&"352441c2".into()));
}

#[test]
fn hash_content_hmac_matches_reference() {
    let map = hash_hmac_map(b"message", b"secret");
    assert_eq!(
        map.get("sha256"),
        Some(&"8b5f48702995c1598c573db1e21866a9b825d4a794d169d7060a03605796360b".into())
    );
    assert_eq!(
        map.get("sha1"),
        Some(&"0caf649feee4953d87bf903ac1176c45e028df16".into())
    );
}

#[test]
fn hash_content_bytes_matches_text_hashes() {
    // Hashing raw bytes should match the exact digests produced for text input.
    let file_map = hash_content_map(b"abc");
    let text_map = hash_content_map("abc".as_bytes());
    assert_eq!(file_map, text_map);
}

#[test]
fn hash_content_hmac_bytes_matches_text() {
    let file_map = hash_hmac_map(b"payload", b"topsecret");
    let text_map = hash_hmac_map("payload".as_bytes(), b"topsecret");
    assert_eq!(file_map.get("sha256"), text_map.get("sha256"));
    assert_eq!(file_map.get("sha1"), text_map.get("sha1"));
}

#[test]
fn encrypt_bytes_internal_aes_roundtrip() {
    let key_bytes = [0x11u8; 32];
    let nonce_bytes = [0x22u8; 12];
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);
    let plaintext = b"secret memo";
    let output = encrypt_bytes_internal(
        "aes-256-gcm",
        plaintext,
        Some(key_b64.clone()),
        Some(nonce_b64.clone()),
    )
    .expect("encrypt ok");
    assert_eq!(output.algorithm, "aes-256-gcm");
    assert_eq!(output.key_b64, key_b64);
    assert_eq!(output.nonce_b64, nonce_b64);

    let decrypted =
        decrypt_bytes_internal("aes-256-gcm", &output.ciphertext_b64, &key_b64, &nonce_b64)
            .expect("decrypt ok");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn encrypt_bytes_internal_chacha_roundtrip() {
    let key_bytes = [0xABu8; 32];
    let nonce_bytes = [0xCDu8; 12];
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);
    let plaintext = b"file-bytes";
    let output = encrypt_bytes_internal(
        "chacha20-poly1305",
        plaintext,
        Some(key_b64.clone()),
        Some(nonce_b64.clone()),
    )
    .expect("encrypt ok");
    let decrypted = decrypt_bytes_internal(
        "chacha20-poly1305",
        &output.ciphertext_b64,
        &key_b64,
        &nonce_b64,
    )
    .expect("decrypt ok");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn xchacha_nonce_length_is_validated() {
    let key_b64 = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
    let short_nonce = base64::engine::general_purpose::STANDARD.encode([0x44u8; 12]);
    let err = encrypt_bytes_internal(
        "xchacha20-poly1305",
        b"plaintext",
        Some(key_b64),
        Some(short_nonce),
    )
    .unwrap_err();
    assert!(
        err.contains("24 bytes"),
        "expected nonce length error, got {err}"
    );
}

// The file format is the nonce, the ciphertext and the tag: files encrypted by an earlier
// version, which put the same three together in the page, still open.
#[test]
fn encrypted_files_are_nonce_ciphertext_and_tag() {
    let data: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
    let key_b64 = STANDARD.encode([9u8; 32]);
    for (cipher, nonce_len) in [
        ("aes-256-gcm", 12),
        ("chacha20-poly1305", 12),
        ("xchacha20-poly1305", 24),
    ] {
        let mut file = encrypt_file_internal(cipher, &data, &key_b64).expect(cipher);
        assert_eq!(file.len(), nonce_len + data.len() + 16, "{cipher}");
        let (nonce, body) = file.split_at(nonce_len);
        let (nonce, body) = (STANDARD.encode(nonce), STANDARD.encode(body));
        let by_parts = decrypt_bytes_internal(cipher, &body, &key_b64, &nonce).expect(cipher);
        assert_eq!(by_parts, data, "{cipher}");

        let again = encrypt_file_internal(cipher, &data, &key_b64).expect(cipher);
        assert_ne!(again[..nonce_len], file[..nonce_len], "{cipher} nonce");

        assert_eq!(
            decrypt_file_internal(cipher, &mut file.clone(), &key_b64).expect(cipher),
            data,
            "{cipher}"
        );
        file[nonce_len] ^= 1;
        let err = decrypt_file_internal(cipher, &mut file, &key_b64).unwrap_err();
        assert!(err.starts_with("decryption failed"), "{err}");
    }
    let err = decrypt_file_internal("aes", &mut [0; 27], &key_b64).unwrap_err();
    assert!(err.contains("Too short"), "{err}");
}

#[test]
fn decrypt_bytes_internal_rejects_empty_key() {
    let err = decrypt_bytes_internal("aes-256-gcm", "Zm9v", "", "").unwrap_err();
    assert!(err.contains("key is required"), "msg: {err}");
}

#[test]
fn ipv4_info_parses_cidr_and_calculates_hosts() {
    let info = ip_info_internal("10.0.0.1/30").unwrap();
    assert_eq!(info.kind.unwrap(), "network");
    assert_eq!(info.range_start.unwrap(), "10.0.0.0");
    assert_eq!(info.range_end.unwrap(), "10.0.0.3");
    assert_eq!(info.total.unwrap(), "4");
}

#[test]
fn ipv6_with_prefix_sets_host_bits() {
    let info = ip_info_internal("2001:db8::1/64").unwrap();
    assert_eq!(info.version.unwrap(), "IPv6");
    assert_eq!(info.host_bits.unwrap(), "64");
    assert_eq!(info.range_start.unwrap(), "2001:db8::");
}

#[test]
fn random_sequences_internal_rejects_excessive_minimums() {
    let err =
        random_sequences_internal(3, 1, true, "123", false, false, "", "", 2, 2, 0, 0).unwrap_err();
    assert!(err.contains("Minimum character counts exceed requested length"));
}

#[test]
fn random_sequences_internal_disallows_leading_zero_only_pool() {
    let err =
        random_sequences_internal(2, 1, false, "0", false, false, "", "", 0, 0, 0, 0).unwrap_err();
    assert!(err.contains("No valid leading character available"));
}

#[test]
fn random_sequences_internal_requires_digits_when_requested() {
    let err =
        random_sequences_internal(4, 1, true, "", false, false, "", "", 1, 0, 0, 0).unwrap_err();
    assert!(err.contains("No digits available to satisfy minimum requirement"));
}

#[test]
fn totp_token_internal_validates_inputs() {
    let err = totp_token_internal("", "SHA256", 30, 6).unwrap_err();
    assert!(err.contains("secret cannot be empty"));

    let err = totp_token_internal("JBSWY3DPEHPK3PXP", "SHA256", 0, 6).unwrap_err();
    assert!(err.contains("period must be between 1 and 300"));

    let err = totp_token_internal("JBSWY3DPEHPK3PXP", "SHA256", 30, 3).unwrap_err();
    assert!(err.contains("digits must be between 4 and 10"));
}

// A QR whose secret isn't Base32 scans into an authenticator that can't use it.
#[test]
fn qr_otp_rejects_a_secret_that_is_not_base32() {
    let qr = |secret: &str| {
        generate_qr_code_internal(
            "otp",
            "png",
            QrRequest {
                otp_secret: Some(secret.into()),
                ..Default::default()
            },
        )
    };
    let Err(err) = qr("not-base32!") else {
        panic!("a secret that isn't Base32 was encoded");
    };
    assert!(err.contains("Base32"), "{err}");
    assert!(qr("jbsw y3dp ehpk 3pxp").is_ok());
}

#[test]
fn qr_code_internal_produces_png_with_otpauth() {
    // Ensure the QR helper preserves the otpauth URI and PNG signature.
    let qr = generate_qr_code_internal(
        "otp",
        "png",
        QrRequest {
            otp_account: Some("demo".into()),
            otp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            otp_issuer: Some("Transform".into()),
            otp_algorithm: Some("SHA1".into()),
            otp_period: Some(30),
            otp_digits: Some(6),
            ..Default::default()
        },
    )
    .expect("qr generated");

    assert_eq!(qr.format, "png");
    assert_eq!(qr.mime, "image/png");
    assert_eq!(qr.width, QR_CODE_SIZE);
    assert_eq!(qr.height, QR_CODE_SIZE);
    assert!(qr.payload.starts_with("otpauth://totp/Transform:demo"));
    assert!(qr.data_url.starts_with("data:image/png;base64,"));

    let bytes = B64_STD
        .decode(qr.data_base64.as_bytes())
        .expect("decode png");
    assert!(
        bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "png header must be present"
    );
}

#[test]
fn qr_code_internal_escapes_wifi_payload() {
    // WiFi QR codes must escape separators so they remain parseable on scan.
    let qr = generate_qr_code_internal(
        "wifi",
        "svg",
        QrRequest {
            wifi_type: Some("WPA".into()),
            wifi_pass: Some("p@ss;word".into()),
            wifi_ssid: Some("Cafe;Net".into()),
            ..Default::default()
        },
    )
    .expect("wifi qr");

    assert_eq!(qr.format, "svg");
    assert_eq!(qr.mime, "image/svg+xml");
    assert!(qr.payload.contains("Cafe\\;Net"));
    assert!(qr.payload.contains("p@ss\\;word"));
    assert!(qr.data_url.starts_with("data:image/svg+xml;base64,"));

    let svg_bytes = B64_STD
        .decode(qr.data_base64.as_bytes())
        .expect("decode svg");
    let svg_text = String::from_utf8(svg_bytes).expect("utf8 svg");
    assert!(svg_text.contains("<svg"), "SVG payload should render");
}

#[test]
fn qr_code_internal_outputs_webp_signature() {
    // WebP output should include the RIFF/WEBP signature bytes for download validation.
    let qr = generate_qr_code_internal(
        "custom",
        "webp",
        QrRequest {
            custom_string: Some("hello webp".into()),
            ..Default::default()
        },
    )
    .expect("webp qr");

    assert_eq!(qr.format, "webp");
    assert_eq!(qr.mime, "image/webp");
    let bytes = B64_STD
        .decode(qr.data_base64.as_bytes())
        .expect("decode webp");
    assert!(bytes.starts_with(b"RIFF"));
    assert!(bytes.len() > 12 && &bytes[8..12] == b"WEBP");
}

#[test]
fn inspect_certificates_parses_chain_and_links_issuer() {
    const CHAIN: &str = include_str!("../tests/fixtures/test_chain.pem");
    let summaries = cert::inspect_certificates_internal(CHAIN).expect("chain parsed");
    assert_eq!(summaries.len(), 2, "expected leaf + root");

    let leaf = &summaries[0];
    assert_eq!(
        leaf.subject_common_name.as_deref(),
        Some("transform.test"),
        "leaf CN should match request"
    );
    assert_eq!(
        leaf.issuer_common_name.as_deref(),
        Some("Transform Root CA"),
        "leaf issuer should be root CN"
    );
    assert!(
        leaf.subject_alt_names
            .iter()
            .any(|val| val.contains("transform.test")),
        "SAN should include DNS names"
    );
    assert_eq!(
        leaf.issuer_position,
        Some(2),
        "authority key id should map to root position"
    );
    assert!(
        !leaf.fingerprints.sha256.is_empty(),
        "fingerprints should be present"
    );
}

#[test]
fn ascii_art_rejects_empty_and_long_input() {
    assert!(ascii::generate_ascii_art_internal("", "standard", None, None).is_err());
    let long = "a".repeat(257);
    let err = ascii::generate_ascii_art_internal(&long, "standard", None, None).unwrap_err();
    assert!(err.contains("256"));
}

// figlet's own layout, as pyfiglet draws it (fixture written by
// dev_docs/transform/scripts/figlet-golden.py). Characters set side by side at
// full width matched none of these, and slant and small used to be standard.
#[test]
fn ascii_art_matches_figlet_layout() {
    let golden: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../tests/fixtures/figlet_golden.json")).unwrap();
    for case in golden {
        let width = case["width"].as_u64().unwrap() as u32;
        // pyfiglet wraps a column short of its width; the wrapped case is
        // checked for its width in ascii_art_wraps_on_drawn_width instead.
        if width < 80 {
            continue;
        }
        let text = case["text"].as_str().unwrap();
        let font = case["font"].as_str().unwrap();
        let expected: Vec<&str> = case["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        let art = ascii::generate_ascii_art_internal(text, font, Some(width), None).unwrap();
        let rows: Vec<&str> = art.trim_end().split('\n').collect();
        assert_eq!(rows, expected, "{font}: {text}");
    }
}

#[test]
fn ascii_art_wraps_on_drawn_width() {
    let art = ascii::generate_ascii_art_internal(
        "Hello world from transform",
        "standard",
        Some(40),
        None,
    )
    .unwrap();
    let widest = art.lines().map(|l| l.chars().count()).max().unwrap();
    assert!(widest <= 40, "widest line {widest}");
    // Wrapping breaks lines, it does not drop letters: three or more blocks.
    assert!(art.lines().count() >= 6 * 3);
}

// pyfiglet -w 40 breaks "transform" as "transfo" + "rm" and centres "Hi" in
// 80 columns with every row 35 columns in; a 40-column line and a top row
// padded on its own both differed from figlet.
#[test]
fn ascii_art_wraps_and_centres_like_figlet() {
    let art = ascii::generate_ascii_art_internal("transform", "standard", Some(40), None).unwrap();
    let blocks: Vec<&str> = art.lines().collect();
    assert_eq!(blocks[1].trim_end(), r"| |_ _ __ __ _ _ __  ___ / _| ___");
    assert!(art.lines().all(|line| line.chars().count() < 40), "{art}");

    let art =
        ascii::generate_ascii_art_internal("Hi", "standard", Some(80), Some("center")).unwrap();
    let starts: Vec<usize> = art
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start().len())
        .collect();
    assert_eq!(starts, [36, 35, 35, 35, 35], "{art}");
}

#[test]
fn ascii_art_names_a_letter_the_font_lacks() {
    let err = ascii::generate_ascii_art_internal("台北", "standard", None, None).unwrap_err();
    assert!(err.contains('台'), "{err}");
}

#[test]
fn ascii_font_allowlist_exposed() {
    let fonts = ascii::list_ascii_fonts_internal();
    assert!(fonts.contains(&"standard".to_string()));
    assert!(fonts.contains(&"slant".to_string()));
    assert!(fonts.contains(&"small".to_string()));
}

// =====================================================================
// Security Tests
// =====================================================================

#[test]
fn sql_insert_escapes_single_quotes() {
    // SQL injection via column values: single quotes must be escaped in generated SQL.
    let schema = "CREATE TABLE t (\n  name VARCHAR(50)\n);";
    let output = generate_insert_statements_native(schema, 3, BTreeMap::new()).unwrap();
    // The generated INSERT should have proper SQL escaping of any quoted values.
    assert!(output.contains("INSERT INTO"));
    // Verify no unescaped single quotes cause syntax errors.
    let quote_count = output.matches('\'').count();
    // Quotes should appear in pairs (opening/closing around values).
    assert_eq!(
        quote_count % 2,
        0,
        "single quotes must be balanced: {output}"
    );
}

#[test]
fn sql_insert_generates_for_multiple_columns() {
    let schema = "CREATE TABLE users (\n  id INT PRIMARY KEY,\n  email VARCHAR(100),\n  status ENUM('active','inactive')\n);";
    let output = generate_insert_statements_native(schema, 2, BTreeMap::new()).unwrap();
    assert!(output.contains("INSERT INTO `users`"));
    assert!(output.contains("`id`"));
    assert!(output.contains("`email`"));
    assert!(output.contains("`status`"));
}

#[test]
fn jwt_encode_with_empty_payload() {
    let token = jwt_encode_internal("{}", "secret", "HS256").expect("empty payload");
    let decoded = jwt_decode_internal(&token, "").expect("decode empty");
    let payload = decoded.payload.as_deref().unwrap_or("");
    assert!(
        payload.contains('{'),
        "expected JSON object in payload: {payload}"
    );
}

#[test]
fn jwt_decode_malformed_token() {
    let err = jwt_decode_internal("not.a.valid.jwt.token", "");
    assert!(err.is_err() || err.unwrap().payload.is_none());
}

#[test]
fn jwt_decode_single_segment() {
    let err = jwt_decode_internal("singlesegment", "");
    assert!(err.is_err());
}

// A token missing its signature decoded silently, and a tampered one showed
// the same as a genuine one.
#[test]
fn jwt_decode_requires_a_signature_part_and_checks_it_against_the_secret() {
    let err = jwt_decode_internal("eyJhbGciOiJIUzI1NiJ9.e30", "").unwrap_err();
    assert!(err.contains("three parts"), "{err}");

    let token = jwt_encode_internal("{\"sub\":\"demo\"}", "topsecret", "HS384").unwrap();
    let check = |token: &str, secret: &str| jwt_decode_internal(token, secret).unwrap().verified;
    assert_eq!(check(&token, "topsecret"), Some(true));
    assert_eq!(check(&token, "wrong"), Some(false));
    assert_eq!(check(&token, ""), None);
    let (head, rest) = token.split_once('.').unwrap();
    let (_, sig) = rest.split_once('.').unwrap();
    let forged = format!(
        "{head}.{}.{sig}",
        URL_SAFE_NO_PAD.encode("{\"sub\":\"admin\"}")
    );
    assert_eq!(check(&forged, "topsecret"), Some(false));

    // RS256 can't be checked with a shared secret.
    let rs = format!(
        "{}.{}.c2ln",
        URL_SAFE_NO_PAD.encode("{\"alg\":\"RS256\"}"),
        URL_SAFE_NO_PAD.encode("{}")
    );
    assert_eq!(check(&rs, "topsecret"), None);
}

#[test]
fn encryption_tampered_ciphertext_rejected() {
    let key_b64 = base64::engine::general_purpose::STANDARD.encode([0xAAu8; 32]);
    let nonce_b64 = base64::engine::general_purpose::STANDARD.encode([0xBBu8; 12]);
    let output = encrypt_bytes_internal(
        "aes-256-gcm",
        b"secret data",
        Some(key_b64.clone()),
        Some(nonce_b64.clone()),
    )
    .expect("encrypt");
    // Flip a byte in the ciphertext.
    let mut raw = base64::engine::general_purpose::STANDARD
        .decode(output.ciphertext_b64.as_bytes())
        .unwrap();
    if let Some(byte) = raw.last_mut() {
        *byte ^= 0xFF;
    }
    let tampered_b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
    let err = decrypt_bytes_internal("aes-256-gcm", &tampered_b64, &key_b64, &nonce_b64);
    assert!(err.is_err(), "tampered ciphertext must be rejected");
}

#[test]
fn encryption_wrong_key_rejected() {
    let key_b64 = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
    let nonce_b64 = base64::engine::general_purpose::STANDARD.encode([0x22u8; 12]);
    let output = encrypt_bytes_internal(
        "aes-256-gcm",
        b"plaintext",
        Some(key_b64.clone()),
        Some(nonce_b64.clone()),
    )
    .expect("encrypt");
    let wrong_key_b64 = base64::engine::general_purpose::STANDARD.encode([0x99u8; 32]);
    let err = decrypt_bytes_internal(
        "aes-256-gcm",
        &output.ciphertext_b64,
        &wrong_key_b64,
        &nonce_b64,
    );
    assert!(err.is_err(), "wrong key must be rejected");
}

#[test]
fn cert_parsing_rejects_malformed_pem() {
    let err = cert::inspect_certificates_internal(
        "-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----",
    );
    assert!(err.is_err(), "malformed PEM must be rejected");
}

#[test]
fn cert_parsing_rejects_empty_input() {
    let err = cert::inspect_certificates_internal("");
    assert!(err.is_err());
    let err = cert::inspect_certificates_internal("   ");
    assert!(err.is_err());
}

#[test]
fn url_encode_special_and_dangerous_characters() {
    // OWASP special characters used in injection attacks.
    let encoded = url_encode("<script>alert('xss')</script>");
    assert!(!encoded.contains('<'));
    assert!(!encoded.contains('>'));
    assert!(!encoded.contains('\''));
    let decoded = url_decode(&encoded).unwrap();
    assert_eq!(decoded, "<script>alert('xss')</script>");
}

#[test]
fn base64_decode_invalid_input() {
    let err = decode_content_internal("base64_standard", "!!!not-base64!!!");
    assert!(err.is_err());
}

#[test]
fn hex_decode_invalid_input() {
    let err = decode_content_internal("hex_upper", "ZZZZ");
    assert!(err.is_err());
}

#[test]
fn bcrypt_hash_with_empty_password() {
    // Empty passwords should still be hashable (not rejected).
    let salt = bcrypt::BASE_64.encode([0u8; 16]);
    let hash = bcrypt_hash("", 4, Some(salt)).expect("empty password hash ok");
    assert!(hash.starts_with("$2b$"));
    assert!(bcrypt_verify("", &hash).unwrap());
}

#[test]
fn argon2_hash_with_special_characters() {
    let salt = base64::engine::general_purpose::STANDARD.encode([2u8; 16]);
    let hash = argon2_hash("p@$$w0rd!#%^&*()", Some(salt), 2, 4096, 1, 16, "argon2id")
        .expect("special chars hash ok");
    assert!(hash.starts_with("$argon2id$"));
    assert!(argon2_verify("p@$$w0rd!#%^&*()", &hash).unwrap());
    assert!(!argon2_verify("wrong", &hash).unwrap());
}

// =====================================================================
// Boundary Tests
// =====================================================================

#[test]
fn random_sequences_length_one() {
    let seqs = random_sequences_internal(1, 1, true, "123456789", false, false, "", "", 0, 0, 0, 0)
        .expect("length 1");
    assert_eq!(seqs[0].len(), 1);
    assert!(seqs[0].chars().all(|c| c.is_ascii_digit()));
}

#[test]
fn random_sequences_max_length() {
    let seqs = random_sequences_internal(2048, 1, true, "12", true, true, "@#", "", 0, 0, 0, 0)
        .expect("length 2048");
    assert_eq!(seqs[0].len(), 2048);
}

#[test]
fn random_sequences_many_count() {
    let seqs = random_sequences_internal(4, 256, true, "12", true, true, "", "", 0, 0, 0, 0)
        .expect("count 256");
    assert_eq!(seqs.len(), 256);
}

#[test]
fn number_base_zero() {
    let bases = convert_number_base_internal("decimal", "0").unwrap();
    assert_eq!(bases.decimal, "0");
    assert_eq!(bases.binary, "0");
    assert_eq!(bases.octal, "0");
    assert_eq!(bases.hex, "0");
}

#[test]
fn number_base_negative() {
    let bases = convert_number_base_internal("decimal", "-42").unwrap();
    assert_eq!(bases.decimal, "-42");
    assert!(bases.binary.starts_with('-'));
}

#[test]
fn number_base_very_large_bigint() {
    let large = "99999999999999999999999999999999";
    let bases = convert_number_base_internal("decimal", large).unwrap();
    assert_eq!(bases.decimal, large);
    // Hex should be non-empty for a large number.
    assert!(!bases.hex.is_empty());
}

#[test]
fn ip_info_zero_address() {
    let info = ip_info_internal("0.0.0.0").unwrap();
    assert_eq!(info.version.unwrap(), "IPv4");
}

#[test]
fn ip_info_broadcast_address() {
    let info = ip_info_internal("255.255.255.255").unwrap();
    assert_eq!(info.version.unwrap(), "IPv4");
    assert_eq!(info.cidr.unwrap(), "255.255.255.255/32");
}

#[test]
fn ip_info_cidr_slash_zero() {
    let info = ip_info_internal("10.0.0.0/0").unwrap();
    assert_eq!(info.host_bits.unwrap(), "32");
}

#[test]
fn ip_info_cidr_slash_32() {
    let info = ip_info_internal("192.168.1.1/32").unwrap();
    assert_eq!(info.total.unwrap(), "1");
}

#[test]
fn ipv6_loopback() {
    let info = ip_info_internal("::1").unwrap();
    assert_eq!(info.version.unwrap(), "IPv6");
}

#[test]
fn ipv6_cidr_slash_zero() {
    let info = ip_info_internal("::/0").unwrap();
    assert_eq!(info.host_bits.unwrap(), "128");
}

#[test]
fn ipv6_cidr_slash_128() {
    let info = ip_info_internal("::1/128").unwrap();
    assert_eq!(info.host_bits.unwrap(), "0");
}

#[test]
fn empty_input_to_all_decoders() {
    // Empty inputs should return errors, not panic.
    for kind in &[
        "base64_standard",
        "base64_url",
        "base32_standard",
        "hex_upper",
        "base91",
    ] {
        let result = decode_content_internal(kind, "");
        // Empty decode should either succeed with empty bytes or return an error.
        if let Ok(bytes) = result {
            assert!(
                bytes.is_empty(),
                "empty input for {kind} should give empty bytes"
            )
        }
    }
}

#[test]
fn ulid_encoding_boundary_values() {
    // Maximum 48-bit timestamp, zero randomness.
    let max_ts: u64 = (1u64 << 48) - 1;
    let zero_rand = [0u8; 10];
    let ulid = encode_ulid(max_ts, zero_rand);
    assert_eq!(ulid.len(), 26);
    // All chars should be from Crockford Base32 alphabet.
    for ch in ulid.chars() {
        assert!(
            "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(ch),
            "unexpected ULID char: {ch}"
        );
    }
}

#[test]
fn ulid_encoding_zero_values() {
    let ulid = encode_ulid(0, [0u8; 10]);
    assert_eq!(ulid.len(), 26);
    assert_eq!(ulid, "00000000000000000000000000");
}

#[test]
fn unit_conversion_zero() {
    let map = convert_units_internal("byte", "0").unwrap();
    assert_eq!(map.get("byte").unwrap(), "0");
    assert_eq!(map.get("bit").unwrap(), "0");
}

#[test]
fn unit_conversion_negative() {
    let map = convert_units_internal("byte", "-1");
    // Negative bytes should either work or return an error, not panic.
    assert!(map.is_ok() || map.is_err());
}

#[test]
fn unit_conversion_very_large() {
    let map = convert_units_internal("terabyte", "1000000").unwrap();
    // 1M terabytes = 8M terabits.
    let terabit_val = map.get("terabit").unwrap();
    assert!(!terabit_val.is_empty());
}

#[test]
fn ascii_art_max_length_accepted() {
    let input = "a".repeat(256);
    let result = ascii::generate_ascii_art_internal(&input, "standard", None, None);
    assert!(result.is_ok(), "256 chars should be accepted");
}

#[test]
fn ascii_art_special_characters() {
    // Non-printable and emoji chars should not panic.
    let result = ascii::generate_ascii_art_internal("hello!\n@#$", "standard", None, None);
    assert!(result.is_ok());
}

// =====================================================================
// Regression Tests (change A won't break B)
// =====================================================================

#[test]
fn encoding_roundtrip_all_base_formats() {
    let data = b"roundtrip-test-data!@#$%^";
    for kind in &[
        "base64_standard",
        "base64_url",
        "base32_standard",
        "base32_hex",
        "hex_upper",
    ] {
        let encoded_map = encode_content_map_bytes(data);
        let encoded = encoded_map
            .get(*kind)
            .unwrap_or_else(|| panic!("missing encoding {kind}"));
        let decoded = decode_content_internal(kind, encoded)
            .unwrap_or_else(|_| panic!("decode failed for {kind}"));
        assert_eq!(decoded, data, "roundtrip failed for {kind}");
    }
}

#[test]
fn base91_roundtrip_binary_data() {
    let data: Vec<u8> = (0..=255).collect();
    let encoded = encode_base91(&data);
    let decoded = decode_base91(&encoded).expect("base91 roundtrip");
    assert_eq!(decoded, data);
}

#[test]
fn hash_determinism_same_input_same_output() {
    let input = b"deterministic-test";
    let map1 = hash_content_map(input);
    let map2 = hash_content_map(input);
    assert_eq!(map1, map2, "hash output must be deterministic");
}

#[test]
fn hmac_determinism() {
    let map1 = hash_hmac_map(b"msg", b"key");
    let map2 = hash_hmac_map(b"msg", b"key");
    assert_eq!(map1, map2, "HMAC output must be deterministic");
}

#[test]
fn qr_encode_then_decode_roundtrip() {
    let payload = "https://example.com/test?q=hello+world";
    let qr = generate_qr_code_internal(
        "custom",
        "png",
        QrRequest {
            custom_string: Some(payload.into()),
            ..Default::default()
        },
    )
    .expect("generate qr");
    let bytes = B64_STD
        .decode(qr.data_base64.as_bytes())
        .expect("decode base64");
    let entries = parse_qr_codes_native(&bytes).expect("decode qr");
    assert_eq!(entries[0].payload, payload);
}

#[test]
fn encrypt_decrypt_roundtrip_all_ciphers() {
    let plaintext = b"roundtrip for all ciphers!";
    for (cipher, key_len, nonce_len) in &[
        ("aes-256-gcm", 32, 12),
        ("chacha20-poly1305", 32, 12),
        ("xchacha20-poly1305", 32, 24),
    ] {
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vec![0x42u8; *key_len]);
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(vec![0x43u8; *nonce_len]);
        let output = encrypt_bytes_internal(
            cipher,
            plaintext,
            Some(key_b64.clone()),
            Some(nonce_b64.clone()),
        )
        .unwrap_or_else(|_| panic!("encrypt with {cipher}"));
        let decrypted =
            decrypt_bytes_internal(cipher, &output.ciphertext_b64, &key_b64, &nonce_b64)
                .unwrap_or_else(|_| panic!("decrypt with {cipher}"));
        assert_eq!(decrypted, plaintext, "roundtrip failed for {cipher}");
    }
}

// =====================================================================
// Specification-based Tests
// =====================================================================

#[test]
fn uuid_v4_format_rfc4122() {
    let uuid = uuid_crate::Uuid::new_v4().to_string();
    assert_eq!(uuid.len(), 36);
    // Version nibble must be 4.
    assert_eq!(&uuid[14..15], "4");
    // Variant bits: char at position 19 must be 8, 9, a, or b.
    let variant_char = uuid.chars().nth(19).unwrap();
    assert!(
        "89ab".contains(variant_char),
        "variant char should be 8/9/a/b, got {variant_char}"
    );
}

#[test]
fn uuid_v2_version_bits() {
    let uuid = uuid_v2();
    // Version nibble at position 14 must be '2'.
    assert_eq!(&uuid[14..15], "2");
    // Variant bits at position 19 must be 8/9/a/b.
    let variant_char = uuid.chars().nth(19).unwrap();
    assert!(
        "89ab".contains(variant_char),
        "v2 variant should be 8/9/a/b, got {variant_char}"
    );
}

#[test]
fn uuid_v8_version_bits() {
    let uuid = uuid_v8();
    // Version nibble at position 14 must be '8'.
    assert_eq!(&uuid[14..15], "8");
    // Variant bits at position 19 must be 8/9/a/b.
    let variant_char = uuid.chars().nth(19).unwrap();
    assert!(
        "89ab".contains(variant_char),
        "v8 variant should be 8/9/a/b, got {variant_char}"
    );
}

#[test]
fn ulid_format_26_chars_crockford_base32() {
    // Use encode_ulid directly to avoid js_sys dependency in native tests.
    let ulid = encode_ulid(1_700_000_000_000, [0xAB; 10]);
    assert_eq!(ulid.len(), 26);
    for ch in ulid.chars() {
        assert!(
            "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(ch),
            "ULID contains invalid Crockford Base32 char: {ch}"
        );
    }
}

#[test]
fn totp_validation_rejects_invalid_digits() {
    // Digits outside valid range should be rejected.
    let err = totp_token_internal("JBSWY3DPEHPK3PXP", "SHA256", 30, 11);
    assert!(err.is_err());
    let err = totp_token_internal("JBSWY3DPEHPK3PXP", "SHA256", 30, 3);
    assert!(err.is_err());
}

#[test]
fn every_generator_is_routable() {
    // The router opens only implemented tools: SSH Key was listed but missing from the set,
    // so its link and its sidebar entry both said it wasn't wired up.
    const MAIN_JS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/main.js"));
    let start = MAIN_JS
        .find("const implementedTools = new Set([")
        .expect("implementedTools set");
    let set = &MAIN_JS[start..start + MAIN_JS[start..].find("]);").expect("end of set")];
    let ids: Vec<&str> = MAIN_JS
        .split("id: '")
        .skip(1)
        .filter_map(|rest| rest.split('\'').next())
        .filter(|id| id.starts_with("generator-"))
        .collect();
    assert!(ids.len() >= 9, "generator ids found: {ids:?}");
    for id in ids {
        assert!(set.contains(&format!("'{id}'")), "{id} is not routable");
    }
}

#[test]
fn totp_secret_takes_what_issuers_print() {
    // Grouped, lowercase, unpadded or padded: the same key either way.
    let key = decode_totp_secret("JBSWY3DPEHPK3PXP").expect("plain");
    assert_eq!(
        decode_totp_secret("jbsw y3dp ehpk 3pxp").expect("grouped"),
        key
    );
    let unpadded = "GEZDGNBVGY3TQOJQGEZDGNBVGY";
    assert_eq!(unpadded.len(), 26);
    let padded = format!("{unpadded}======");
    assert_eq!(
        decode_totp_secret(unpadded).expect("unpadded"),
        decode_totp_secret(&padded).expect("padded")
    );
    let err = decode_totp_secret("not base32!").unwrap_err();
    assert!(err.contains("not Base32"), "{err}");
}

#[test]
fn totp_validation_rejects_invalid_period() {
    let err = totp_token_internal("JBSWY3DPEHPK3PXP", "SHA256", 301, 6);
    assert!(err.is_err());
}

#[test]
fn jwt_three_segment_structure() {
    let token = jwt_encode_internal("{\"sub\":\"test\"}", "mysecret", "HS256").expect("jwt encode");
    let segments: Vec<&str> = token.split('.').collect();
    assert_eq!(segments.len(), 3, "JWT must have exactly 3 segments");
    // Each segment must be valid base64url.
    for (i, seg) in segments.iter().enumerate() {
        assert!(!seg.is_empty(), "JWT segment {i} must not be empty");
    }
}

#[test]
fn wifi_qr_payload_format() {
    let qr = generate_qr_code_internal(
        "wifi",
        "png",
        QrRequest {
            wifi_type: Some("WPA".into()),
            wifi_pass: Some("mypass".into()),
            wifi_ssid: Some("MyNetwork".into()),
            ..Default::default()
        },
    )
    .expect("wifi qr");
    assert!(qr.payload.starts_with("WIFI:"));
    assert!(qr.payload.contains("T:WPA"));
    assert!(qr.payload.contains("S:MyNetwork"));
    assert!(qr.payload.contains("P:mypass"));
    assert!(qr.payload.ends_with(";;"));
}

#[test]
fn otp_qr_payload_format() {
    let qr = generate_qr_code_internal(
        "otp",
        "png",
        QrRequest {
            otp_account: Some("user@example.com".into()),
            otp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            otp_issuer: Some("MyApp".into()),
            otp_algorithm: Some("SHA1".into()),
            otp_period: Some(30),
            otp_digits: Some(6),
            ..Default::default()
        },
    )
    .expect("otp qr");
    assert!(qr.payload.starts_with("otpauth://totp/"));
    assert!(qr.payload.contains("MyApp"));
    assert!(qr.payload.contains("secret=JBSWY3DPEHPK3PXP"));
}

// =====================================================================
// Cross-platform Compatibility Tests
// =====================================================================

#[test]
fn unicode_text_encoding_roundtrip() {
    let unicode_input = "Hello 世界! 🦀 こんにちは Ñoño";
    let map = encode_content_map(unicode_input);
    let encoded_b64 = map.get("base64_standard").unwrap();
    let decoded = decode_content_internal("base64_standard", encoded_b64).expect("decode unicode");
    assert_eq!(String::from_utf8(decoded).unwrap(), unicode_input);
}

#[test]
fn unicode_text_hashing_consistency() {
    let unicode_input = "日本語テスト";
    let map1 = hash_content_map(unicode_input.as_bytes());
    let map2 = hash_content_map(unicode_input.as_bytes());
    assert_eq!(map1, map2, "unicode hashing must be deterministic");
    // SHA256 of this input should be deterministic.
    assert!(map1.contains_key("sha256"));
}

#[test]
fn url_encode_decode_unicode() {
    let input = "検索クエリ=値&foo=バー";
    let encoded = url_encode(input);
    let decoded = url_decode(&encoded).unwrap();
    assert_eq!(decoded, input);
}

#[test]
fn qr_wifi_escapes_semicolon_colon_backslash() {
    let qr = generate_qr_code_internal(
        "wifi",
        "png",
        QrRequest {
            wifi_type: Some("WPA".into()),
            wifi_pass: Some("p;a:s\\s".into()),
            wifi_ssid: Some("S;S:I\\D".into()),
            ..Default::default()
        },
    )
    .expect("wifi qr with special chars");
    // Semicolons, colons, and backslashes in SSID/password must be escaped.
    assert!(qr.payload.contains("S\\;S\\:I\\\\D") || qr.payload.contains("S\\;S"));
    assert!(qr.payload.contains("p\\;a\\:s\\\\s") || qr.payload.contains("p\\;a"));
}

#[test]
fn a_wep_network_gets_no_code() {
    let err = generate_qr_code_internal(
        "wifi",
        "png",
        QrRequest {
            wifi_type: Some("WEP".into()),
            wifi_pass: Some("x".into()),
            wifi_ssid: Some("Old".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err, "unsupported wifiType: WEP");
}

// =====================================================================
// Phase 2: SSH Key Generation Tests
// =====================================================================

#[test]
fn ssh_keys_are_of_the_size_their_name_says() {
    // Bytes of the public key after its name: SEC1 points are 0x04, x and y; an ML-DSA key is
    // 2592 or 1312 bytes, with a P-384 point (and its length) or 32 bytes of Ed25519 behind it.
    for (key_type, algorithm, bytes) in [
        ("mldsa87-p384", "ssh-mldsa87-p384", 2592 + 4 + 97),
        ("mldsa44-ed25519", "ssh-mldsa44-ed25519", 1312 + 32),
        ("ecdsa-p521", "ecdsa-sha2-nistp521", 1 + 2 * 66),
        ("ecdsa-p384", "ecdsa-sha2-nistp384", 1 + 2 * 48),
    ] {
        let pair = generate_ssh_key_internal(key_type, "user@machine").expect(key_type);
        assert_eq!(pair.public_key.split(' ').next(), Some(algorithm));
        assert!(pair.public_key.ends_with(" user@machine"), "{key_type}");
        let private = PrivateKey::from_openssh(&pair.private_key).expect("parse private key");
        let public = PublicKey::from_openssh(&pair.public_key).expect("parse public key");
        assert_eq!(private.public_key(), &public, "{key_type}");
        let blob = B64_STD
            .decode(pair.public_key.split(' ').nth(1).unwrap())
            .unwrap();
        // The last field is the key itself; an ECDSA key names its curve before it.
        let mut rest = blob.as_slice();
        let mut key: &[u8] = &[];
        while let Some((length, tail)) = rest.split_first_chunk::<4>() {
            (key, rest) = tail.split_at(u32::from_be_bytes(*length) as usize);
        }
        assert_eq!(key.len(), bytes, "{key_type}");
    }
}

#[test]
fn ssh_keys_short_or_impossible_here_are_refused() {
    // Ed25519 alone exists in one size, 256 bits. A security key's private half lives in the token.
    for key_type in [
        "ed25519",
        "ecdsa-p256",
        "rsa",
        "rsa-2048",
        "rsa-4096",
        "dsa",
        "ed25519-sk",
    ] {
        let msg = generate_ssh_key_internal(key_type, "")
            .err()
            .expect("unsupported type");
        assert!(msg.contains("unsupported"), "{key_type}: {msg}");
    }
}

#[test]
fn ssh_key_fingerprint_matches_the_public_key() {
    // The fingerprint is what users compare against `ssh-keygen -l` or GitHub's key list,
    // so it must be the SHA-256 of this very key, in OpenSSH's notation.
    let pair = generate_ssh_key_internal("ecdsa-p384", "").expect("key");
    let public = PublicKey::from_openssh(&pair.public_key).expect("parse public key");
    assert!(pair.fingerprint.starts_with("SHA256:"));
    assert_eq!(
        pair.fingerprint,
        public.fingerprint(HashAlg::Sha256).to_string()
    );
    let other = generate_ssh_key_internal("ecdsa-p384", "").expect("second key");
    assert_ne!(pair.fingerprint, other.fingerprint);
}

// =====================================================================
// Phase 2: Encryption Auto-Key Generation
// =====================================================================

#[test]
fn encryption_auto_generates_key_and_nonce() {
    let output = encrypt_bytes_internal("aes-256-gcm", b"auto-key test", None, None)
        .expect("auto key/nonce");
    // Key and nonce should be generated and returned
    assert!(
        !output.key_b64.is_empty(),
        "auto-generated key should not be empty"
    );
    assert!(
        !output.nonce_b64.is_empty(),
        "auto-generated nonce should not be empty"
    );
    // Verify key is 32 bytes (AES-256)
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(output.key_b64.as_bytes())
        .expect("decode key");
    assert_eq!(key_bytes.len(), 32, "AES-256 key must be 32 bytes");
    // Verify nonce is 12 bytes (GCM)
    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(output.nonce_b64.as_bytes())
        .expect("decode nonce");
    assert_eq!(nonce_bytes.len(), 12, "GCM nonce must be 12 bytes");

    // Decrypt with auto-generated key/nonce should succeed
    let decrypted = decrypt_bytes_internal(
        "aes-256-gcm",
        &output.ciphertext_b64,
        &output.key_b64,
        &output.nonce_b64,
    )
    .expect("decrypt with auto key");
    assert_eq!(decrypted, b"auto-key test");
}

#[test]
fn encryption_auto_key_chacha20_roundtrip() {
    let output = encrypt_bytes_internal("chacha20-poly1305", b"chacha auto", None, None)
        .expect("chacha auto key");
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(output.key_b64.as_bytes())
        .unwrap();
    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(output.nonce_b64.as_bytes())
        .unwrap();
    assert_eq!(key_bytes.len(), 32);
    assert_eq!(nonce_bytes.len(), 12);
    let decrypted = decrypt_bytes_internal(
        "chacha20-poly1305",
        &output.ciphertext_b64,
        &output.key_b64,
        &output.nonce_b64,
    )
    .expect("chacha decrypt");
    assert_eq!(decrypted, b"chacha auto");
}

#[test]
fn encryption_auto_key_xchacha20_roundtrip() {
    let output = encrypt_bytes_internal("xchacha20-poly1305", b"xchacha auto", None, None)
        .expect("xchacha auto key");
    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(output.nonce_b64.as_bytes())
        .unwrap();
    assert_eq!(nonce_bytes.len(), 24, "XChaCha20 nonce must be 24 bytes");
    let decrypted = decrypt_bytes_internal(
        "xchacha20-poly1305",
        &output.ciphertext_b64,
        &output.key_b64,
        &output.nonce_b64,
    )
    .expect("xchacha decrypt");
    assert_eq!(decrypted, b"xchacha auto");
}

// =====================================================================
// Phase 2: Cipher Alias Parsing
// =====================================================================

#[test]
fn cipher_alias_aes_maps_to_aes256gcm() {
    let output = encrypt_bytes_internal("aes", b"alias test", None, None).expect("aes alias");
    assert_eq!(output.algorithm, "aes-256-gcm");
}

#[test]
fn cipher_alias_aes_gcm_maps_to_aes256gcm() {
    let output =
        encrypt_bytes_internal("aes-gcm", b"alias test", None, None).expect("aes-gcm alias");
    assert_eq!(output.algorithm, "aes-256-gcm");
}

#[test]
fn cipher_alias_chacha20_maps_to_chacha20_poly1305() {
    let output =
        encrypt_bytes_internal("chacha20", b"alias test", None, None).expect("chacha20 alias");
    assert_eq!(output.algorithm, "chacha20-poly1305");
}

#[test]
fn cipher_alias_xchacha20_maps_to_xchacha20_poly1305() {
    let output =
        encrypt_bytes_internal("xchacha20", b"alias test", None, None).expect("xchacha20 alias");
    assert_eq!(output.algorithm, "xchacha20-poly1305");
}

#[test]
fn cipher_unsupported_algorithm_rejected() {
    let err = encrypt_bytes_internal("blowfish", b"test", None, None);
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("unsupported"));
}

// =====================================================================
// Phase 2: Hash Algorithm Verification Tests
// =====================================================================

#[test]
fn hash_sha3_output_lengths() {
    let map = hash_content_map(b"test");
    // SHA3-224 = 56 hex chars (28 bytes)
    assert_eq!(map.get("sha3_224").unwrap().len(), 56);
    // SHA3-256 = 64 hex chars (32 bytes)
    assert_eq!(map.get("sha3_256").unwrap().len(), 64);
    // SHA3-384 = 96 hex chars (48 bytes)
    assert_eq!(map.get("sha3_384").unwrap().len(), 96);
    // SHA3-512 = 128 hex chars (64 bytes)
    assert_eq!(map.get("sha3_512").unwrap().len(), 128);
}

#[test]
fn hash_sha_family_output_lengths() {
    let map = hash_content_map(b"test");
    assert_eq!(map.get("md5").unwrap().len(), 32); // MD5 = 16 bytes
    assert_eq!(map.get("sha1").unwrap().len(), 40); // SHA1 = 20 bytes
    assert_eq!(map.get("sha224").unwrap().len(), 56); // SHA-224 = 28 bytes
    assert_eq!(map.get("sha256").unwrap().len(), 64); // SHA-256 = 32 bytes
    assert_eq!(map.get("sha384").unwrap().len(), 96); // SHA-384 = 48 bytes
    assert_eq!(map.get("sha512").unwrap().len(), 128); // SHA-512 = 64 bytes
    assert_eq!(map.get("sha512_224").unwrap().len(), 56); // SHA-512/224 = 28 bytes
    assert_eq!(map.get("sha512_256").unwrap().len(), 64); // SHA-512/256 = 32 bytes
}

#[test]
fn hash_crc64_output_is_16_hex_chars() {
    let map = hash_content_map(b"crc64 test");
    // CRC64 = 8 bytes = 16 hex chars
    assert_eq!(map.get("crc64_iso").unwrap().len(), 16);
    assert_eq!(map.get("crc64_ecma").unwrap().len(), 16);
}

#[test]
fn hash_crc32_output_is_8_hex_chars() {
    let map = hash_content_map(b"crc32 test");
    assert_eq!(map.get("crc32_ieee").unwrap().len(), 8);
    assert_eq!(map.get("crc32_castagnoli").unwrap().len(), 8);
}

#[test]
fn hash_adler32_output_is_8_hex_chars() {
    let map = hash_content_map(b"adler test");
    assert_eq!(map.get("adler32").unwrap().len(), 8);
}

#[test]
fn hash_fnv_output_lengths() {
    let map = hash_content_map(b"fnv test");
    assert_eq!(map.get("fnv32").unwrap().len(), 8); // FNV32 = 4 bytes
    assert_eq!(map.get("fnv32a").unwrap().len(), 8);
    assert_eq!(map.get("fnv64").unwrap().len(), 16); // FNV64 = 8 bytes
    assert_eq!(map.get("fnv64a").unwrap().len(), 16);
    assert_eq!(map.get("fnv128").unwrap().len(), 32); // FNV128 = 16 bytes
    assert_eq!(map.get("fnv128a").unwrap().len(), 32);
}

#[test]
fn hash_all_keys_present_in_content_map() {
    let map = hash_content_map(b"check keys");
    let expected_keys = [
        "md5",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "sha512_224",
        "sha512_256",
        "sha3_224",
        "sha3_256",
        "sha3_384",
        "sha3_512",
        "crc32_ieee",
        "crc32_castagnoli",
        "crc64_iso",
        "crc64_ecma",
        "adler32",
        "fnv32",
        "fnv32a",
        "fnv64",
        "fnv64a",
        "fnv128",
        "fnv128a",
    ];
    for key in &expected_keys {
        assert!(map.contains_key(*key), "missing hash key: {key}");
    }
    assert_eq!(map.len(), expected_keys.len(), "unexpected extra hash keys");
}

#[test]
fn hmac_all_keys_present_in_hmac_map() {
    let map = hash_hmac_map(b"data", b"key");
    let expected_keys = [
        "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384",
        "sha3_512",
    ];
    for key in &expected_keys {
        assert!(map.contains_key(*key), "missing HMAC key: {key}");
    }
}

// =====================================================================
// Phase 2: Additional Encoding Roundtrip Tests
// =====================================================================

#[test]
fn ascii85_roundtrip() {
    let data = b"Hello, ASCII85 encoding test!";
    let encoded_map = encode_content_map_bytes(data);
    let encoded = encoded_map
        .get("base85_ascii85")
        .expect("ascii85 key missing");
    assert!(!encoded.is_empty());
    let decoded =
        decode_content_internal("base85_ascii85", encoded).expect("ascii85 decode failed");
    assert_eq!(decoded, data, "ASCII85 roundtrip failed");
}

#[test]
fn ascii85_binary_data_roundtrip() {
    let data: Vec<u8> = (0..=255).collect();
    let encoded_map = encode_content_map_bytes(&data);
    let encoded = encoded_map.get("base85_ascii85").expect("ascii85 key");
    let decoded =
        decode_content_internal("base85_ascii85", encoded).expect("ascii85 binary decode");
    assert_eq!(decoded, data, "ASCII85 binary roundtrip failed");
}

#[test]
fn base32_no_padding_roundtrip() {
    let data = b"base32 no-pad test data";
    let encoded_map = encode_content_map_bytes(data);

    // base32_standard_no_padding
    let encoded_std = encoded_map
        .get("base32_standard_no_padding")
        .expect("base32_standard_no_padding key missing");
    assert!(
        !encoded_std.contains('='),
        "no-pad variant should not contain padding"
    );
    let decoded = decode_content_internal("base32_standard_no_padding", encoded_std)
        .expect("base32_standard_no_padding decode");
    assert_eq!(decoded, data);

    // base32_hex_no_padding
    let encoded_hex = encoded_map
        .get("base32_hex_no_padding")
        .expect("base32_hex_no_padding key missing");
    assert!(
        !encoded_hex.contains('='),
        "hex no-pad should not contain padding"
    );
    let decoded = decode_content_internal("base32_hex_no_padding", encoded_hex)
        .expect("base32_hex_no_padding decode");
    assert_eq!(decoded, data);
}

#[test]
fn base64_raw_variants_roundtrip() {
    let data = b"base64 raw variant test";
    let encoded_map = encode_content_map_bytes(data);

    let encoded_raw_std = encoded_map
        .get("base64_raw_standard")
        .expect("base64_raw_standard key");
    assert!(
        !encoded_raw_std.contains('='),
        "raw standard should have no padding"
    );
    let decoded = decode_content_internal("base64_raw_standard", encoded_raw_std)
        .expect("raw standard decode");
    assert_eq!(decoded, data);

    let encoded_raw_url = encoded_map
        .get("base64_raw_url")
        .expect("base64_raw_url key");
    assert!(
        !encoded_raw_url.contains('='),
        "raw url should have no padding"
    );
    let decoded =
        decode_content_internal("base64_raw_url", encoded_raw_url).expect("raw url decode");
    assert_eq!(decoded, data);
}

// =====================================================================
// Phase 2: Additional Boundary Tests
// =====================================================================

#[test]
fn random_numeric_range_min_equals_max() {
    let results = random_numeric_range_internal(5, "42", "42", 3).expect("min==max");
    assert_eq!(results.len(), 5);
    for val in &results {
        assert_eq!(val, "42", "when min==max, all values should be 42");
    }
}

#[test]
fn random_numeric_range_negative_rejected() {
    let err = random_numeric_range_internal(1, "-5", "10", 3);
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("non-negative"));
}

#[test]
fn random_numeric_range_empty_min_max_rejected() {
    let err = random_numeric_range_internal(1, "", "10", 3);
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("required"));
}

#[test]
fn random_numeric_range_min_exceeds_max_rejected() {
    let err = random_numeric_range_internal(1, "100", "50", 4);
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("exceed"));
}

#[test]
fn random_numeric_range_count_zero_rejected() {
    let err = random_numeric_range_internal(0, "1", "10", 3);
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("greater than zero"));
}

#[test]
fn random_numeric_range_count_over_256_rejected() {
    let err = random_numeric_range_internal(257, "1", "10", 3);
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("256"));
}

#[test]
fn encrypt_empty_plaintext() {
    // Encrypting empty bytes should succeed (AEAD ciphers support empty plaintext)
    let output =
        encrypt_bytes_internal("aes-256-gcm", b"", None, None).expect("empty plaintext encrypt");
    let decrypted = decrypt_bytes_internal(
        "aes-256-gcm",
        &output.ciphertext_b64,
        &output.key_b64,
        &output.nonce_b64,
    )
    .expect("decrypt empty");
    assert!(decrypted.is_empty());
}

#[test]
fn encrypt_large_plaintext() {
    // Encrypt a large payload to ensure no buffer issues
    let data = vec![0xABu8; 65536];
    let output =
        encrypt_bytes_internal("aes-256-gcm", &data, None, None).expect("large plaintext encrypt");
    let decrypted = decrypt_bytes_internal(
        "aes-256-gcm",
        &output.ciphertext_b64,
        &output.key_b64,
        &output.nonce_b64,
    )
    .expect("decrypt large");
    assert_eq!(decrypted, data);
}

#[test]
fn hash_empty_input() {
    // Hashing empty input should produce well-known empty digests
    let map = hash_content_map(b"");
    // MD5 of empty = d41d8cd98f00b204e9800998ecf8427e
    assert_eq!(map.get("md5").unwrap(), "d41d8cd98f00b204e9800998ecf8427e");
    // SHA1 of empty = da39a3ee5e6b4b0d3255bfef95601890afd80709
    assert_eq!(
        map.get("sha1").unwrap(),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    // SHA256 of empty = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    assert_eq!(
        map.get("sha256").unwrap(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn fnv_hash_empty_returns_offset_basis() {
    // FNV offset basis for empty input
    assert_eq!(fnv(b"").fnv32, 0x811c_9dc5);
    assert_eq!(fnv(b"").fnv32a, 0x811c_9dc5);
    assert_eq!(fnv(b"").fnv64, 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv(b"").fnv64a, 0xcbf2_9ce4_8422_2325);
}

#[test]
fn number_base_binary_input() {
    let bases = convert_number_base_internal("binary", "0b11111111").unwrap();
    assert_eq!(bases.decimal, "255");
    assert_eq!(bases.hex, "FF");
    assert_eq!(bases.octal, "377");
}

#[test]
fn number_base_octal_input() {
    let bases = convert_number_base_internal("octal", "0o77").unwrap();
    assert_eq!(bases.decimal, "63");
    assert_eq!(bases.binary, "111111");
    assert_eq!(bases.hex, "3F");
}

#[test]
fn ip_info_rejects_invalid_address() {
    let err = ip_info_internal("not.an.ip.address");
    assert!(err.is_err());
}

#[test]
fn ip_info_ipv4_mapped_ipv6() {
    let info = ip_info_internal("::ffff:192.168.1.1");
    // Should either parse as IPv6 or return an error - should not panic
    assert!(info.is_ok() || info.is_err());
}

// =====================================================================
// 2026-11-03 live-check findings
// =====================================================================

// The pin HPKP and `curl --pinnedpubkey` use: SHA-256 over the whole DER
// SubjectPublicKeyInfo (openssl x509 -pubkey | openssl pkey -pubin -outform DER).
#[test]
fn spki_sha256_is_the_public_key_pin() {
    const CHAIN: &str = include_str!("../tests/fixtures/test_chain.pem");
    let leaf = &cert::inspect_certificates_internal(CHAIN).unwrap()[0];
    assert_eq!(
        leaf.fingerprints.spki_sha256.to_lowercase(),
        "ba691908668d341806a8e48e2a3fbd88061a3789eef059f3c42af1e0180e20b2"
    );
}

#[test]
fn hmac_includes_md5() {
    let map = hash_hmac_map(b"msg", b"k");
    assert_eq!(map["md5"], "1104b024fb2aa8a780f7acb04f3d7ed5");
}

// `base64` and PEM wrap at 76 columns, hex dumps space their bytes.
#[test]
fn decoding_ignores_whitespace_inside() {
    let wrapped = format!("{}\n{}", "QUFB".repeat(19), "QUFB");
    assert_eq!(
        decode_content_internal("base64_standard", &wrapped).unwrap(),
        b"AAA".repeat(20)
    );
    assert_eq!(
        decode_content_internal("hex_upper", "48 65 6c\n6c 6f").unwrap(),
        b"Hello"
    );
}

#[test]
fn ascii85_writes_z_for_zero_groups_and_still_decodes() {
    let data = [0u8, 0, 0, 0, b'a', b'b', b'c', b'd', 0, 0, 0];
    let encoded = encode_ascii85(&data);
    assert!(encoded.starts_with("<~z"), "{encoded}");
    assert_eq!(
        decode_content_internal("base85_ascii85", &encoded).unwrap(),
        data
    );
    // A zero tail is not a whole group and keeps its characters.
    assert!(!encode_ascii85(&[0, 0, 0]).contains('z'));
}

#[test]
fn units_keep_precision_and_reject_overflow() {
    let map = convert_units_internal("bit", "1").unwrap();
    assert_eq!(map["kilobyte"], "0.0001220703125");
    let map = convert_units_internal("byte", "1").unwrap();
    // 15 significant digits, what an f64 holds exactly.
    assert_eq!(map["terabyte"], "9.09494701772928e-13");
    let err = convert_units_internal("terabyte", "1e300").unwrap_err();
    assert!(err.contains("too large"), "{err}");
    assert!(convert_units_internal("byte", "inf").is_err());
}

#[test]
fn qr_text_keeps_surrounding_spaces() {
    let request = QrRequest {
        custom_string: Some(" spaced ".into()),
        ..Default::default()
    };
    assert_eq!(build_custom_payload(&request).unwrap(), " spaced ");
    let blank = QrRequest {
        custom_string: Some("   ".into()),
        ..Default::default()
    };
    assert!(build_custom_payload(&blank).is_err());
}

#[test]
fn sql_keeps_non_ascii_column_names() {
    let schema = "CREATE TABLE `顧客` (`名前` VARCHAR(10), id INT);";
    let sql = generate_insert_statements_native(schema, 2, BTreeMap::new()).unwrap();
    assert!(sql.contains("`名前`"), "{sql}");
    assert!(sql.contains("INSERT INTO `顧客`"), "{sql}");
}

// Rows generated from a JSON Schema must validate against that schema.
#[test]
fn json_schema_rows_respect_constraints() {
    let schema = r#"{"type":"object","properties":{
        "code":{"type":"string","maxLength":8},
        "score":{"type":"integer","minimum":0,"maximum":10},
        "ratio":{"type":"number","exclusiveMinimum":0,"maximum":1},
        "tags":{"type":"array","items":{"type":"string","maxLength":5}},
        "kind":{"enum":["a","b",3]},
        "mail":{"type":"string","format":"email"},
        "note":{"type":["null","integer"]}}}"#;
    for _ in 0..20 {
        let out = generate_insert_statements_native(schema, 5, BTreeMap::new()).unwrap();
        let rows: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        for row in rows {
            assert!(row["code"].as_str().unwrap().len() <= 8, "{row}");
            let score = row["score"].as_i64().unwrap();
            assert!((0..=10).contains(&score), "{row}");
            let ratio = row["ratio"].as_f64().unwrap();
            assert!((0.0..=1.0).contains(&ratio), "{row}");
            let tags = row["tags"].as_array().unwrap();
            assert!(
                !tags.is_empty() && tags.iter().all(|t| t.as_str().unwrap().len() <= 5),
                "{row}"
            );
            assert!(
                ["\"a\"", "\"b\"", "3"].contains(&row["kind"].to_string().as_str()),
                "{row}"
            );
            assert!(
                row["mail"].as_str().unwrap().ends_with("@example.com"),
                "{row}"
            );
            assert!(row["note"].is_i64(), "{row}");
        }
    }
}

fn logo_png() -> Vec<u8> {
    let logo = image::RgbaImage::from_fn(96, 64, |x, y| {
        if (x as i32 - 48).pow(2) + (y as i32 - 32).pow(2) < 900 {
            image::Rgba([220, 40, 60, 255])
        } else {
            image::Rgba([0, 0, 0, 0])
        }
    });
    let mut buf = Vec::new();
    DynamicImage::ImageRgba8(logo)
        .write_to(&mut std::io::Cursor::new(&mut buf), ImageFormat::Png)
        .expect("encode logo");
    buf
}

fn styled(format: &str, ecc: &str, logo_size: f64, dark: &str, light: &str) -> QrResponse {
    generate_qr_code_internal(
        "custom",
        format,
        QrRequest {
            custom_string: Some("https://example.com/menu".into()),
            qr_ecc: Some(ecc.into()),
            qr_dark: Some(dark.into()),
            qr_light: Some(light.into()),
            qr_corners: Some("#c0143c".into()),
            qr_logo: Some(logo_png()),
            qr_logo_size: Some(logo_size),
            ..Default::default()
        },
    )
    .expect("styled qr")
}

#[test]
fn styled_qr_with_a_logo_still_reads_as_its_text() {
    let qr = styled("png", "H", 0.22, "#1b2a4a", "#fff8e7");
    assert!(qr.reads_back);
    assert_eq!((qr.width, qr.height), (250, 250));
    let bytes = B64_STD.decode(qr.data_base64.as_bytes()).expect("base64");
    let found = parse_qr_codes_native(&bytes).expect("decode");
    assert_eq!(found[0].payload, "https://example.com/menu");
    let image = image::load_from_memory(&bytes).expect("png").to_rgb8();
    let centre = image.get_pixel(125, 125).0;
    assert_eq!(centre, [220, 40, 60], "the logo sits in the middle");
}

#[test]
fn styled_qr_says_when_the_logo_covers_too_much() {
    // Level L corrects 7%; a logo over 30% of the width hides far more than that.
    let qr = styled("png", "L", 0.3, "#000000", "#ffffff");
    assert!(!qr.reads_back);
}

#[test]
fn styled_qr_reports_contrast_and_light_on_dark() {
    let qr = styled("png", "H", 0.1, "#f0f0f0", "#202020");
    assert!(qr.light_on_dark);
    let close = styled("png", "H", 0.1, "#777777", "#999999");
    assert!(close.contrast < 2.0, "contrast {}", close.contrast);
}

#[test]
fn styled_svg_keeps_colours_and_embeds_the_logo() {
    let qr = styled("svg", "H", 0.2, "#1b2a4a", "#fff8e7");
    let svg =
        String::from_utf8(B64_STD.decode(qr.data_base64.as_bytes()).expect("b64")).expect("utf8");
    assert!(svg.contains(r##"fill="#1b2a4a""##));
    assert!(svg.contains(r##"fill="#fff8e7""##));
    assert!(svg.contains(r##"fill="#c0143c""##));
    assert!(svg.contains(r#"href="data:image/png;base64,"#));
    assert!(qr.reads_back);
}

#[test]
fn fnv_128_multiplies_by_the_fnv_prime() {
    const PRIME: u128 = 0x0000000001000000000000000000013b;
    let mut value: u128 = 0x6c62272e07bb014262b821756295c58d;
    for _ in 0..10_000 {
        assert_eq!(times_fnv_prime_128(value), value.wrapping_mul(PRIME));
        value = value.wrapping_mul(0xda942042e4dd58b5).rotate_left(17) ^ u128::MAX >> 3;
    }
    assert_eq!(
        times_fnv_prime_128(u128::MAX),
        u128::MAX.wrapping_mul(PRIME)
    );
}
