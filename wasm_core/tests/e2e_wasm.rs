#![cfg(target_arch = "wasm32")]

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use bcrypt::BASE_64;
use js_sys::{Object, Reflect}; // Build JS payloads for wasm bindings.
use serde_json::Value as JsonValue;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;

use wasm_core::{
    argon2_hash, argon2_verify, bcrypt_hash, bcrypt_verify, color_contrast, convert_curl,
    convert_image_file, convert_image_format, convert_number_base, convert_tabular_format,
    convert_units, cron_runs, decode_content, decode_content_bytes, decrypt_bytes, decrypt_file,
    encode_content, encode_content_as, encode_content_preview, encrypt_armored, encrypt_bytes,
    encrypt_file, format_timestamp, generate_ascii_art, generate_insert_statements,
    generate_key_pair, generate_qr_code, generate_text_diff, generate_unified_text_diff,
    generate_user_agents, generate_uuids, hash_content, hash_content_bytes, html_to_markdown_text,
    inspect_certificates, ipv4_info, jwt_decode, jwt_encode, list_ascii_fonts,
    markdown_to_html_text, query_json, random_number_sequences, random_numeric_range_sequences,
    read_color, read_cron, read_timestamp, timestamp_formats, totp_token, transform_format,
    url_decode, url_encode,
};

wasm_bindgen_test_configure!(run_in_browser);

fn js_to_json(value: JsValue) -> JsonValue {
    serde_wasm_bindgen::from_value(value).expect("JsValue -> JSON map")
}

fn field<'a>(map: &'a JsonValue, key: &str) -> &'a str {
    map.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

#[wasm_bindgen_test]
fn landing_page_shows_converter_by_default() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"converterWorkspace\" class=\"tool-body\""),
        "converter workspace should be visible by default"
    );
    assert!(
        INDEX_HTML.contains("id=\"numberWorkspace\" class=\"tool-body\" hidden"),
        "number converter workspace should start hidden"
    );
    assert!(
        INDEX_HTML.contains("<h1 id=\"toolName\" class=\"tool-title\">Format Converter</h1>"),
        "landing title should be Format Converter"
    );
}

#[wasm_bindgen_test]
fn url_tool_exposes_query_editor_markup() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"urlQuerySection\""),
        "URL tool should render the query parameter section"
    );
    assert!(
        INDEX_HTML.contains("id=\"urlQueryTable\""),
        "query parameter table container should exist"
    );
    assert!(
        INDEX_HTML.contains("id=\"urlQueryAdd\""),
        "query editor should offer an add button"
    );
}

#[wasm_bindgen_test]
fn kdf_salt_is_random_unless_typed() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    // One salt field for both algorithms; left empty, every hash draws a new salt.
    assert!(
        INDEX_HTML.contains("id=\"kdfSalt\"")
            && INDEX_HTML.contains("placeholder=\"New for every hash\""),
        "KDF salt field should say an empty salt is random per hash"
    );
    for id in [
        "kdfAlgoBcrypt",
        "kdfAlgoArgon",
        "kdfGenerate",
        "kdfVerifyHash",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "expected KDF control {id}"
        );
    }
}

#[wasm_bindgen_test]
fn random_workspace_exposes_minimum_and_range_controls() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    for id in [
        "randomMinDigitsRow",
        "randomMinLowerRow",
        "randomMinUpperRow",
        "randomDigitRangeRow",
        "randomDigitMin",
        "randomDigitMax",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "Random workspace should expose control {id}"
        );
    }
}

#[wasm_bindgen_test]
fn image_converter_workspace_has_controls() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    for id in [
        "imageWorkspace",
        "imageFile",
        "imageTargetFormat",
        "imageConvert",
        "imageDownload",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "expected image converter control {id}"
        );
    }
}

#[wasm_bindgen_test]
fn main_js_declares_hash_routing_helpers() {
    const MAIN_JS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/main.js"));
    assert!(
        MAIN_JS.contains("hashPrefix") && MAIN_JS.contains("hashchange"),
        "hash-based routing should be wired for tool selection"
    );
}

#[wasm_bindgen_test]
fn image_converter_takes_a_batch() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"imageBatchList\""),
        "batch list container should exist for image converter"
    );
    assert!(
        INDEX_HTML.contains("id=\"imageFile\"") && INDEX_HTML.contains("multiple"),
        "image file input should support multiple selection"
    );
}

#[wasm_bindgen_test]
fn qr_workspace_includes_core_controls() {
    // The code redraws as fields change, so there is no Generate button: modes, format,
    // the preview and Save are the whole surface.
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    for id in [
        "qrWorkspace",
        "qrModeOtp",
        "qrModeWifi",
        "qrModeCustom",
        "qrFormat",
        "qrPreview",
        "qrDownload",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "QR generator should expose {id}"
        );
    }
}

#[wasm_bindgen_test]
fn qr_parse_workspace_exists() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"qrParseWorkspace\""),
        "QR Parse workspace should exist"
    );
    assert!(
        INDEX_HTML.contains("id=\"qrParseFile\""),
        "QR Parse file input should exist"
    );
    assert!(
        INDEX_HTML.contains("id=\"qrParseResults\""),
        "QR Parse results container should exist"
    );
}

#[wasm_bindgen_test]
fn qr_parse_allows_multiple_files_and_batch_results() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"qrParseFile\"") && INDEX_HTML.contains("multiple"),
        "QR Parse input should allow multiple files"
    );
    assert!(
        INDEX_HTML.contains("Drop images here"),
        "QR Parse dropzone copy should reflect multi-file support"
    );
}

#[wasm_bindgen_test]
fn qr_generator_exposes_ecc_selector() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"qrEccLevel\""),
        "QR generator should expose ECC level selector"
    );
    assert!(
        INDEX_HTML.contains("Q (25%)"),
        "ECC selector should default to Q label"
    );
}

#[wasm_bindgen_test]
fn ascii_workspace_has_controls() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"asciiWorkspace\""),
        "ASCII workspace container should exist"
    );
    assert!(
        INDEX_HTML.contains("id=\"asciiInput\""),
        "Input textarea should exist"
    );
    assert!(
        INDEX_HTML.contains("id=\"asciiFont\""),
        "Font selector should exist"
    );
    assert!(
        INDEX_HTML.contains("id=\"asciiWidth\""),
        "Width input should exist"
    );
    for id in ["asciiAlignLeft", "asciiAlignCenter", "asciiAlignRight"] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "Alignment button {id} should exist"
        );
    }
    assert!(
        INDEX_HTML.contains("id=\"asciiDownload\""),
        "Download button should be present"
    );
}

#[wasm_bindgen_test]
fn ssl_inspector_workspace_is_wired() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"certWorkspace\""),
        "SSL inspector workspace should exist in DOM"
    );
    assert!(
        INDEX_HTML.contains("id=\"certInput\""),
        "SSL inspector input textarea should be present"
    );
    assert!(
        INDEX_HTML.contains("id=\"certResults\""),
        "SSL inspector results container should be present"
    );
}

#[wasm_bindgen_test]
fn diff_workspace_is_present_in_html() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"diffWorkspace\""),
        "diff workspace container should exist"
    );
    assert!(
        INDEX_HTML.contains("id=\"diffLeftInput\""),
        "diff left input textarea should be present"
    );
    assert!(
        INDEX_HTML.contains("id=\"diffRightInput\""),
        "diff right input textarea should be present"
    );
    assert!(
        INDEX_HTML.contains("id=\"diffOutput\""),
        "diff output container should be present"
    );
}

#[wasm_bindgen_test]
fn number_bases_decimal_100_flow() {
    let map = js_to_json(convert_number_base("decimal", "100").expect("convert number base"));
    assert_eq!(field(&map, "binary"), "1100100");
    assert_eq!(field(&map, "octal"), "144");
    assert_eq!(field(&map, "decimal"), "100");
    assert_eq!(field(&map, "hex"), "64");
}

#[wasm_bindgen_test]
fn random_numeric_range_sequences_respects_bounds() {
    let values =
        js_to_json(random_numeric_range_sequences(3, "5", "7", 3).expect("range sequences"));
    let array = values
        .as_array()
        .cloned()
        .unwrap_or_else(|| panic!("expected array, got {values:?}"));
    assert_eq!(array.len(), 3);
    for entry in array {
        let text = entry.as_str().unwrap_or_default();
        let parsed: i32 = text.parse().unwrap();
        assert!(
            (5..=7).contains(&parsed),
            "value {parsed} fell outside range"
        );
        assert!(!text.starts_with('0'));
    }
}

#[wasm_bindgen_test]
fn format_converter_json_to_yaml() {
    let yaml = transform_format("JSON", "YAML", r#"{"name":"Ada","age":27}"#)
        .expect("json -> yaml transform");
    assert!(
        yaml.contains("name: Ada") && yaml.contains("age: 27"),
        "yaml output should contain converted fields"
    );
}

#[wasm_bindgen_test]
fn tabular_converter_dom_controls_exist() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    for id in [
        "tabularDrop",
        "tabularFile",
        "tabularFrom",
        "tabularTo",
        "tabularConvert",
        "tabularDownload",
        "tabularFiles",
        "tabularStatus",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "Missing tabular control {id}"
        );
    }
}

#[wasm_bindgen_test]
fn tabular_round_trip_csv_to_parquet_and_back() {
    let csv = b"id,name\n1,Ada\n2,Bob\n";
    let parquet = convert_tabular_format("CSV", "Parquet", csv).expect("csv -> parquet");
    assert_eq!(parquet.mime_type(), "application/x-parquet");
    assert_eq!(parquet.row_count(), 2);
    let back = convert_tabular_format("Parquet", "CSV", &parquet.bytes().to_vec())
        .expect("parquet -> csv");
    let text = String::from_utf8(back.bytes().to_vec()).unwrap();
    assert!(text.contains("Ada"));
    assert!(text.contains("Bob"));
}

#[wasm_bindgen_test]
fn image_converter_png_to_webp_via_wasm() {
    // Generate a tiny PNG on the fly to avoid shipping fixtures in the wasm bundle.
    let mut png_bytes = Vec::new();
    let png = image::DynamicImage::new_rgba8(1, 1);
    png.write_to(
        &mut std::io::Cursor::new(&mut png_bytes),
        image::ImageFormat::Png,
    )
    .expect("encode png fixture");
    let js_val = convert_image_format("png", "webp", &png_bytes, JsValue::NULL)
        .expect("png -> webp conversion");
    let obj = js_to_json(js_val);
    let data_url = obj
        .get("data_url")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert!(data_url.starts_with("data:image/webp;base64,"));
    let width = obj
        .get("width")
        .and_then(|v| v.as_u64())
        .unwrap_or_default();
    let height = obj
        .get("height")
        .and_then(|v| v.as_u64())
        .unwrap_or_default();
    assert_eq!((width, height), (1, 1));
    assert_eq!(field(&obj, "format"), "webp");
}

#[wasm_bindgen_test]
fn image_watermark_round_trip() {
    let mut png_bytes = Vec::new();
    let png = image::DynamicImage::new_rgba8(2, 2);
    png.write_to(
        &mut std::io::Cursor::new(&mut png_bytes),
        image::ImageFormat::Png,
    )
    .expect("encode png fixture");

    let watermark = Object::new();
    let set_field = |key: &str, value: JsValue| {
        Reflect::set(&watermark, &JsValue::from_str(key), &value).expect("set watermark field");
    };
    let mask = Object::new();
    Reflect::set(&mask, &JsValue::from_str("width"), &JsValue::from_f64(2.0)).unwrap();
    Reflect::set(&mask, &JsValue::from_str("height"), &JsValue::from_f64(1.0)).unwrap();
    let alpha = js_sys::Uint8Array::from(&[255u8, 128][..]);
    Reflect::set(&mask, &JsValue::from_str("alpha"), &alpha).unwrap();
    set_field("mask", mask.into());
    set_field("opacity", JsValue::from_f64(0.6));
    set_field("rotationDeg", JsValue::from_f64(30.0));
    set_field("spacing", JsValue::from_f64(12.0));
    set_field("color", JsValue::from_str("#FF00FF"));
    set_field("direction", JsValue::from_str("both"));

    let image = convert_image_file(
        "png",
        "original",
        &png_bytes,
        "photo one.png",
        JsValue::NULL,
        watermark.into(),
    )
    .expect("watermark via wasm");
    assert_eq!(image.format(), "png");
    assert_eq!(image.mime(), "image/png");
    assert_eq!(image.download_name(), "photo one.png");
    assert_eq!(&image.bytes().to_vec()[1..4], b"PNG");
    let (width, height) = (image.width(), image.height());
    assert_eq!((width, height), (2, 2));
}

#[wasm_bindgen_test]
// Guard the UI contract: the WebP quality slider must be declared in the shipped JS bundle.
fn webp_quality_slider_is_declared_in_frontend() {
    const MAIN_JS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/main.js"));
    assert!(
        MAIN_JS.contains("webp: [")
            && MAIN_JS.contains("key: 'quality'")
            && MAIN_JS.contains("'100 = lossless; lower reduces the colours first'"),
        "frontend config should ship a WebP quality control while keeping libwebp out"
    );
}

#[wasm_bindgen_test]
fn format_converter_json_to_go_struct_handles_nested_objects() {
    let input = r#"{"plugins":{"proxy-rewrite":{"uri":"/x"}},"update_time":1}"#;
    let go = transform_format("JSON", "Go Struct", input).expect("json -> go struct");
    assert!(go.contains("type Plugins struct"));
    assert!(go.contains("type ProxyRewrite struct"));
    assert!(go.contains("UpdateTime"));
}

#[wasm_bindgen_test]
fn format_converter_json_to_graphql_camelizes_field_names() {
    let input = r#"{"plugins":{"proxy-rewrite":{"uri":"/x"}}}"#;
    let gql = transform_format("JSON", "GraphQL Schema", input).expect("json -> gql");
    assert!(gql.contains("plugins: Plugins"));
    assert!(gql.contains("proxyRewrite: ProxyRewrite"));
}

#[wasm_bindgen_test]
fn ascii_generator_produces_output_and_lists_fonts() {
    let fonts = js_to_json(list_ascii_fonts().expect("fonts ok"));
    let array = fonts.as_array().expect("fonts array");
    assert!(
        array.iter().any(|v| v.as_str() == Some("standard")),
        "font list should include standard"
    );
    let art =
        generate_ascii_art("Hi", "standard", Some(20), Some("left".to_string())).expect("art ok");
    assert!(!art.trim().is_empty());
    assert!(art.lines().count() >= 5);
}

#[wasm_bindgen_test]
fn format_content_handles_proto_and_graphql() {
    let proto_src = "message AutoGenerated{ string name =1;}";
    let proto_fmt =
        wasm_core::format_content_text("Protobuf", proto_src, false).expect("format proto");
    assert!(proto_fmt.contains("message AutoGenerated"));

    let gql_src = "type AutoGenerated{ name:String age:Int }";
    let gql_fmt =
        wasm_core::format_content_text("GraphQL Schema", gql_src, false).expect("format graphql");
    assert!(gql_fmt.contains("name: String"));
}

#[wasm_bindgen_test]
fn format_minify_preserves_proto_and_graphql_structure() {
    let proto_src = "message AutoGenerated { string name = 1; message Inner { string id = 1; } }";
    let proto_min =
        wasm_core::format_content_text("Protobuf", proto_src, true).expect("minify proto");
    assert!(proto_min.contains("message AutoGenerated"));
    assert!(proto_min.contains("Inner"));
    assert!(proto_min.contains("name = 1"));

    let gql_src = "type Root{ user:User } type User{ id:ID name:String }";
    let gql_min =
        wasm_core::format_content_text("GraphQL Schema", gql_src, true).expect("minify gql");
    assert!(gql_min.contains("type Root"));
    assert!(gql_min.contains("user: User") || gql_min.contains("user:User"));
    assert!(gql_min.contains("type User"));
}

#[wasm_bindgen_test]
fn format_then_pretty_protobuf_restores_layout() {
    let src = "message AutoGenerated { string name = 1; message Inner { string id = 1; } }";
    let min = wasm_core::format_content_text("Protobuf", src, true).expect("minify proto");
    let pretty = wasm_core::format_content_text("Protobuf", &min, false).expect("pretty proto");
    assert!(pretty.contains("\n"));
    assert!(pretty.contains("message Inner"));
}

#[wasm_bindgen_test]
fn ssh_key_generator_returns_keys() {
    let result = wasm_core::generate_ssh_key("ecdsa-p521", "test@local").expect("ssh key");
    let map = js_to_json(result);
    assert!(field(&map, "publicKey").starts_with("ecdsa-sha2-nistp521 "));
    assert!(field(&map, "privateKey").contains("OPENSSH PRIVATE KEY"));
    assert!(field(&map, "fingerprint").starts_with("SHA256:"));
    assert!(wasm_core::generate_ssh_key("ed25519", "").is_err());
}

#[wasm_bindgen_test]
fn qr_generator_returns_png_data_url() {
    // Smoke test the wasm binding: ensure data URL prefix and otpauth payload are present.
    let payload = Object::new();
    let set_field = |key: &str, value: JsValue| {
        Reflect::set(&payload, &JsValue::from_str(key), &value).expect("set payload field");
    };
    set_field("otpAccount", JsValue::from_str("demo"));
    set_field("otpSecret", JsValue::from_str("JBSWY3DPEHPK3PXP"));
    set_field("otpIssuer", JsValue::from_str("Transform"));
    set_field("otpAlgorithm", JsValue::from_str("SHA1"));
    set_field("otpPeriod", JsValue::from_f64(30.0));
    set_field("otpDigits", JsValue::from_f64(6.0));

    let js_val = generate_qr_code("otp", "png", JsValue::from(payload)).expect("qr wasm call");
    let obj = js_to_json(js_val);
    let data_url = field(&obj, "dataUrl");
    assert!(data_url.starts_with("data:image/png;base64,"));
    assert_eq!(field(&obj, "format"), "png");
    let payload_text = field(&obj, "payload");
    assert!(payload_text.contains("otpauth://totp/Transform:demo"));

    let width = obj
        .get("width")
        .and_then(|v| v.as_u64())
        .unwrap_or_default();
    let height = obj
        .get("height")
        .and_then(|v| v.as_u64())
        .unwrap_or_default();
    assert_eq!(width, 250);
    assert_eq!(height, 250);
}

#[wasm_bindgen_test]
fn format_converter_json_to_proto_snake_case_fields() {
    let input = r#"{"plugins":{"proxy-rewrite":{"uri":"/x"}}}"#;
    let proto_text = transform_format("JSON", "Protobuf", input).expect("json -> proto");
    assert!(proto_text.contains("proxy_rewrite"));
    assert!(!proto_text.contains("proxy-rewrite"));
}

#[wasm_bindgen_test]
fn markdown_html_roundtrip() {
    let html =
        markdown_to_html_text("# Title\n\n- item").expect("markdown to html conversion works");
    assert!(html.contains("<h1>Title</h1>"));
    let markdown = html_to_markdown_text("<h1>Title</h1>").expect("html to markdown conversion");
    assert!(markdown.to_lowercase().contains("# title"));
}

#[wasm_bindgen_test]
fn unit_converter_bits_and_bytes() {
    let map = js_to_json(convert_units("byte", "1024").expect("unit conversion"));
    assert_eq!(field(&map, "bit"), "8192");
    assert_eq!(field(&map, "kilobit"), "8");
    assert_eq!(field(&map, "byte"), "1024");
}

#[wasm_bindgen_test]
fn timestamp_reads_any_format_and_writes_every_form() {
    let reading =
        js_to_json(read_timestamp("02/Jan/2026:11:04:05 +0800", "auto", "").expect("read"));
    assert_eq!(field(&reading, "label"), "Access log (CLF)");
    assert_eq!(reading["zoned"], true);
    // Text, not a number: past 2^53 a JS number would round the seconds.
    assert_eq!(field(&reading, "seconds"), "1767323045");

    let patterns = vec!["%Y/%m/%d %H:%M".to_string(), "%Q".to_string()];
    let written = js_to_json(format_timestamp("1767323045", 0, 8 * 3600, patterns).expect("write"));
    assert_eq!(written["unix"]["milliseconds"], "1767323045000");
    assert_eq!(written["utc"]["iso8601"], "2026-01-02T03:04:05Z");
    assert_eq!(written["local"]["iso8601"], "2026-01-02T11:04:05+08:00");
    assert_eq!(written["http"], "Fri, 02 Jan 2026 03:04:05 GMT");
    assert_eq!(written["custom"][0]["value"], "2026/01/02 11:04");
    assert!(
        written["custom"][1]["error"].is_string(),
        "a bad pattern explains itself"
    );
}

#[wasm_bindgen_test]
fn timestamp_now_is_the_browsers_clock() {
    let reading = js_to_json(read_timestamp("now", "auto", "").expect("read now"));
    assert_eq!(reading["relative"], true);
    let seconds: f64 = field(&reading, "seconds").parse().expect("seconds");
    assert!((seconds - js_sys::Date::now() / 1000.0).abs() < 5.0);
}

#[wasm_bindgen_test]
fn timestamp_menu_lists_the_formats_it_reads() {
    let list = js_to_json(timestamp_formats().expect("formats"));
    let ids: Vec<&str> = list
        .as_array()
        .expect("array")
        .iter()
        .map(|f| f["id"].as_str().expect("id"))
        .collect();
    for id in ["unix_s", "unix_ms", "iso8601", "rfc2822", "clf", "uuid"] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
    for id in ids {
        assert!(
            read_timestamp("?", id, "").is_err(),
            "{id} should reject nonsense"
        );
    }
}

#[wasm_bindgen_test]
fn cron_reads_a_schedule_and_lists_its_runs() {
    let reading = js_to_json(read_cron("23 0-20/2 * * *", None).expect("read"));
    assert_eq!(
        field(&reading, "words"),
        "At minute 23 past every 2nd hour from 0 through 20."
    );
    assert_eq!(reading["fields"][1]["form"]["kind"], "range");
    let chinese = js_to_json(read_cron("0 9 * * 1", Some("zh-Hant".into())).expect("read"));
    assert_eq!(field(&chinese, "words"), "每週一 09:00。");
    let bad = js_to_json(read_cron("61 * * * *", None).expect("a field error is a reading"));
    assert_eq!(field(&bad, "error"), "Minute: 61 is outside 0–59");
    // Wall-clock seconds in, wall-clock seconds out: Friday 2026-01-02 03:04:05.
    let runs = cron_runs("0 9 * * 1-5", 1767323045.0, 3).expect("runs");
    assert_eq!(runs, vec![1767344400.0, 1767603600.0, 1767690000.0]);
}

#[wasm_bindgen_test]
fn timestamp_workspace_has_one_input() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    for id in [
        "timestampInput",
        "timestampFormat",
        "timestampPattern",
        "timestampZone",
        "timestampNow",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "timestamp tool should have control {id}"
        );
    }
}

#[wasm_bindgen_test]
fn ipv4_range_reports_total_hosts() {
    let map = js_to_json(ipv4_info("192.168.0.1-192.168.0.3").expect("ipv4 range info"));
    assert_eq!(field(&map, "type"), "range");
    assert_eq!(field(&map, "total"), "3");
}

#[wasm_bindgen_test]
fn ipv4_single_includes_mapped_ipv6() {
    let map = js_to_json(ipv4_info("10.0.0.1").expect("ipv4 single info"));
    assert_eq!(field(&map, "version"), "IPv4");
    assert_eq!(
        field(&map, "ipv6Mapped"),
        "0000:0000:0000:0000:0000:ffff:0a00:0001"
    );
}

#[wasm_bindgen_test]
fn coder_encode_and_decode_cycle() {
    let enc = js_to_json(encode_content("rust").expect("encode content"));
    assert_eq!(field(&enc, "base64_standard"), "cnVzdA==");

    let decoded = decode_content("base64_standard", "cnVzdA==").expect("decode content");
    assert_eq!(decoded, "rust");
}

#[wasm_bindgen_test]
fn coder_supports_file_controls_in_markup() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"coderModeFile\""),
        "file toggle should exist for coder workspace"
    );
    assert!(
        INDEX_HTML.contains("id=\"coderFile\""),
        "file input should exist for coder workspace"
    );
    assert!(
        INDEX_HTML.contains("id=\"coderDownloadDecoded\""),
        "decoded download action should be present"
    );
}

#[wasm_bindgen_test]
fn base_encode_accepts_raw_bytes() {
    let bytes = [0u8, 0xFF, 0x10];
    let map = js_to_json(encode_content_preview(&bytes, 600).expect("encode bytes"));
    assert_eq!(field(&map["base64_standard"], "text"), "AP8Q");
    assert_eq!(map["hex_upper"]["length"], 6);
    let whole = encode_content_as("hex_upper", &bytes).expect("encode one");
    assert_eq!(whole, "00FF10");
}

#[wasm_bindgen_test]
fn base_decode_returns_raw_bytes() {
    let encoded = B64_STD.encode([9u8, 8u8, 7u8]);
    let decoded = decode_content_bytes("base64_standard", &encoded).expect("decode bytes");
    assert_eq!(decoded, [9u8, 8u8, 7u8]);
}

#[wasm_bindgen_test]
fn file_hash_matches_known_sha256() {
    let map = js_to_json(hash_content_bytes(b"abc").expect("hash bytes"));
    assert_eq!(
        field(&map, "sha256"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[wasm_bindgen_test]
fn hash_content_sha256_matches_known_value() {
    let map = js_to_json(hash_content("abc").expect("hash content"));
    assert_eq!(
        field(&map, "sha256"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[wasm_bindgen_test]
fn crypto_workspace_controls_exist() {
    const INDEX_HTML: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/index.html"));
    assert!(
        INDEX_HTML.contains("id=\"cryptoWorkspace\""),
        "crypto workspace container should exist"
    );
    for id in [
        "cryptoAlgorithm",
        "cryptoKey",
        "cryptoNonce",
        "cryptoPassword",
        "cryptoPublicKey",
        "cryptoPrivateKey",
        "cryptoGeneratePair",
        "cryptoDirEncrypt",
        "cryptoDirDecrypt",
        "cryptoInput",
        "cryptoOutput",
        "cryptoFile",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "expected control {id}"
        );
    }
}

#[wasm_bindgen_test]
fn encrypt_bytes_roundtrip_in_browser() {
    let key = B64_STD.encode([0x77u8; 32]);
    let nonce = B64_STD.encode([0x55u8; 12]);
    let encrypted = js_to_json(
        encrypt_bytes(
            "aes-256-gcm",
            b"browser-flow",
            Some(key.clone()),
            Some(nonce.clone()),
        )
        .expect("encrypt"),
    );
    let cipher = field(&encrypted, "ciphertextB64");
    let decrypted = decrypt_bytes("aes-256-gcm", cipher, &key, &nonce).expect("decrypt");
    let text = String::from_utf8(decrypted).expect("utf8 plaintext");
    assert_eq!(text, "browser-flow");
}

#[wasm_bindgen_test]
fn a_key_pair_made_in_the_browser_opens_its_own_age_files_only() {
    let pair = js_to_json(generate_key_pair("age-key-pair").expect("key pair"));
    let other = js_to_json(generate_key_pair("age-key-pair").expect("another key pair"));
    let sealed = encrypt_armored("age-key-pair", b"browser-flow", field(&pair, "publicKey"))
        .expect("encrypt");
    assert!(sealed.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    let opened =
        decrypt_bytes("age-key-pair", &sealed, field(&pair, "privateKey"), "").expect("decrypt");
    assert_eq!(opened, b"browser-flow");
    assert!(decrypt_bytes("age-key-pair", &sealed, field(&other, "privateKey"), "").is_err());
}

#[wasm_bindgen_test]
fn an_ml_kem_1024_pair_opens_text_and_files_in_the_browser() {
    const ID: &str = "cms-ml-kem-1024";
    let pair = js_to_json(generate_key_pair(ID).expect("key pair"));
    let (public, private) = (field(&pair, "publicKey"), field(&pair, "privateKey"));
    let sealed = encrypt_armored(ID, b"browser-flow", public).expect("encrypt text");
    let opened = decrypt_bytes(ID, &sealed, private, "").expect("decrypt text");
    assert_eq!(opened, b"browser-flow");
    let file = encrypt_file(ID, b"\0binary\xff", public).expect("encrypt file");
    let opened = decrypt_file(ID, &file.to_vec(), private).expect("decrypt file");
    assert_eq!(opened.to_vec(), b"\0binary\xff");
}

#[wasm_bindgen_test]
fn a_password_opens_its_age_file_in_the_browser() {
    let sealed =
        encrypt_armored("age-password", b"browser-flow", "correct horse").expect("encrypt");
    let opened = decrypt_bytes("age-password", &sealed, "correct horse", "").expect("decrypt");
    assert_eq!(opened, b"browser-flow");
}

#[wasm_bindgen_test]
fn encrypt_decrypt_binary_roundtrip() {
    let data = vec![0u8, 255u8, 1u8, 2u8, 127u8];
    let encrypted = js_to_json(
        encrypt_bytes("aes-256-gcm", &data, None, None).expect("encrypt binary payload"),
    );
    let cipher = field(&encrypted, "ciphertextB64");
    let key = field(&encrypted, "keyB64");
    let nonce = field(&encrypted, "nonceB64");
    let decrypted = decrypt_bytes("aes-256-gcm", cipher, key, nonce).expect("decrypt binary");
    assert_eq!(decrypted, data);
}

#[wasm_bindgen_test]
fn url_encode_and_decode_roundtrip() {
    let encoded = url_encode("a b+c");
    assert_eq!(encoded, "a+b%2Bc");
    let decoded = url_decode(&encoded).expect("url decode");
    assert_eq!(decoded, "a b+c");
}

#[wasm_bindgen_test]
fn jwt_encode_and_decode_roundtrip() {
    let payload = r#"{"sub":"1234567890","name":"John Doe"}"#;
    let token = jwt_encode(payload, "secret", "").expect("jwt encode");
    let decoded = js_to_json(jwt_decode(&token, "").expect("jwt decode"));
    let payload_text = field(&decoded, "payload");
    let payload_json: JsonValue =
        serde_json::from_str(payload_text).expect("payload should be valid json");
    assert_eq!(payload_json["sub"], "1234567890");
}

#[wasm_bindgen_test]
fn bcrypt_and_argon2_deterministic_hashes() {
    let bcrypt_salt = BASE_64.encode([0u8; 16]);
    let bcrypt_hash_val =
        bcrypt_hash("apple111", 10, Some(bcrypt_salt)).expect("bcrypt hash generation");
    assert!(bcrypt_hash_val.starts_with("$2b$10$"));
    assert!(bcrypt_verify("apple111", &bcrypt_hash_val).expect("bcrypt verify true"));

    let argon_salt = B64_STD.encode([1u8; 16]);
    let argon_hash_val = argon2_hash("apple111", Some(argon_salt), 2, 4096, 1, 16, "argon2id")
        .expect("argon2 hash generation");
    assert!(argon_hash_val.starts_with("$argon2id$"));
    assert!(argon2_verify("apple111", &argon_hash_val).expect("argon2 verify true"));
}

#[wasm_bindgen_test]
fn uuid_and_user_agent_generators_return_values() {
    let uuid_map = js_to_json(generate_uuids());
    for key in ["v1", "v4", "ulid"] {
        assert!(
            uuid_map.get(key).and_then(|v| v.as_str()).is_some(),
            "missing {key} in uuid map"
        );
    }

    let uas = js_to_json(generate_user_agents("chrome", "macos"));
    assert!(
        uas.as_array().map(|arr| !arr.is_empty()).unwrap_or(false),
        "user agent list should not be empty"
    );
    if let Some(first) = uas.as_array().and_then(|arr| arr.first()) {
        assert_eq!(field(first, "browserName"), "chrome");
        assert_eq!(field(first, "osName"), "macos");
    }
}

#[wasm_bindgen_test]
fn random_sequences_respect_length_and_charset() {
    let results = js_to_json(
        random_number_sequences(8, 3, true, "01", true, true, "!@", "", 1, 1, 1, 1)
            .expect("random sequences"),
    );
    let arr = results.as_array().expect("results array");
    assert_eq!(arr.len(), 3);
    for entry in arr {
        let s = entry.as_str().expect("string entry");
        assert_eq!(s.len(), 8);
        assert!(
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '!' || c == '@'),
            "unexpected character in {s}"
        );
    }
}

#[wasm_bindgen_test]
fn totp_token_has_expected_length() {
    let res = js_to_json(totp_token("JBSWY3DPEHPK3PXP", "SHA256", 30, 6).expect("totp token"));
    let code = field(&res, "code");
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
}

#[wasm_bindgen_test]
fn sql_insert_generator_includes_table_name() {
    let schema = "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(10));";
    let inserts =
        generate_insert_statements(schema, 2, JsValue::NULL).expect("generate insert statements");
    assert!(inserts.contains("INSERT INTO `users`"));
    assert!(inserts.contains("VALUES"));
}

#[wasm_bindgen_test]
fn ssl_inspector_parses_chain_via_wasm() {
    const CHAIN: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/test_chain.pem"
    ));
    let value = inspect_certificates(CHAIN).expect("certificates parsed");
    let list = js_to_json(value);
    let arr = list
        .as_array()
        .unwrap_or_else(|| panic!("expected array from inspect_certificates"));
    assert_eq!(arr.len(), 2);
    let leaf = arr[0].as_object().expect("leaf map");
    assert_eq!(
        field(&JsonValue::Object(leaf.clone()), "subjectCommonName"),
        "transform.test"
    );
}

#[wasm_bindgen_test]
fn diff_tool_generates_structured_diff_output() {
    let diff_result = js_to_json(
        generate_text_diff("line 1\nline 2\nline 3", "line 1\nline 2\nline 4")
            .expect("generate text diff"),
    );
    // Only the changed line comes back, its changed word marked; the page
    // draws the unchanged lines from its own text.
    let blocks = diff_result
        .get("blocks")
        .and_then(|v| v.as_array())
        .expect("blocks array");
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].get("old_start").and_then(|v| v.as_u64()), Some(2));
    let added = &blocks[0]["new"][0];
    assert_eq!(added[0]["text"], "line ");
    assert_eq!(added[0]["changed"], false);
    assert_eq!(added[1]["text"], "4");
    assert_eq!(added[1]["changed"], true);

    // Check that we have the expected diff structure
    let stats = diff_result
        .get("stats")
        .and_then(|v| v.as_object())
        .expect("stats object");
    let additions = stats.get("additions").and_then(|v| v.as_u64()).unwrap_or(0);
    let deletions = stats.get("deletions").and_then(|v| v.as_u64()).unwrap_or(0);
    assert_eq!(additions, 1);
    assert_eq!(deletions, 1);
}

#[wasm_bindgen_test]
fn diff_tool_generates_unified_diff_format() {
    let unified_diff = generate_unified_text_diff(
        "line 1\nline 2\nline 3",
        "line 1\nline 2\nline 4",
        "a/file.txt",
        "b/file.txt",
    );

    assert!(unified_diff.contains("--- a/file.txt"));
    assert!(unified_diff.contains("+++ b/file.txt"));
    assert!(unified_diff.contains("@@"));
    assert!(unified_diff.contains("-line 3"));
    assert!(unified_diff.contains("+line 4"));
}

#[wasm_bindgen_test]
fn diff_tool_handles_identical_texts() {
    let diff_result = js_to_json(
        generate_text_diff("same\ncontent", "same\ncontent").expect("generate identical text diff"),
    );
    let stats = diff_result
        .get("stats")
        .and_then(|v| v.as_object())
        .expect("stats object");
    let additions = stats.get("additions").and_then(|v| v.as_u64()).unwrap_or(0);
    let deletions = stats.get("deletions").and_then(|v| v.as_u64()).unwrap_or(0);
    let unchanged = stats.get("unchanged").and_then(|v| v.as_u64()).unwrap_or(0);
    assert_eq!(additions, 0);
    assert_eq!(deletions, 0);
    assert_eq!(unchanged, 2);
}

/// The functions of a path are registered as the program starts, which wasm does its own way.
#[wasm_bindgen_test]
fn json_path_functions_are_there_in_wasm() {
    let json =
        r#"[{"id": 1, "name": "Ada", "tags": ["a", "b"]}, {"id": 2, "name": "Linus", "tags": []}]"#;
    for (path, expected) in [
        ("$[?length(@.name) > 3].id", "[2]"),
        ("$[?count(@.tags[*]) == 2].id", "[1]"),
        ("$[?match(@.name, 'A.a')].id", "[1]"),
        ("$[?search(@.name, 'nu')].id", "[2]"),
        ("$[?value(@.id) == 2].name", r#"["Linus"]"#),
    ] {
        let picked = js_to_json(query_json(json, path, false).expect("query"));
        let text: JsonValue = serde_json::from_str(field(&picked, "text")).expect("a JSON answer");
        assert_eq!(text.to_string(), expected, "{path}");
    }
}

#[wasm_bindgen_test]
fn colours_and_curl_reach_the_page() {
    let reading = js_to_json(read_color("rebeccapurple").expect("read a colour"));
    assert_eq!(field(&reading, "hex"), "#663399");
    assert_eq!(reading["notations"][0][1], "#663399");
    assert_eq!(color_contrast("#000", "#fff").expect("contrast"), 21.0);

    let converted = js_to_json(convert_curl("curl https://a.test/ -k", "swift").expect("convert"));
    assert!(field(&converted, "code").contains("URLRequest"));
    assert_eq!(converted["notes"].as_array().map(Vec::len), Some(1));
}

/// Test that the image converter workspace includes range input controls for quality/compression.
/// This verifies that the UI properly renders sliders with value displays for image options.
#[wasm_bindgen_test]
fn image_converter_has_range_slider_support() {
    const MAIN_JS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../www/main.js"));

    // A slider without its number makes the user guess the quality they picked.
    assert!(
        MAIN_JS.contains(r#"<label class="range"#) && MAIN_JS.contains("<output>"),
        "main.js should render each image slider inside a .range label with an <output>"
    );
    assert!(
        MAIN_JS.contains("querySelector('output')"),
        "main.js should update the slider's <output> as it moves"
    );
}

/// The sliders are native ones in the theme's accent, with their value laid out beside them.
#[wasm_bindgen_test]
fn range_slider_css_styles_exist() {
    const COMPONENTS_CSS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../www/css/ui/components.css"
    ));
    assert!(
        COMPONENTS_CSS.contains("[type='range'])")
            && COMPONENTS_CSS.contains("accent-color: var(--ui-accent)"),
        "components.css should colour native sliders with the accent"
    );
    assert!(
        COMPONENTS_CSS.contains(".range {") && COMPONENTS_CSS.contains(".range output {"),
        "components.css should lay out a slider's <output> beside it"
    );
}
