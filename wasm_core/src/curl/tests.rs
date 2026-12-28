use super::*;

fn request(command: &str) -> Request {
    read(command).unwrap().0
}

fn notes(command: &str) -> Vec<String> {
    read(command).unwrap().1
}

fn code(command: &str, language: &str) -> String {
    convert(command, language).unwrap().code
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    let list = list.iter();
    list.map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

#[test]
fn quotes_mean_what_they_mean_to_the_shell() {
    let words = |text| split_words(text).unwrap().words;
    assert_eq!(
        words(r#"curl 'a b' "c \"d\" \n" e\ f"#),
        ["curl", "a b", r#"c "d" \n"#, "e f"]
    );
    assert_eq!(
        words("curl \\\n  -H 'x: y' \\\r\n  z"),
        ["curl", "-H", "x: y", "z"]
    );
    assert_eq!(words(r"a'b'\''c' ''"), ["ab'c", ""]);
    assert_eq!(
        words(r"$'it\'s \u00e9 \x41\n\ud83d\ude00'"),
        ["it's é A\n😀"]
    );
    assert_eq!(words("curl x # why\n-I"), ["curl", "x", "-I"]);
    assert_eq!(split_words("curl 'x").unwrap_err(), OPEN_QUOTE);
}

#[test]
fn the_command_ends_where_the_shell_ends_it() {
    let words = |text| split_words(text).unwrap().words;
    assert_eq!(words("curl x | jq ."), ["curl", "x"]);
    assert_eq!(words("curl x 2>/dev/null"), ["curl", "x"]);
    assert_eq!(words("curl x > out.json"), ["curl", "x"]);
    assert_eq!(words("curl x && echo done"), ["curl", "x"]);
    // An address without quotes: what was meant is the whole of it.
    assert_eq!(
        words("curl http://a/?b=1&c=2"),
        ["curl", "http://a/?b=1&c=2"]
    );
}

#[test]
fn a_command_copied_from_chrome_on_windows() {
    let command = "curl ^\"https://a.test/x?b=1^&c=2^\" ^\r\n  -H ^\"accept: */*^\" ^\r\n  --data-raw ^\"^{^\\^\"a^\\^\":^\\^\"b c^\\^\"^}^\"";
    let request = request(command);
    assert_eq!(request.url, "https://a.test/x?b=1&c=2");
    assert_eq!(request.body, Body::Text(r#"{"a":"b c"}"#.into()));
    assert_eq!(request.headers[0].1, "*/*");
}

#[test]
fn a_body_makes_it_a_post_and_a_form() {
    let request = request("curl example.com -d a=1 -d 'b=2 3' --data-urlencode 'c=é&'");
    assert_eq!(
        (request.method.as_str(), request.url.as_str()),
        ("POST", "http://example.com")
    );
    assert_eq!(request.body, Body::Text("a=1&b=2 3&c=%C3%A9%26".into()));
    let form = [("Content-Type", "application/x-www-form-urlencoded")];
    assert_eq!(request.headers, pairs(&form));
}

#[test]
fn g_moves_the_data_into_the_address() {
    let request = request("curl -G 'http://a/?x=1' -d y=2 --data-urlencode 'q=a b'");
    assert_eq!((request.method.as_str(), request.body), ("GET", Body::None));
    assert_eq!(request.url, "http://a/?x=1&y=2&q=a+b");
}

#[test]
fn short_options_may_be_joined() {
    let request = request("curl -sSLkXPUT -uuser:pa:ss -m2.5 http://a");
    assert_eq!(request.method, "PUT");
    assert!(request.insecure && request.follow);
    assert_eq!(request.auth, Some(("user".into(), "pa:ss".into())));
    assert_eq!(request.timeout, Some(2.5));
}

#[test]
fn a_header_by_name_wins_over_an_option() {
    let headers = |command| request(command).headers;
    assert_eq!(
        headers(
            "curl http://a -A one -H 'user-agent: two' -b a=1 -H 'X-Empty;' -H 'Accept:' -H 'Content-Length: 3' -b b=2"
        ),
        pairs(&[
            ("user-agent", "two"),
            ("X-Empty", ""),
            ("Cookie", "a=1; b=2")
        ])
    );
    let bearer = request("curl http://a -u me:pw -H 'Authorization: Bearer x'");
    assert_eq!(bearer.auth, None);
    assert_eq!(headers("curl http://a -d x -H 'Content-Type:'"), []);
}

#[test]
fn the_name_in_the_address_is_a_login() {
    let request = request("curl https://me:p%40ss@a.test:8443/x#top");
    assert_eq!(request.url, "https://a.test:8443/x");
    assert_eq!(request.auth, Some(("me".into(), "p@ss".into())));
}

#[test]
fn form_parts() {
    let request = request(
        "curl http://a -F 'a=\"1;2\"' -F 'f=@/tmp/x y.png;type=image/png;q=1;filename=z.png' --form-string 'b=@c' -F 'd=1;2'",
    );
    let Body::Form(parts) = request.body else {
        panic!("not a form");
    };
    let shown = parts.iter().map(|part| {
        let (name, mime) = (part.file_name.as_deref(), part.mime.as_deref());
        (
            part.name.as_str(),
            part.value.as_str(),
            part.is_file,
            name,
            mime,
        )
    });
    let expected = [
        ("a", "1;2", false, None, None),
        (
            "f",
            "/tmp/x y.png",
            true,
            Some("z.png"),
            Some("image/png;q=1"),
        ),
        ("b", "@c", false, None, None),
        // curl stops at the ; and says so.
        ("d", "1", false, None, None),
    ];
    assert_eq!(shown.collect::<Vec<_>>(), expected);
}

#[test]
fn what_is_missing_is_said() {
    let said = notes(
        "curl --proxy p:1 -H \"Authorization: Bearer $TOKEN\" -H 'Accept-Encoding: br' --compressed http://a http://b",
    );
    let expected = [
        "Only the first address is here",
        "Accept-Encoding is left to the library, which unpacks the answer too",
        "Not in the code: --proxy",
        "$TOKEN is copied as it is: the shell would have filled it in",
    ];
    assert_eq!(said, expected);
    // Nothing is said of what only changes what curl prints.
    assert!(notes("curl -sSfv -o out --retry 3 http://a").is_empty());
}

#[test]
fn what_is_not_a_command() {
    let error = |text| read(text).unwrap_err();
    assert_eq!(
        error("wget http://a"),
        "Paste a command that starts with curl"
    );
    assert_eq!(error(""), "Paste a command that starts with curl");
    assert_eq!(error("curl -s"), "This command has no address");
    assert_eq!(error("curl http://a -H"), "-H needs a value after it");
    assert_eq!(
        error("curl http://a -m soon"),
        "soon is not a number of seconds"
    );
    assert!(read("$ curl http://a").is_ok());
}

/// Text that ends a string, or starts a value inside one, in some of the languages.
#[test]
fn text_stays_text() {
    let body = r##"'"`$x${x}#{x}\(x){x}"#%s\n"""end"##;
    let command = format!("curl http://a --data-raw '{}'", body.replace('\'', r"'\''"));
    assert_eq!(request(&command).body, Body::Text(body.into()));
    let written = [
        ("javascript", r##"'\'"`$x${x}#{x}\\(x){x}"#%s\\n"""end'"##),
        ("python", r##"'\'"`$x${x}#{x}\\(x){x}"#%s\\n"""end'"##),
        ("go", r##""'\"`$x${x}#{x}\\(x){x}\"#%s\\n\"\"\"end""##),
        ("rust", r###"r##"'"`$x${x}#{x}\(x){x}"#%s\n"""end"##"###),
        ("swift", r###"##"'"`$x${x}#{x}\(x){x}"#%s\n"""end"##"###),
        ("java", r##""'\"`$x${x}#{x}\\(x){x}\"#%s\\n\"\"\"end""##),
        ("csharp", r##""'\"`$x${x}#{x}\\(x){x}\"#%s\\n\"\"\"end""##),
        ("php", r##"'\'"`$x${x}#{x}\\(x){x}"#%s\\n"""end'"##),
        ("ruby", r##"'\'"`$x${x}#{x}\\(x){x}"#%s\\n"""end'"##),
    ];
    assert_eq!(written.len(), code::LANGUAGES.len());
    for (language, literal) in written {
        let code = code(&command, language);
        assert!(code.contains(literal), "{language}:\n{code}");
    }
}

#[test]
fn json_is_written_as_a_value() {
    let json = "curl http://a -H 'Content-Type: application/json' -d '{\"a\":[1,true,null]}'";
    let js = code(json, "javascript");
    assert!(js.contains("body: JSON.stringify({\n    \"a\": ["), "{js}");
    let python = code(json, "python");
    assert!(
        python.contains("json={\n        'a': [\n            1,\n            True,\n"),
        "{python}"
    );
    // JavaScript would round this number.
    let long = "curl http://a --json '{\"id\":12345678901234567890}'";
    assert!(code(long, "javascript").contains("body: '{\"id\":12345678901234567890}'"));
}

#[test]
fn the_shortest_command_is_short() {
    assert_eq!(
        code("curl https://a.test", "javascript"),
        "const response = await fetch('https://a.test');\nconsole.log(await response.text());\n"
    );
    assert_eq!(
        code("curl https://a.test", "python"),
        "import requests\n\nresponse = requests.get(\n    'https://a.test',\n)\nprint(response.text)\n"
    );
}

/// Both libraries put a type on a text body, which this command took away.
#[test]
fn a_type_taken_away_stays_away() {
    let command = "curl a.test -d x -H 'Content-Type:'";
    assert!(code(command, "php").contains("'Content-Type:',"));
    assert!(code(command, "csharp").contains("ContentType = null;"));
    let command = "curl a.test -d x";
    assert!(!code(command, "php").contains("'Content-Type:',"));
    assert!(!code(command, "csharp").contains("ContentType = null;"));
}

#[test]
fn an_address_the_strict_readers_take() {
    let java = |url: &str| code(&format!("curl -g '{url}'"), "java");
    assert!(java("http://[::1]:8/a?b[]=1&c=%2F").contains(r#""http://[::1]:8/a?b%5B%5D=1&c=%2F""#));
    assert!(
        java("http://a.test/{x}|é?r=5%").contains(r#""http://a.test/%7Bx%7D%7C%C3%A9?r=5%25""#)
    );
}
